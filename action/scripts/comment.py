"""Writes the result of an audit as one comment on the pull request, and
updates that comment on later runs.

Usage: comment.py <aegis.json> <project path>

Reads the standard variables of a GitHub Actions job, and GITHUB_TOKEN.
A comment that can't be written is a warning: it never fails the job.
"""

import json
import os
import re
import sys
import urllib.error
import urllib.parse
import urllib.request

from report import escape_data, in_repository

MAX_ROWS = 20
# GitHub refuses a comment above 65536 characters. Escaping makes text longer,
# so the rows stop here when they are all symbols; the rest needs far less.
MAX_TABLE = 45000
MAX_ID = 40
MAX_TITLE = 100
MAX_MESSAGE = 200
MAX_PLACE = 150
MAX_IDS = 10
COMMENTS_PER_PAGE = 100
MAX_PAGES = 30

# The account behind the token of a workflow. Only its comments are updated:
# anyone can write a comment with the same marker.
AUTHOR = "github-actions[bot]"

SEVERITIES = ["critical", "high", "medium", "low", "info"]
ICONS = {"critical": "🔴", "high": "🔴", "medium": "🟠", "low": "🟡", "info": "⚪"}

TEXT = {
    "en": {
        "critical": "Critical", "high": "High", "medium": "Medium", "low": "Low", "info": "Info",
        "provisional": "provisional",
        "open": "Open findings: **%d**",
        "new": "New findings: **%d**",
        "changed": "Findings on the lines this pull request changed: **%d**",
        "known": "known from the baseline: %d",
        "elsewhere": "on other lines: %d",
        "severity": "Severity", "finding": "Finding",
        "ended": "its exception ended on %s",
        "bad_date": "the end date of its exception can't be read",
        "more": "%d more are in the report.",
        "incomplete": "Checks that could not complete: %s",
        "failed": "The audit failed: a finding or the score crossed the configured threshold.",
        "invalid": "The audit failed: invalid input, or an incomplete audit in strict mode.",
        "report": "Full report", "run": "Workflow run", "profile": "Profile", "commit": "Commit",
    },
    "ar": {
        "critical": "حرجة", "high": "عالية", "medium": "متوسطة", "low": "منخفضة", "info": "معلومة",
        "provisional": "غير نهائي",
        "open": "المشاكل المفتوحة: **%d**",
        "new": "المشاكل الجديدة: **%d**",
        "changed": "مشاكل في السطور اللي اتغيّرت في الـ pull request ده: **%d**",
        "known": "معروفة من الـ baseline: %d",
        "elsewhere": "في سطور تانية: %d",
        "severity": "الخطورة", "finding": "المشكلة",
        "ended": "الاستثناء بتاعها انتهى يوم %s",
        "bad_date": "تاريخ انتهاء الاستثناء بتاعها مش مفهوم",
        "more": "فيه %d كمان في التقرير.",
        "incomplete": "فحوصات غير مكتملة: %s",
        "failed": "الفحص فشل: فيه مشكلة أو درجة عدّت الحد المتحدد في الإعدادات.",
        "invalid": "الفحص فشل: إعدادات غلط، أو فحص غير مكتمل مع strict.",
        "report": "التقرير الكامل", "run": "تشغيل الـ workflow", "profile": "الـ profile", "commit": "الـ commit",
    },
}

# Characters that reorder or hide the text after them.
HIDDEN = re.compile("[\u0000-\u001f\u007f-\u009f\u2028\u2029\u202a-\u202e\u2066-\u2069]+")


def clean(value):
    return " ".join(HIDDEN.sub(" ", str(value)).split())


def entities(value):
    """Markdown and HTML can't start from a character reference."""
    return re.sub(r"[!-/:-@\[-`{-~]", lambda m: "&#%d;" % ord(m.group()), value)


def prose(value, limit):
    """Text from the audited project or aegis.yaml, as plain text in a table.

    GitHub turns `@name`, `#1`, `GH-1` and links to issues into mentions and
    references after it renders the Markdown, so escaping does not stop it.
    An invisible space after the character does.
    """
    value = clean(value)
    if len(value) > limit:
        value = value[:limit - 1] + "…"
    parts = re.split(r"`([^`]+)`", value)
    for i, part in enumerate(parts):
        if i % 2:
            parts[i] = "<code>%s</code>" % entities(part)
        else:
            part = re.sub(r"([@#/]|\bGH-)(?=\w)", "\\1\u200b", part, flags=re.IGNORECASE)
            # The way GitHub documents to write a dollar sign that is not math.
            parts[i] = entities(part).replace("&#36;", "<span>&#36;</span>")
    return "".join(parts)


def code(value, limit):
    """A path or an id. A long one keeps its end: the file name and line."""
    value = clean(value)
    if len(value) > limit:
        value = "…" + value[1 - limit:]
    return "<code>%s</code>" % entities(value)


def localized(item, key, lang):
    return (item.get(key + "Ar") if lang == "ar" else None) or item.get(key) or ""


def place(finding, project):
    path = in_repository(project, finding.get("file")) or finding.get("file")
    if not path:
        return ""
    if finding.get("line"):
        path = "%s:%d" % (path, finding["line"])
    return code(path, MAX_PLACE)


def key_of(category, project):
    """One comment for each audit of the repository."""
    project = os.path.normpath(project).replace(os.sep, "/")
    return urllib.parse.quote("%s|%s" % (category, project), safe="")


def marker(key, run_id):
    return "<!-- aegis-pr-comment key=%s run=%d -->" % (key, run_id)


def run_of(comment, key):
    """The workflow run that wrote this audit's comment, or None for any
    other comment."""
    if (comment.get("user") or {}).get("login") != AUTHOR:
        return None
    match = re.match(r"<!-- aegis-pr-comment key=(\S+) run=(\d+) -->", comment.get("body") or "")
    return int(match.group(2)) if match and match.group(1) == key else None


def render(report, project, lang="en", exit_code="0", commit="", run_url="", report_url=""):
    lang = lang if lang in TEXT else "en"
    t = TEXT[lang]
    rank = {name: i for i, name in enumerate(SEVERITIES)}
    listed = []
    known = 0
    elsewhere = 0
    for rule in report.get("rules", []):
        if rule.get("status") != "failed":
            continue
        for finding in rule.get("findings", []):
            if finding.get("baselined"):
                known += 1
            elif finding.get("outsideChange"):
                elsewhere += 1
            else:
                listed.append((finding.get("severity") or rule.get("severity"), rule, finding))
    listed.sort(key=lambda x: rank.get(x[0], len(rank)))

    score = report.get("score") or {}
    provisional = " · %s" % t["provisional"] if score.get("provisional") else ""
    lines = ["### 🛡 aegis: %s/100 (%s)%s" % (score.get("value", "?"), score.get("grade", "?"), provisional), ""]
    if exit_code not in ("", "0"):
        lines += ["❌ **%s**" % t["failed" if exit_code == "1" else "invalid"], ""]

    kind = "changed" if report.get("changedSince") else "new" if report.get("baseline") else "open"
    count = [t[kind] % len(listed)]
    if elsewhere:
        count.append(t["elsewhere"] % elsewhere)
    if known:
        count.append(t["known"] % known)
    lines += [("" if listed else "✅ ") + " · ".join(count), ""]

    if listed:
        lines += ["| %s | %s |" % (t["severity"], t["finding"]), "|---|---|"]
        size = 0
        rows = 0
        for severity, rule, finding in listed[:MAX_ROWS]:
            text = "%s **%s**<br>%s" % (
                code(rule.get("id", ""), MAX_ID),
                prose(localized(rule, "title", lang), MAX_TITLE),
                prose(localized(finding, "message", lang), MAX_MESSAGE),
            )
            where = place(finding, project)
            if where:
                text += "<br>" + where
            ended = finding.get("endedIgnore")
            if ended:
                text += "<br>⏰ " + (t["ended"] % prose(ended["until"], 10) if ended.get("until") else t["bad_date"])
            row = "| %s %s | %s |" % (ICONS.get(severity, ""), t.get(severity, ""), text)
            size += len(row)
            if size > MAX_TABLE:
                break
            lines.append(row)
            rows += 1
        lines.append("")
        if len(listed) > rows:
            lines += [t["more"] % (len(listed) - rows), ""]

    incomplete = [r.get("id", "") for r in report.get("rules", [])
                  if r.get("incomplete") or r.get("status") == "incomplete"]
    if incomplete:
        ids = ", ".join(code(x, MAX_ID) for x in incomplete[:MAX_IDS])
        rest = len(incomplete) - MAX_IDS
        lines += ["⏸️ " + t["incomplete"] % (ids + (" +%d" % rest if rest > 0 else "")), ""]

    footer = []
    if report_url:
        footer.append("[%s](%s)" % (t["report"], report_url))
    if run_url:
        footer.append("[%s](%s)" % (t["run"], run_url))
    if report.get("profile"):
        footer.append("%s %s" % (t["profile"], code(report["profile"], MAX_ID)))
    if commit:
        footer.append("%s %s" % (t["commit"], code(commit[:7], 7)))
    lines.append(" · ".join(footer))
    body = "\n".join(lines).rstrip()
    return '<div dir="rtl">\n\n%s\n\n</div>' % body if lang == "ar" else body


class GitHub:
    def __init__(self, api, repository, token):
        self.base = "%s/repos/%s" % (api.rstrip("/"), repository)
        self.token = token

    def call(self, method, path, body=None):
        request = urllib.request.Request(
            self.base + path, method=method,
            data=None if body is None else json.dumps(body).encode("utf-8"),
            headers={
                "Accept": "application/vnd.github+json",
                "Content-Type": "application/json",
                "User-Agent": "aegis-action",
                "X-GitHub-Api-Version": "2022-11-28",
            })
        # Not sent again if the server redirects to another address.
        request.add_unredirected_header("Authorization", "Bearer " + self.token)
        with urllib.request.urlopen(request, timeout=30) as response:
            return json.loads(response.read().decode("utf-8"))

    def find(self, number, key):
        """The id of this audit's comment and the run that wrote it."""
        for page in range(1, MAX_PAGES + 1):
            comments = self.call("GET", "/issues/%d/comments?per_page=%d&page=%d" % (
                number, COMMENTS_PER_PAGE, page))
            for comment in comments:
                run = run_of(comment, key)
                if run is not None:
                    return comment["id"], run
            if len(comments) < COMMENTS_PER_PAGE:
                break
        return None, None


def publish(github, number, key, run_id, body):
    """Says what happened to the comment."""
    body = "%s\n%s" % (marker(key, run_id), body)
    comment, written_by = github.find(number, key)
    if comment is None:
        github.call("POST", "/issues/%d/comments" % number, {"body": body})
        return "Commented on pull request %d." % number
    if written_by > run_id:
        return "Pull request %d already has the result of a newer run." % number
    github.call("PATCH", "/issues/comments/%d" % comment, {"body": body})
    return "Updated the comment on pull request %d." % number


def warn(message):
    message = "No pull request comment: " + message
    print("::warning title=aegis::%s" % escape_data(message))
    # GitHub shows ten warnings of a step, and the findings can take them all.
    summary = os.environ.get("GITHUB_STEP_SUMMARY")
    if summary:
        with open(summary, "a", encoding="utf-8") as f:
            f.write("\n⚠️ %s\n" % prose(message, 500))


def main():
    json_file, project = sys.argv[1:3]
    env = os.environ.get
    with open(env("GITHUB_EVENT_PATH", ""), encoding="utf-8") as f:
        pull = json.load(f).get("pull_request")
    if not pull:
        print("Not a pull request: no comment to write.")
        return
    with open(json_file, encoding="utf-8") as f:
        report = json.load(f)
    repository = env("GITHUB_REPOSITORY", "")
    run_id = int(env("GITHUB_RUN_ID", "0"))
    body = render(
        report, project, lang=env("AEGIS_LANG", "en"), exit_code=env("AEGIS_EXIT_CODE", "0"),
        commit=pull["head"]["sha"], report_url=env("AEGIS_REPORT_URL", ""),
        run_url="%s/%s/actions/runs/%d" % (env("GITHUB_SERVER_URL", "https://github.com"), repository, run_id))
    github = GitHub(env("GITHUB_API_URL", "https://api.github.com"), repository, env("GITHUB_TOKEN", ""))
    try:
        print(publish(github, pull["number"], key_of(env("AEGIS_COMMENT_KEY", ""), project), run_id, body))
    except urllib.error.HTTPError as error:
        # 404 is how GitHub hides what a token may not see.
        if error.code not in (401, 403, 404):
            raise
        source = (pull["head"].get("repo") or {}).get("full_name")
        if source != repository:
            warn("GitHub gives a pull request from a fork a read-only token.")
        else:
            warn("the job needs the permission `pull-requests: write` (GitHub answered %d)." % error.code)


if __name__ == "__main__":
    try:
        main()
    except Exception as error:  # A comment is never worth a failed job.
        warn("%s: %s" % (type(error).__name__, error))
