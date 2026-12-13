"""The pull request comment of the GitHub Action (`pr-comment: true`).

A small local server stands in for GitHub, so nothing leaves the machine.
"""

from http.server import BaseHTTPRequestHandler, HTTPServer
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tempfile
import threading
import unittest
from urllib.parse import parse_qs, urlparse

ACTION = Path(__file__).resolve().parents[1] / 'action'
sys.path.insert(0, str(ACTION / 'scripts'))
import comment  # noqa: E402

BOT = {'login': 'github-actions[bot]'}


def finding(message='a problem', **more):
    return dict({'ruleId': 'AEG-X01', 'message': message}, **more)


def rule(id='AEG-X01', severity='high', findings=(), status='failed', **more):
    return dict({'id': id, 'title': 'A title', 'status': status, 'severity': severity,
                 'findings': list(findings)}, **more)


def audit(*rules, **more):
    return dict({'score': {'value': 84, 'grade': 'B'}, 'profile': 'L2', 'rules': list(rules)}, **more)


def rows(body):
    return [x for x in body.splitlines() if x.startswith('|')][2:]


def shown(body):
    """The text a reader sees, without the escaping."""
    return re.sub(r'&#(\d+);', lambda m: chr(int(m.group(1))), body).replace('​', '')


class RenderTests(unittest.TestCase):
    def test_score_findings_and_links(self):
        body = comment.render(
            audit(rule(findings=[finding(file='lib/a.dart', line=3)])), 'apps/one',
            commit='abcdef1234', run_url='https://x/run', report_url='https://x/report')
        self.assertEqual(shown(body), '''### 🛡 aegis: 84/100 (B)

Open findings: **1**

| Severity | Finding |
|---|---|
| 🔴 High | <code>AEG-X01</code> **A title**<br>a problem<br><code>apps/one/lib/a.dart:3</code> |

[Full report](https://x/report) · [Workflow run](https://x/run) · Profile <code>L2</code> · Commit <code>abcdef1</code>''')

    def test_nothing_found(self):
        body = comment.render(audit(rule(status='passed', findings=[finding()])), '.')
        self.assertIn('✅ Open findings: **0**', body)
        self.assertEqual(rows(body), [])
        self.assertNotIn('|', body)
        self.assertNotIn('[Full report]', body)

    def test_known_and_unchanged_findings_are_only_counted(self):
        rules = rule(findings=[finding('fresh'), finding('old', baselined=True),
                               finding('far', outsideChange=True), finding('far', outsideChange=True)])
        with_baseline = comment.render(audit(rules, baseline={'known': 1}), '.')
        self.assertIn('New findings: **1** · on other lines: 2 · known from the baseline: 1', with_baseline)
        self.assertEqual(len(rows(with_baseline)), 1)
        self.assertIn('fresh', rows(with_baseline)[0])
        changed = comment.render(audit(rules, baseline={}, changedSince={'ref': 'origin/main'}), '.')
        self.assertIn('Findings on the lines this pull request changed: **1**', changed)

    def test_worst_first_and_capped(self):
        body = comment.render(audit(
            rule('AEG-L', 'low', [finding('l')]),
            rule('AEG-M', 'medium', [finding('m%d' % i) for i in range(24)]),
            rule('AEG-C', 'critical', [finding('c')]),
            rule('AEG-N', 'low', [finding('raised', severity='high')]),
        ), '.')
        got = rows(body)
        self.assertEqual(len(got), comment.MAX_ROWS)
        self.assertIn('🔴 Critical', got[0])
        self.assertIn('raised', got[1])
        self.assertIn('🔴 High', got[1])
        self.assertIn('🟠 Medium', got[2])
        self.assertIn('Open findings: **27**', body)
        self.assertIn('\n7 more are in the report.\n', body)

    def test_says_when_the_audit_failed_or_is_incomplete(self):
        report = audit(rule('AEG-R04', status='incomplete'),
                       rule('AEG-A12', status='passed', incomplete=True), rule(status='passed'))
        report['score']['provisional'] = True
        body = shown(comment.render(report, '.', exit_code='1'))
        self.assertIn('84/100 (B) · provisional', body)
        self.assertIn('crossed the configured threshold', body)
        self.assertIn('Checks that could not complete: <code>AEG-R04</code>, <code>AEG-A12</code>\n', body)
        self.assertIn('invalid input, or an incomplete audit', comment.render(report, '.', exit_code='2'))
        self.assertNotIn('The audit failed', comment.render(report, '.', exit_code='0'))
        many = comment.render(audit(*[rule(status='incomplete')] * 13), '.')
        self.assertIn('</code> +3\n', many)

    def test_an_ended_exception_is_explained(self):
        body = shown(comment.render(audit(rule(findings=[
            finding('a', endedIgnore={'until': '2026-01-02', 'reason': 'x'}),
            finding('b', endedIgnore={'invalidUntil': 'soon'}),
        ])), '.'))
        self.assertIn('⏰ its exception ended on 2026-01-02', body)
        self.assertIn("⏰ the end date of its exception can't be read", body)

    def test_arabic(self):
        self.assertEqual(comment.TEXT['ar'].keys(), comment.TEXT['en'].keys())
        for key, text in comment.TEXT['en'].items():
            self.assertEqual(text.count('%'), comment.TEXT['ar'][key].count('%'), key)
        body = comment.render(audit(
            rule(titleAr='عنوان', findings=[finding(messageAr='مشكلة'), finding('only English')])), '.', lang='ar')
        self.assertTrue(body.startswith('<div dir="rtl">\n\n### '))
        self.assertTrue(body.endswith('\n\n</div>'))
        self.assertIn('**عنوان**<br>مشكلة', body)
        self.assertIn('only English', body)
        self.assertNotIn('A title', body)
        # aegis before titleAr was added to the JSON report.
        self.assertIn('A title', comment.render(audit(rule(findings=[finding()])), '.', lang='ar'))

    def test_project_text_cannot_add_markup_or_mentions(self):
        hostile = '@octocat #1 a/b#2 GH-3 $x$ <img src=x> | [l](http://x/issues/4) **b** `@octocat |<b>`\n# title'
        body = comment.render(audit(rule(
            hostile, title=hostile, findings=[finding(hostile, file=hostile)])), '.')
        row, = rows(body)
        self.assertEqual(row.count('|'), 3)
        own = re.sub(r'</?code>|</?span>|<br>|\*\*', '', row)
        self.assertNotRegex(own, r'[<>\[\]`*@$]|(?<!&)#|://')
        # Outside <code>, GitHub makes references out of escaped text too.
        plain = re.sub(r'<code>.*?</code>', '', row)
        decoded = re.sub(r'&#(\d+);', lambda m: chr(int(m.group(1))), plain)
        self.assertNotRegex(decoded.replace('</', ''), r'[@#/]\w|GH-\w')
        # Two dollar signs would become a formula.
        self.assertEqual(plain.count('&#36;'), plain.count('<span>&#36;</span>'))
        self.assertIn('<span>&#36;</span>x', plain)
        self.assertIn('@​octocat', decoded)

    def test_hidden_and_reordering_characters_are_dropped(self):
        self.assertEqual(shown(comment.prose('a‮b\x00c\n d', 50)), 'a b c d')
        self.assertEqual(shown(comment.code('a⁦b', 50)), '<code>a b</code>')

    def test_long_text_is_cut(self):
        self.assertEqual(comment.prose('a' * 60, 50), 'a' * 49 + '…')
        self.assertEqual(shown(comment.code('x' * 60 + '/a.dart:3', 20)), '<code>…' + 'x' * 10 + '/a.dart:3</code>')

    def test_the_longest_comment_fits(self):
        for text in ['<' * 999, '@a' * 999, '$' * 999, '`<`' * 999]:
            rules = [rule(text, title=text, findings=[
                finding(text, file=text, line=1, endedIgnore={'until': '2026-01-02'})]) for _ in range(99)]
            rules += [rule(text, status='incomplete') for _ in range(99)]
            body = comment.render(audit(*rules, profile=text), '.', exit_code='1',
                                  report_url='https://x/' + 'r' * 300, run_url='https://x/' + 'r' * 300)
            self.assertLess(len(body) + 2000, 65536)
            left = int(re.search(r'\n(\d+) more are in the report', body).group(1))
            self.assertEqual(len(rows(body)) + left, 99)
            self.assertGreater(len(rows(body)), 5)


class FakeGitHub(BaseHTTPRequestHandler):
    def reply(self, code, value):
        data = json.dumps(value).encode()
        self.send_response(code)
        self.send_header('Content-Length', str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def handle_call(self):
        state = self.server
        url = urlparse(self.path)
        size = int(self.headers.get('Content-Length') or 0)
        body = json.loads(self.rfile.read(size))['body'] if size else None
        state.calls.append((self.command, url.path))
        state.tokens.add(self.headers.get('Authorization'))
        if state.refuse and self.command in state.refuse[1]:
            return self.reply(state.refuse[0], {'message': 'no'})
        if self.command == 'GET':
            query = {k: int(v[0]) for k, v in parse_qs(url.query).items()}
            start = (query['page'] - 1) * query['per_page']
            return self.reply(200, state.comments[start:start + query['per_page']])
        if self.command == 'POST':
            state.comments.append({'id': 1000 + len(state.comments), 'user': BOT, 'body': body})
            return self.reply(201, {})
        for item in state.comments:
            if url.path.endswith('/issues/comments/%d' % item['id']):
                item['body'] = body
                return self.reply(200, {})
        self.reply(404, {})

    do_GET = do_POST = do_PATCH = handle_call

    def log_message(self, *args):
        pass


@unittest.skipIf(shutil.which('bash') is None, 'needs bash')
class PublishTests(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.tmp = Path(folder.name)
        self.github = HTTPServer(('127.0.0.1', 0), FakeGitHub)
        self.github.comments, self.github.calls = [], []
        self.github.tokens, self.github.refuse = set(), None
        threading.Thread(target=self.github.serve_forever, daemon=True).start()
        self.addCleanup(self.github.server_close)
        self.addCleanup(self.github.shutdown)

    def run_comment(self, score=84, run=10, project='.', key='aegis', head='me/app', event=None, **env):
        (self.tmp / 'aegis.json').write_text(json.dumps(
            audit(rule(findings=[finding()]), score={'value': score, 'grade': 'B'})))
        if event is None:
            event = {'pull_request': {'number': 7, 'head': {
                'sha': 'abcdef1234', 'repo': {'full_name': head} if head else None}}}
        (self.tmp / 'event.json').write_text(json.dumps(event))
        base = {k: v for k, v in os.environ.items()
                if not k.startswith(('AEGIS_', 'GITHUB_')) and not k.lower().endswith('_proxy')}
        base.update({
            'GITHUB_API_URL': 'http://127.0.0.1:%d' % self.github.server_port,
            'GITHUB_SERVER_URL': 'https://github.example', 'GITHUB_REPOSITORY': 'me/app',
            'GITHUB_EVENT_PATH': str(self.tmp / 'event.json'), 'GITHUB_RUN_ID': str(run),
            'GITHUB_STEP_SUMMARY': str(self.tmp / 'summary'),
            'GITHUB_TOKEN': 'test-token', 'AEGIS_COMMENT_KEY': key,
            'PYTHONDONTWRITEBYTECODE': '1',
        })
        base.update(env)
        result = subprocess.run(
            ['bash', str(ACTION / 'scripts/comment.sh'), str(self.tmp / 'aegis.json'), project],
            env=base, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, timeout=60)
        log = result.stdout.decode()
        self.assertEqual(result.returncode, 0, log)
        self.assertNotIn('test-token', log)
        return log

    def bodies(self):
        return [x['body'] for x in self.github.comments]

    def test_one_comment_is_written_then_updated(self):
        log = self.run_comment(score=84, run=10)
        self.assertEqual(log, 'Commented on pull request 7.\n')
        self.assertFalse((self.tmp / 'summary').exists())
        self.assertIn('https://github.example/me/app/actions/runs/10', self.bodies()[0])
        self.assertEqual(self.github.tokens, {'Bearer test-token'})
        self.assertEqual(self.run_comment(score=91, run=11), 'Updated the comment on pull request 7.\n')
        body, = self.bodies()
        self.assertIn('91/100', body)
        self.assertEqual(self.github.calls, [
            ('GET', '/repos/me/app/issues/7/comments'), ('POST', '/repos/me/app/issues/7/comments'),
            ('GET', '/repos/me/app/issues/7/comments'), ('PATCH', '/repos/me/app/issues/comments/1000')])

    def test_the_same_run_started_again_updates_its_comment(self):
        self.run_comment(score=84, run=10)
        self.run_comment(score=91, run=10)
        self.assertEqual(len(self.bodies()), 1)
        self.assertIn('91/100', self.bodies()[0])

    def test_an_older_run_that_ends_later_changes_nothing(self):
        self.run_comment(score=91, run=11)
        self.assertIn('already has the result of a newer run', self.run_comment(score=84, run=10))
        self.assertEqual(len(self.bodies()), 1)
        self.assertIn('91/100', self.bodies()[0])

    def test_each_audit_has_its_own_comment(self):
        for project, key in [('.', 'aegis'), ('apps/one', 'aegis'), ('.', 'release --> x')]:
            for _ in range(2):
                self.run_comment(project=project, key=key)
        self.assertEqual(len(self.bodies()), 3)
        self.run_comment(project='./apps/one/')
        self.assertEqual(len(self.bodies()), 3)

    def test_comments_of_other_people_are_left_alone(self):
        own = comment.marker(comment.key_of('aegis', '.'), 1)
        self.github.comments += [
            {'id': 1, 'user': {'login': 'someone'}, 'body': own + '\nfake'},
            {'id': 2, 'user': BOT, 'body': 'quoting ' + own},
            {'id': 3, 'user': BOT, 'body': None},
            {'id': 4, 'user': None, 'body': own},
        ]
        before = json.dumps(self.github.comments)
        self.run_comment()
        self.assertEqual(len(self.bodies()), 5)
        self.assertEqual(json.dumps(self.github.comments[:4]), before)

    def test_finds_its_comment_after_many_others(self):
        self.github.comments += [{'id': i, 'user': {'login': 'x'}, 'body': 'hi'} for i in range(250)]
        self.run_comment(run=10)
        self.run_comment(run=11)
        self.assertEqual(len(self.bodies()), 251)

    def test_a_token_without_the_permission_is_a_warning(self):
        for code, methods in [(403, ['POST']), (404, ['GET'])]:
            self.github.refuse = (code, methods)
            log = self.run_comment()
            self.assertTrue(log.startswith('::warning title=aegis::No pull request comment: '), log)
            self.assertIn('`pull-requests: write`', log)
        self.assertEqual(self.bodies(), [])
        # GitHub hides a warning after the tenth of a step.
        summary = shown((self.tmp / 'summary').read_text(encoding='utf-8'))
        self.assertEqual(summary.count('⚠️ No pull request comment: the job needs the permission '
                                       '<code>pull-requests: write</code>'), 2)

    def test_a_pull_request_from_a_fork_is_a_warning(self):
        self.github.refuse = (403, ['POST'])
        for head in ['other/app', None]:
            self.assertIn('from a fork a read-only token', self.run_comment(head=head))

    def test_no_second_comment_when_the_list_cannot_be_read(self):
        self.run_comment()
        self.github.refuse = (500, ['GET'])
        self.assertIn('::warning title=aegis::No pull request comment: HTTPError', self.run_comment())
        self.assertEqual(len(self.bodies()), 1)

    def test_a_push_writes_nothing(self):
        log = self.run_comment(event={'ref': 'refs/heads/main'})
        self.assertEqual(log, 'Not a pull request: no comment to write.\n')
        self.assertEqual(self.github.calls, [])

    def test_no_connection_is_a_warning(self):
        log = self.run_comment(GITHUB_API_URL='http://127.0.0.1:1')
        self.assertTrue(log.startswith('::warning title=aegis::No pull request comment: URLError'), log)

    def test_no_python_is_a_warning(self):
        tools = self.tmp / 'bin'
        tools.mkdir()
        for name in ['bash', 'dirname']:
            (tools / name).symlink_to(shutil.which(name))
        self.assertEqual(self.run_comment(PATH=str(tools)),
                         '::warning title=aegis::No pull request comment: Python is not installed.\n')


class ActionFileTests(unittest.TestCase):
    def test_the_comment_is_off_by_default_and_never_fails_the_job(self):
        text = (ACTION / 'action.yml').read_text(encoding='utf-8')
        declared = re.search(r'\n  pr-comment:\n(?:    .*\n)+', text).group()
        self.assertIn("default: 'false'", declared)
        step = text[text.index('- name: Comment on the pull request'):text.index('- name: Result')]
        self.assertIn("inputs.pr-comment == 'true'", step)
        self.assertIn('continue-on-error: true', step)
        # Only this step gets the token.
        self.assertEqual(text.count('github.token'), 1)
        self.assertIn('github.token', step)


if __name__ == '__main__':
    unittest.main()
