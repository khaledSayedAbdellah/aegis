# aegis in GitLab CI/CD

`aegis.yml` is a template with inputs: include it and one job audits the
project in merge requests and on the default branch. It needs GitLab 17 or
later and aegis 2.1.0 or later.

```yaml
include:
  - remote: https://raw.githubusercontent.com/khaledSayedAbdellah/aegis/v2.1.0/ci/gitlab/aegis.yml
    inputs:
      version: 2.1.0   # from pub.dev; keep it equal to the tag above
      fail-on: high
```

No access to GitHub from your GitLab? Copy `aegis.yml` into your repository
and use `- local: <path>`.

## What you get

| Where | What |
|---|---|
| Merge request → **Code Quality** | The findings the merge request adds or fixes. On every GitLab tier. |
| Merge request → **aegis security audit** | A link to the reports. |
| Job result | Failed when a new finding reaches `fail-on`, or the score is below `min-score`. |
| Job artifacts | `aegis.html` (open it in a browser), `.md`, `.json`, `.sarif`. Kept also when the job fails. |

GitLab compares the merge request with the last report of its target branch, so
the job also runs on the default branch. The first merge request has nothing to
compare with until that happens.

A finding that is about the whole project, or inside an APK, has no file in the
repository. Code Quality needs one, so it is shown on `pubspec.yaml` (or
`package.json`, `settings.gradle`...).

## Inputs

| Input | Default | |
|---|---|---|
| `project-dir` | `.` | Folder of the app, with `aegis.yaml` and `aegis-baseline.json`. |
| `version` | latest | From pub.dev, e.g. `2.1.0`. Pin it so a new release can't change your pipeline. |
| `profile` | from `aegis.yaml` | `l1`, `l2`, `l1+r`, `l2+r` or a preset. |
| `apk`, `ipa` | | Release APK, AAB or IPA to audit as well. |
| `lang` | `en` | `en` or `ar`, for the HTML and Markdown reports. |
| `fail-on` | `high` | `critical`, `high`, `medium`, `low`, or `config` to use `fail_on` from `aegis.yaml`. |
| `min-score` | from `aegis.yaml` | Fail below this score. |
| `baseline` | `aegis-baseline.json` | Another baseline file. |
| `changed-only` | `false` | In merge requests, list and fail on only the findings on changed lines. The score still covers the whole project. |
| `strict` | `false` | Fail when an applicable check could not complete. |
| `offline` | `false` | Skip the OSV vulnerability lookup. |
| `job-name`, `output-dir` | `aegis`, `aegis-report` | Change both to include the file more than once. |
| `stage` | `test` | |
| `image` | `dart:stable` | Needs `dart` and `git`. Use a Flutter image for a Flutter app, so aegis can run `pub get` and check the native dependencies of packages. |
| `allow-failure` | `false` | Report only: the audit never fails the pipeline. |

## Audit the APK too

Include the file once more, after the job that builds the APK. The second job
downloads the artifacts of earlier stages.

```yaml
include:
  - remote: https://raw.githubusercontent.com/khaledSayedAbdellah/aegis/v2.1.0/ci/gitlab/aegis.yml
    inputs:
      version: 2.1.0
      job-name: aegis-apk
      output-dir: aegis-apk-report
      stage: deploy
      apk: build/app/outputs/flutter-apk/app-release.apk
```

## GitLab Ultimate

GitLab 18.11 and later can also read the SARIF report into the Security tab and
the vulnerability report. Add this next to the `include`:

```yaml
aegis:
  artifacts:
    reports:
      sarif: aegis-report/aegis.sarif
```

GitLab takes security findings only from a job that succeeds, and a failing job
with `allow-failure: true` doesn't count. So this is for a job that doesn't
fail: `fail-on: config`, with no `fail_on` or `min_score` in `aegis.yaml`.

## Notes

* **Merge request pipelines.** The job runs in merge request pipelines. If your
  other jobs run in branch pipelines, see GitLab's
  [`workflow: rules`](https://docs.gitlab.com/ci/yaml/workflow/) to avoid two
  pipelines for one push. To change when the job runs, set `rules` in your own
  file under the same job name.
* **Baseline.** Create it once on a laptop with the same options, commit
  `aegis-baseline.json`, and the pipeline only fails on new findings.
* **Not tested on GitLab yet.** The file is checked against GitLab's own schema
  and its script is tested with every change to aegis, but it has not run on
  GitLab itself. Please [report](https://github.com/khaledSayedAbdellah/aegis/issues/new/choose) what doesn't work.
