# aegis in Bitbucket Pipelines

Bitbucket can't include a file from GitHub, so copy the `definitions` block of
[`bitbucket-pipelines.yml`](bitbucket-pipelines.yml) into yours and use the
step. It needs aegis 2.1.0 or later.

```yaml
pipelines:
  pull-requests:
    '**':
      - step: *aegis
  branches:
    main:
      - step: *aegis
```

## What you get

| Where | What |
|---|---|
| Pull request → **Reports** | The score, the number of new findings of each severity, and whether the audit passed. |
| Pull request → diff | Up to 100 new findings on their lines, the worst first. |
| Step result | Failed when a new finding reaches `AEGIS_FAIL_ON`, or the score is below `AEGIS_MIN_SCORE`. |
| Step artifacts | `aegis.html` (open it in a browser), `.md`, `.json`, `.sarif`. Kept also when the step fails. |

The report goes to the Code Insights API through the proxy Pipelines runs next
to every step, so it needs no token. When it can't be sent, the step says so and
its result stays the same.

## Settings

They are at the top of the step's script. An empty value uses `aegis.yaml`, or
turns the option off.

| Setting | In the file | |
|---|---|---|
| `AEGIS_VERSION` | `2.1.0` | From pub.dev. Empty installs the latest. |
| `AEGIS_PROJECT` | `.` | Folder of the app, with `aegis.yaml` and `aegis-baseline.json`. |
| `AEGIS_PROFILE` | | `l1`, `l2`, `l1+r`, `l2+r` or a preset. |
| `AEGIS_APK`, `AEGIS_IPA` | | Release APK, AAB or IPA to audit as well. |
| `AEGIS_LANG` | `en` | `en` or `ar`, for the HTML and Markdown reports. |
| `AEGIS_FAIL_ON` | `high` | `critical`, `high`, `medium`, `low`, or `config` to use `fail_on` from `aegis.yaml`. |
| `AEGIS_MIN_SCORE` | | Fail below this score. |
| `AEGIS_BASELINE` | | Another baseline file. |
| `AEGIS_CHANGED_ONLY` | `false` | In pull requests, list and fail on only the findings on changed lines. The score still covers the whole project. |
| `AEGIS_STRICT` | `false` | Fail when an applicable check could not complete. |
| `AEGIS_OFFLINE` | `false` | Skip the OSV vulnerability lookup. |
| `AEGIS_OUT` | `aegis-report` | Folder for the reports. Change it under `artifacts` too. |
| `AEGIS_REPORT_ID` | `aegis` | Give each audit of the repository its own, or the last one replaces the others. |

## Audit the APK too

Copy the step, put it after the one that builds the APK, and set `AEGIS_APK`
and another `AEGIS_REPORT_ID`. The building step must keep the APK as an
artifact.

## Notes

* **Image.** `dart:stable` has what the step needs. Use a Flutter image for a
  Flutter app, so aegis can run `pub get` and check the native dependencies of
  packages. The image needs `dart`, `git` and `curl`.
* **Baseline.** Create it once on a laptop with the same options, commit
  `aegis-baseline.json`, and the pipeline only fails on new findings.
* **Not tested on Bitbucket yet.** The file is checked against Bitbucket's own
  schema and its script is tested with every change to aegis, but it has not run
  on Bitbucket itself. Please [report](https://github.com/khaledSayedAbdellah/aegis/issues/new/choose) what doesn't work.
