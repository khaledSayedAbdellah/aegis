# aegis in Codemagic

Codemagic can't include a file from another repository, so copy what you need
from [`codemagic.yaml`](codemagic.yaml) into yours. This is for projects that
use `codemagic.yaml`, not the Workflow Editor.

* **A workflow of its own:** copy the `definitions` block and the `aegis`
  workflow. It audits the source of every pull request to `main`, and `main`.
* **After a release build:** copy the `definitions` block and add the script to
  your workflow, after the build:

```yaml
workflows:
  android-release:
    environment:
      flutter: stable
      vars:
        <<: *aegis_vars
        AEGIS_APK: build/app/outputs/flutter-apk/app-release.apk
    scripts:
      - flutter build apk --release --obfuscate --split-debug-info=build/debug-info
      - *aegis_script
    artifacts:
      - build/app/outputs/flutter-apk/*.apk
      - aegis-report/**
```

## What you get

| Where | What |
|---|---|
| Build result | Failed when a new finding reaches `AEGIS_FAIL_ON`, or the score is below `AEGIS_MIN_SCORE`. |
| Build log | The report. |
| Artifacts | `aegis.html` (open it in a browser), `.md`, `.json`, `.sarif`, in the build's zip file. |

Codemagic has no place for findings in the pull request; it shows there only
whether the build passed. For findings on the lines, run aegis in the CI of
GitHub, GitLab, Bitbucket or Azure next to it.

## Settings

They are variables of the workflow. Codemagic takes no empty values: leave out
what you don't need, and `aegis.yaml` applies.

| Variable | Without it | |
|---|---|---|
| `AEGIS_VERSION` | latest | From pub.dev; the file has `AEGIS_VERSION: '2.1.0'`. |
| `AEGIS_PROJECT` | `.` | Folder of the app, with `aegis.yaml` and `aegis-baseline.json`. |
| `AEGIS_PROFILE` | from `aegis.yaml` | `l1`, `l2`, `l1+r`, `l2+r` or a preset. |
| `AEGIS_APK`, `AEGIS_IPA` | | Release APK, AAB or IPA to audit as well. |
| `AEGIS_LANG` | `en` | `en` or `ar`, for the HTML and Markdown reports. |
| `AEGIS_FAIL_ON` | `high` | `critical`, `high`, `medium`, `low`, or `config` to use `fail_on` from `aegis.yaml`. |
| `AEGIS_MIN_SCORE` | from `aegis.yaml` | Fail below this score. |
| `AEGIS_BASELINE` | `aegis-baseline.json` | Another baseline file. |
| `AEGIS_CHANGED_ONLY` | `false` | In pull requests, list and fail on only the findings on changed lines. The score still covers the whole project. |
| `AEGIS_STRICT` | `false` | Fail when an applicable check could not complete. |
| `AEGIS_OFFLINE` | `false` | Skip the OSV vulnerability lookup. |
| `AEGIS_OUT` | `aegis-report` | Folder for the reports. Change it under `artifacts` too. |

## Notes

* **Machine.** The workflow uses `mac_mini_m2`, which every Codemagic account
  has. With billing enabled, `linux_x2` is enough for the audit of the source.
* **Report only.** Add `ignore_failure: true` to the script: the build goes on
  when the audit fails.
* **Not tested on Codemagic yet.** The file is checked against Codemagic's own
  schema and its script is tested with every change to aegis, but it has not run
  on Codemagic itself. In particular, Codemagic's documentation does not say
  whether it keeps the reports when the script fails. Please [report](https://github.com/khaledSayedAbdellah/aegis/issues/new/choose) what doesn't work.
