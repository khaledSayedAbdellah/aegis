# Aegis Mobile Security Audit

A GitHub Action that runs [aegis](https://pub.dev/packages/aegis), an OWASP MASVS security audit for Flutter, React Native, Kotlin Multiplatform and native Android/iOS apps.

* **Code scanning alerts** for every finding, shown in the Security tab and on pull requests.
* **Annotations** on the lines that need fixing.
* **A pull request comment** with the score and the findings, updated on every push ([when you turn it on](#comment-on-the-pull-request)).
* **A job summary** with the score, the category scores and the findings.
* **HTML, JSON, SARIF and Markdown reports** as a workflow artifact (PDF on request).
* **Step outputs** (score, grade, counts) for your own checks.

It audits the source (Dart, Kotlin/Java, Swift/Objective-C, manifests, plists, Gradle and Xcode settings, dependencies) and, when you give it one, a release APK, AAB or IPA.

## Usage

```yaml
name: Security

on:
  push:
    branches: [main]
  pull_request:

permissions:
  contents: read
  security-events: write   # code scanning alerts

jobs:
  aegis:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v7
      - uses: khaledSayedAbdellah/aegis-action@v2
        with:
          profile: l2        # or l1, l1+r, l2+r, banking, fintech...
          fail-on: high      # fail on new high or critical findings
```

The job fails when a new finding reaches `fail-on`, or when the score is below `min-score`. Without these inputs, the values in the project's `aegis.yaml` apply (`aegis init` creates one).

### Audit the release APK too

```yaml
    steps:
      - uses: actions/checkout@v7
      - uses: subosito/flutter-action@v2
        with:
          channel: stable
      - run: flutter build apk --release
      - uses: khaledSayedAbdellah/aegis-action@v2
        with:
          apk: build/app/outputs/flutter-apk/app-release.apk
          profile: l2+r
```

`apk` also takes an AAB (`build/app/outputs/bundle/release/app-release.aab`), and `ipa` takes an IPA. When `path` has no source, only the artifact is audited.

### Comment on the pull request

```yaml
permissions:
  contents: read
  security-events: write
  pull-requests: write     # the comment

jobs:
  aegis:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v7
        with:
          fetch-depth: 0       # for changed-only
      - uses: khaledSayedAbdellah/aegis-action@v2
        with:
          pr-comment: true
          changed-only: true   # only the findings on the lines the pull request changed
```

The action writes one comment with the score, up to 20 findings (the worst first), the checks that could not complete, and links to the full report and the run. Later pushes update the same comment. It is in the report's language (`lang`).

* Without `changed-only`, the comment lists every open finding of the project that is not in the baseline, also those the pull request did not add.
* Each audit of the repository has its own comment. They are told apart by `path` and `sarif-category`, so give the jobs of a matrix that audit the same path different categories.
* A comment that can't be written is a warning, also in the job summary, and does not fail the job. That includes pull requests from forks, whose token is read-only.

### Accept the current findings

Run `aegis . --update-baseline` once locally and commit `aegis-baseline.json`. The action then only fails on **new** findings; the known ones are still in the reports, marked as known.

### A project in a subfolder

```yaml
      - uses: khaledSayedAbdellah/aegis-action@v2
        with:
          path: apps/mobile
```

Code scanning paths and annotations are made relative to the repository.

## Inputs

| Input | Default | Description |
|---|---|---|
| `path` | `.` | Project folder to audit. |
| `version` | the matching release | aegis version from pub.dev, e.g. `2.2.0`. By default, each action release installs the aegis release it was published with, so `@v2` moves to each new aegis 2.x release. Pin `@vX.Y.Z` or `version` to stay on one. |
| `profile` | from `aegis.yaml` | MAS profile: `l1`, `l2`, `l1+r`, `l2+r`, or a preset (`standard`, `sensitive`, `game`, `banking`, `fintech`, `payments`, `government`). |
| `apk` | | Release APK or AAB to audit. |
| `ipa` | | Release IPA to audit. |
| `fail-on` | from `aegis.yaml` | Fail on a new finding at or above `critical`, `high`, `medium`, `low` or `info`. `none` turns off `fail_on` of `aegis.yaml`. |
| `min-score` | from `aegis.yaml` | Fail when the score is below this value, 0 to 100. `none` turns off `min_score` of `aegis.yaml`. |
| `baseline` | `aegis-baseline.json` | Baseline file of accepted findings. |
| `changed-only` | `false` | On pull requests, list and fail on only the findings on lines the pull request changed. The score still covers the whole project. Use `fetch-depth: 0` in `actions/checkout`. |
| `strict` | `false` | Fail when an applicable check could not complete. |
| `offline` | `false` | Skip the OSV vulnerability lookup of dependencies. |
| `pub-get` | `true` | Run `pub get` when dependencies are not resolved, so the native dependencies of packages can be checked. |
| `lang` | `en` | Report language: `en` or `ar`. |
| `pdf` | `false` | Also write a PDF report. |
| `output-dir` | `aegis-report` | Folder for the reports. |
| `upload-sarif` | `true` | Upload findings to code scanning. |
| `sarif-category` | `aegis` | Code scanning category, to keep several audits of one repository apart. |
| `annotations` | `true` | Annotate new findings (up to 50). |
| `job-summary` | `true` | Show the report in the job summary. |
| `pr-comment` | `false` | On pull requests, write the result as one comment and update it on every push. Needs `pull-requests: write`. |
| `upload-artifact` | `true` | Upload the reports as an artifact. |
| `artifact-name` | `aegis-report` | Name of that artifact. Use a different name for each job in a matrix. |
| `args` | | Other aegis options, e.g. `--ignore-baseline --verbose`. |

## Outputs

| Output | Description |
|---|---|
| `score` | Security score from 0 to 100. |
| `grade` | Letter grade of the score. |
| `exit-code` | `0` passed, `1` a threshold failed, `2` invalid input or an incomplete audit in strict mode. |
| `new-findings` | Findings that are not in the baseline. |
| `critical`, `high`, `medium`, `low` | Failed rules of each severity. |
| `report-dir`, `json-file`, `sarif-file`, `html-file` | Where the reports are. |

To keep the job going after a failure and decide yourself:

```yaml
      - uses: khaledSayedAbdellah/aegis-action@v2
        id: aegis
        continue-on-error: true
      - run: echo "Score ${{ steps.aegis.outputs.score }} (${{ steps.aegis.outputs.grade }})"
```

## Notes

* **Code scanning** needs `security-events: write`. It is free for public repositories; private repositories need GitHub Advanced Security. Without it the upload step fails without failing the job, and the annotations, summary and artifact still work. Set `upload-sarif: false` to skip it.
* **Pull requests from forks** get a read-only token, so their alerts can't be uploaded and `pr-comment` can't write. The rest of the action works.
* The action uses Dart from the runner when there is one (for example after `subosito/flutter-action`), and installs the stable SDK otherwise.
* It runs on Linux, macOS and Windows runners. iOS code-signature checks of an IPA need a macOS runner.
* aegis checks configuration and code statically. It does not prove an app is secure; see the [aegis documentation](https://github.com/khaledSayedAbdellah/aegis#readme) for what each rule covers.

## Privacy

The action runs on your runner and sends nothing to its author: no telemetry, no usage data. Its network connections are:

* **pub.dev**, to install aegis and, when the project's dependencies are not resolved, to run `pub get` for it (`pub-get: false` turns that off). When the runner has no Dart, `dart-lang/setup-dart` downloads the SDK from Google's storage.
* **api.osv.dev**, with the names and versions of the project's dependencies, to look up known vulnerabilities.
* **The app's own link domains**, to read their `/.well-known/assetlinks.json` and `apple-app-site-association` files and check Android App Links and iOS universal links.
* **GitHub**, to upload the SARIF file to the repository's code scanning (`github/codeql-action/upload-sarif`) and the reports as an artifact of the run (`actions/upload-artifact`), and with `pr-comment: true` to read the comments of the pull request and write its own.

`offline: true` turns off the OSV lookup and the link checks. The reports stay in your repository's code scanning, job summary, artifacts and, with `pr-comment`, pull request comment, under that repository's access rules. They quote the lines a finding is about, with the values of secrets they find masked (`AKIA…MPLE`).

## Support

Report bugs, wrong findings and feature requests in the [aegis issues](https://github.com/khaledSayedAbdellah/aegis/issues/new/choose), and security vulnerabilities in aegis or the action privately through [aegis's security advisories](https://github.com/khaledSayedAbdellah/aegis/security/advisories/new). This repository has no issues of its own.

## Versions

This repository is published from the [`action` folder of aegis](https://github.com/khaledSayedAbdellah/aegis/tree/main/action) with every aegis release: tag `vX.Y.Z` is the action for aegis X.Y.Z, and `v2` follows the latest 2.x release. Send changes as pull requests to [aegis](https://github.com/khaledSayedAbdellah/aegis); this repository is overwritten on each release.

## License

MIT. The license covers the code, not the aegis name: forks must use a different name and credit aegis. See [TRADEMARKS.md](https://github.com/khaledSayedAbdellah/aegis/blob/main/TRADEMARKS.md).
