# aegis 🛡

[![pub package](https://img.shields.io/pub/v/aegis.svg)](https://pub.dev/packages/aegis)
[![pub points](https://img.shields.io/pub/points/aegis)](https://pub.dev/packages/aegis/score)
[![CI](https://github.com/khaledSayedAbdellah/aegis/actions/workflows/ci.yml/badge.svg)](https://github.com/khaledSayedAbdellah/aegis/actions/workflows/ci.yml)

**Security audit for Flutter apps: the source, the app you ship, and how it reacts at run time.**

Most scanners look for a RASP package in your code. aegis runs the app you ship and checks whether it reacts to root, Frida, a debugger and re-signing: see [the resilience probe](#the-resilience-probe). Every rule is mapped to **OWASP MASVS v2**, **MASWE** and **CWE**, and the score adapts to the **OWASP MAS profile** your app needs (L1, L2, R).

<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="https://raw.githubusercontent.com/khaledSayedAbdellah/aegis/main/doc/images/report-dark.png">
    <img src="https://raw.githubusercontent.com/khaledSayedAbdellah/aegis/main/doc/images/report-light.png" alt="aegis HTML report: a security score of 44 (D), the score of each MASVS category, and the findings with where they are, why they matter and how to fix them" width="760">
  </picture>
</p>

`aegis run` writes this report as HTML and PDF next to the terminal output:

```text
🛡  Aegis security audit  ·  aegis 2.3.0
────────────────────────────────────────────────────────────────
Project: my_bank
MAS profile: L2+R

Security score: 12/100 (F)  ██░░░░░░░░░░░░░░░░░░
  ↳ 0-39 while a CRITICAL problem is open (AEG-D03); fixing the blocking issues gives 54
MASVS coverage: 17 of 24 controls checked automatically (71%)

✗ Needs fixing (6)
[1]  CRITICAL  TLS certificate validation disabled  AEG-D03 · MASVS-NETWORK-1
    • lib/api.dart:42  badCertificateCallback accepts every certificate ...
[2]  HIGH  The app continues after Frida attaches  AEG-R02
    • app-release.apk!/runtime  ...
...
```

## Contents

* [Why aegis](#why-aegis)
* [Install](#install)
* [Quick start](#quick-start)
  * [Selecting the setup platform](#selecting-the-setup-platform)
* [The resilience probe](#the-resilience-probe)
* [Full control (CI)](#full-control-ci)
* [Commands](#commands)
* [Automatic fixes](#automatic-fixes)
* [Scan the release APK or App Bundle](#scan-the-release-apk-or-app-bundle)
* [iOS IPA audit and resilience probe](#ios-ipa-audit-and-resilience-probe)
  * [Device-independent iOS binary checks](#device-independent-ios-binary-checks)
  * [Automatic platform protection checks](#automatic-platform-protection-checks)
  * [iOS Simulator](#ios-simulator)
* [MAS profiles](#mas-profiles)
* [Cross-platform source projects](#cross-platform-source-projects)
* [Native Android and iOS projects](#native-android-and-ios-projects)
* [Score](#score)
* [Configuration — `aegis.yaml`](#configuration--aegisyaml)
* [Baselines](#baselines)
* [CI](#ci)
  * [GitHub Actions](#github-actions)
  * [Azure Pipelines](#azure-pipelines)
  * [GitLab, Bitbucket and Codemagic](#gitlab-bitbucket-and-codemagic)
* [Rules](#rules)
* [Development: run from source and run the tests](#development-run-from-source-and-run-the-tests)
* [Use from Dart](#use-from-dart)
* [Stability](#stability)
* [Demo](#demo)
* [What aegis cannot see](#what-aegis-cannot-see)
* [Roadmap](#roadmap)
* [Translation catalogs](#translation-catalogs)
* [Extended MASVS analysis and runtime scenarios](#extended-masvs-analysis-and-runtime-scenarios)
* [License](#license)

## Why aegis

| | Typical scanner | aegis |
|---|---|---|
| Runs the app and checks that it reacts to root, Frida, a debugger and re-signing | ❌ | ✅ `AEG-R01`–`AEG-R08` |
| App Check debug provider leaking into release | ❌ | ✅ `AEG-P06` |
| Pinning that still trusts system CAs | ❌ | ✅ `AEG-P07` |
| Biometrics that are only a boolean | ❌ | ✅ `AEG-P08` |
| Score depends on the kind of app (MAS L1 / L2 / R) | ❌ | ✅ |
| Reports in English **and Arabic** | ❌ | ✅ |

It also covers the classics: debuggable builds, backups, cleartext traffic, network security config, exported components, debug-signed releases, hardcoded secrets (redacted in the report), insecure storage, weak crypto, hardcoded keys/IVs, sensitive logs, WebView bridges, bundled `.env` files, ATS, entitlements, vulnerable dependencies (OSV) and more.

aegis has **no dependency on `package:analyzer`**: it uses its own Dart tokenizer, so it runs on any Dart 3 SDK and never conflicts with your app's dependencies.

## Install

aegis is a Dart command-line tool. It needs the Dart 3 SDK (the one inside Flutter is fine).

**1. Activate it** from [pub.dev](https://pub.dev/packages/aegis):

```bash
dart pub global activate aegis
```

Other sources, when you need them:

```bash
# A specific released version
dart pub global activate aegis 2.3.0

# Your local clone: every change in the clone is used right away, no reinstall
dart pub global activate --source path ~/path/to/aegis
```

Install it this way rather than with `dart compile exe`. A compiled executable
runs static audits, but it cannot locate the scripts bundled in the package, so
the runtime scenario (`--runtime-scenario`) and the automatic platform observers
of the probe are unavailable in it.

**2. Put `~/.pub-cache/bin` on your PATH** (once), so the shell finds `aegis`:

```bash
# zsh (macOS default); for bash use ~/.bashrc
grep -q 'pub-cache/bin' ~/.zshrc || echo 'export PATH="$PATH:$HOME/.pub-cache/bin"' >> ~/.zshrc
source ~/.zshrc
```

**3. Check it.**

```bash
aegis --version            # prints the installed version
dart pub global list       # shows where it was activated from
```

| Problem | Fix |
|---|---|
| `command not found: aegis` | `~/.pub-cache/bin` is not on your PATH (step 2), or `~/.pub-cache` was deleted: activate again (step 1). |
| `aegis --version` shows an older version than `dart pub global list` | An old compiled copy is cached. Run `dart pub global deactivate aegis`, delete `.dart_tool/pub/bin` in the aegis clone (for a path activation), activate again and `hash -r`. |
| Errors like `No such file or directory` for packages | The pub cache was cleaned. Run `dart pub get` in the aegis clone, then activate again. |

Update: run `dart pub global activate aegis` again (a path activation needs nothing). Uninstall: `dart pub global deactivate aegis`, and `aegis setup --remove` first if you installed the probe tools.

## Quick start

In your Flutter project (after `flutter pub get`):

```bash
aegis init                 # 1. once per project: asks what kind of app it is, writes aegis.yaml
aegis setup                # 2. choose Android, iOS or Both for this machine
aegis run                  # 3. choose code, apk, aab or ipa, then audit
```

**Don't skip environment setup.** Choose Android in `aegis setup`, or run `aegis setup --android`, to prepare both Android emulators that `aegis run --mode apk|aab` uses to check whether your app's anti-tampering actually reacts (rules AEG-R01..R04). Without it, the APK/AAB gets the static checks only and the report says the probe was skipped. It installs only what's missing, so running it again is harmless; `aegis doctor` shows what's there. Details in [The resilience probe](#the-resilience-probe).

`aegis run` prints the report, writes `build/aegis-report.html` and opens it in your browser (`--no-open` to skip; it never opens in CI). It also saves a short PDF (the score, category scores and open findings) named after the mode, MAS profile and date, for example `build/apk-L2+R-2026-11-12.pdf` (see [PDF report](#full-control-ci)). Choose what to audit with `--mode`:

| Command | Audits |
|---|---|
| `aegis run` | Asks which mode to audit: `code`, `apk`, `aab` or `ipa` |
| `aegis run --mode code` | Dart code, your git/path packages, Android and iOS configuration |
| `aegis run --mode apk` | the code + the APK at `apk:` in aegis.yaml + the resilience probe on it |
| `aegis run --mode aab` | the code + the AAB at `aab:` in aegis.yaml, with a resilience probe when a matching signed APK is supplied |
| `aegis run --mode ipa` | the code + the IPA at `ipa:` in aegis.yaml, with the iOS resilience probe |

There is no `all` mode and no automatic artifact-priority selection. Without
`--mode`, an interactive terminal offers the four choices (names or numbers).
In CI/non-interactive use, specify a mode, for example
`aegis run --mode apk --strict --no-open`; omitting it exits with code `2`
before any audit or probe. To choose once, set `mode: apk` in `aegis.yaml`: then
`aegis run` alone is enough, and `--mode` overrides it. `--apk`/`--ipa` path overrides also require an explicit
mode and must match its platform; `code` does not accept a binary override.
`aegis run --help` and `--version` do not ask for a mode. The plain `aegis`
command retains its existing CI behavior.

For `ipa`, runtime tests require a second explicit choice: **iOS Simulator** or
**a physical iPhone/iPad**. `aegis run --mode ipa` asks, unless you choose it once in
`aegis.yaml` or on the command line:

```yaml
mode: ipa
ios_target: simulator          # or device
ipa: build/ios/ipa/app.ipa
ios_simulator: <booted-simulator-udid>
```

```bash
aegis run                                      # with the settings above
aegis run --mode ipa --ios-target simulator    # the same, without them
aegis run --mode ipa --ios-target device
```

The selected environment uses only its own YAML settings. Simulator needs
`ios_simulator` (and optionally the Simulator app/build settings); a physical
device needs `ios_control_device` and any relevant jailbreak/re-signing options.
Both groups may be configured, but only one is used per run. Missing settings
produce an incomplete probe instead of falling back to the other environment.
Conflicting command-line target options are rejected. `--no-probe` runs static
IPA checks only and does not ask for a runtime target. The standalone `probe`
command also accepts `--ios-target`; without it, the target
follows from the options given, then `ios_target`, then the other settings.

The APK/AAB path is yours to set, relative to the project, because build names change with flavors and versions; aegis never guesses one from `build/`:

```yaml
# aegis.yaml
apk: build/app/outputs/flutter-apk/app-prod-release.apk
aab: build/app/outputs/bundle/prodRelease/app-prod-release.aab
```

`--mode apk` or `aab` without that line, or with a file that isn't there, stops with the line to add or the build command to run.

Terminal messages, menus and console summaries are always in English. HTML and Markdown report files follow `lang:` in aegis.yaml (or `--lang`), else your system language. If `~/.pub-cache/bin` is not on your PATH, add `export PATH="$PATH:$HOME/.pub-cache/bin"` to your shell profile.

### Selecting the setup platform

```bash
aegis setup                 # interactive menu: Android / iOS / Both
aegis setup --android       # Android only: two AVDs, Frida/server and bundletool
aegis setup --ios           # iOS only: Xcode check, Frida and device/Simulator Gadgets
aegis setup --both          # Android first, then iOS
```

Each platform is checked and prepared independently. Both runs Android first;
iOS failures never undo Android preparation. On a known non-macOS host, Android
still runs and iOS is reported as unsupported. If OS detection is unavailable,
Android runs first and the iOS tool checks run afterward. A partial or failed
setup returns exit code `1`, with a separate result for each requested platform.

In CI or a non-interactive shell, specify the platform, for example
`aegis setup --android --yes` or `aegis setup --both --yes` on macOS. `--yes`
only skips installation confirmation; it does not choose a platform. Missing or
conflicting platform flags in non-interactive use return exit code `2` before
installation. Use one selector at a time; use `--remove` separately.

The iOS setup installs probe tools; Xcode and an iOS Simulator runtime must
already be installed, and the dedicated Simulator must be created/booted and
selected in `aegis.yaml`. It does not change macOS security settings or install
Android components. Python/Frida are shared prerequisites and are reused when
already present.

## The resilience probe

With an APK, `aegis run` runs the resilience probe and includes its observations in the audit. The probe uses a dedicated Android emulator and first checks whether the original APK can launch and stay alive. Each check requires evidence that its condition was applied.

| Id | Condition | MASVS · Related MASTG reference |
|---|---|---|
| AEG-R01 | Root available on a separate emulator | RESILIENCE-1 · TEST-0325 |
| AEG-R02 | Frida attached to the app | RESILIENCE-4 · TEST-0341 |
| AEG-R03 | JDWP debugger attached to a debuggable APK | RESILIENCE-4 · TEST-0353 |
| AEG-R04 | APK installed with a different signing certificate | RESILIENCE-2 |
| AEG-R05 | iOS: the app keeps running on a jailbroken device | RESILIENCE-1 |
| AEG-R06 | iOS: the app keeps running with Frida attached | RESILIENCE-4 |
| AEG-R07 | iOS: the app keeps running with a debugger attached | RESILIENCE-4 |
| AEG-R08 | iOS: the app keeps running after being re-signed with another identity | RESILIENCE-2 |
| AEG-R09 | The server's TLS certificate swapped for another ([network test](doc/network-test.md)): Android and the iOS Simulator. Physical iPhone: with `--runtime-scenario` | NETWORK-1, NETWORK-2 |
| AEG-R10 | Runtime scenario: test secrets found in logs, files or storage after the scenario, with `--runtime-scenario` | STORAGE-2 |

The network test (`AEG-R09`) runs by itself and counts under every profile. To test certificate pinning too, name your own hosts in `aegis.yaml`: `network_test: {pinned_hosts: [api.example.com]}`. An app that calls them only after a login or other steps also needs a `flow`. See [the network test](doc/network-test.md).

The probe works with the APK as supplied. When the condition is verified and the same app process stays alive, the report records `notBlocked` with process scope. This is a finding under MAS-R and describes continued execution during the probe window. If Android records a fresh self-exit for the tested process after the condition, the probe records `blocked` with process scope. Optional app events extend the evidence to a particular operation. An unexplained process exit, conflicting events or a condition that could not be applied is inconclusive.

For a result about a specific operation, a test build can optionally emit a logcat event from the audited app process with the tag `AegisProbe` and the message `<check> blocked` or `<check> not-blocked`. Emit it after the tested operation is blocked or allowed. The check names are `root`, `hooking`, `debugger` and `repackage`. Use test-only instrumentation and avoid logging secrets. An explicit `not-blocked` verdict triggers a finding under a MAS-R profile.

By default, `aegis run` and `aegis probe` use `aegis-probe-control` for the control launch, JDWP and re-signing. They compare both AVDs for root and use `aegis-probe` for Frida, with a separate pre-attachment baseline on that device. Use `--control-avd` and `--root-avd` to override the defaults. Keep the two images and configurations comparable. The rooted AVD starts only for the root and Frida checks, so `aegis probe --only debugger` needs one emulator.

The probe needs a few tools. aegis finds them the way Flutter does and installs only what you don't already have:

```bash
aegis doctor               # lists each tool: present, aegis can install it, or install it yourself
aegis setup --android      # Android tools + both emulators + bundletool; --yes skips installation confirmation
```

`aegis setup --android` uses the Android SDK and JDK from your Flutter setup. It installs the emulator and the Google APIs and Google Play images through the SDK, reusing an Android 11–16 level you already have (preferring one with both images, then the newest) and downloading Android 14 only when there is none, then creates `aegis-probe` and `aegis-probe-control`. It also installs Frida and its server under `~/.aegis`. The Android SDK tools prompt for any required licenses. Repeat setup to install missing items. It includes bundletool for AAB/`.apks` support. `aegis setup --remove` removes Aegis tools and AVDs it created while retaining SDK packages and a manually created control AVD.

* Tools missing or the emulator unavailable: `aegis run` does the static checks only and the report says why the probe was skipped.
* `--no-probe` skips it on purpose (static checks only).
* When the probe finishes, it shuts down the emulators it started. One that was already running stays running. Set `keep_emulators: true` in `aegis.yaml` to keep them for the next run, which then skips the boot (about 30–60 s per emulator). They run headless, so close them with `adb -s <serial> emu kill` when you are done.
* Plain `aegis` (CI) never runs the probe, even with `--apk`.
* For an AAB, supply a signed APK or a bundletool-format `.apks` archive from the same build using `--probe-apk` or `probe_apk` in `aegis.yaml`. Aegis selects the first-install APKs for each emulator and installs its base and splits together. It checks the package name and version code of each selected APK and verifies that all selected APKs have the same signers. The probe covers first-install modules. For a Play release, use Play-signed artifacts and set `probe_cert_sha256` or `--probe-cert-sha256` to the **App signing key certificate** fingerprint (plain or colon-separated SHA-256 hex). The report lists the verified signer and the split files selected for each emulator. YAML paths are relative to the project, and CLI flags override YAML. Without a companion artifact, the AAB receives static checks and the runtime probe is incomplete.

For a device-specific download from Play Console, put the base APK and its splits from one device configuration in the same folder and pass that folder as `probe_apk`, for example `probe_apk: dist/play-splits`. Use a set compatible with both AVDs. Aegis verifies and installs the same preselected set on each emulator. [Play Console download instructions](https://support.google.com/googleplay/android-developer/answer/9844279)

`aegis probe` runs only the probe, on the same `apk:`/`aab:` (or a path you pass), and prints its result without a report: a quick check while you work on the protection. It reads the profile from the project's aegis.yaml (`--project`/`--profile` to override) and ends with a static line saying whether the build is obfuscated.

To exercise the real emulator with disposable test apps, set `ANDROID_SDK_ROOT` and `JAVA_HOME`, then run `bash tool/probe_smoke.sh`. Pass `debugger` or `hooking` to run one attachment check, or `paired` to exercise root and Frida on the two Aegis AVDs. Pass `run` to check the default APK and AAB audit paths. The `protected`, `protected-root` and `splits` modes exercise protection without AegisProbe events. The GitHub Actions `android-probe` job runs `protected-root` and `splits` on both AVDs.

## Full control (CI)

Plain `aegis` takes every setting as an option and only prints to the console unless asked, which is what CI scripts want:

```bash
aegis                                   # audit the current folder
aegis --profile banking --lang ar      # banking app, Arabic report
aegis -f console,html,sarif -o build/aegis
```

`-f/--format` picks the outputs: `console` (the terminal), `html` (a page to open in a browser), `pdf`, `md`, `json`, `sarif` (code-scanning dashboards), `azure` (Azure Pipelines annotations), `gitlab` (a GitLab Code Quality report, `<output>.gitlab.json`) and `bitbucket` (a Bitbucket Code Insights report, `<output>.bitbucket-report.json` and `<output>.bitbucket-annotations.json`). `-o/--output` is the file name without extension (default `aegis-report`). `-v/--verbose` lists every finding in the console instead of the first five per rule, and the rules that did not apply, and `--no-color` turns off colors (they are also off when the output isn't a terminal).

**PDF report.** `pdf` (on by default for `aegis run`) writes a short version of the report to `<mode>-<profile>-<date>.pdf` in the same folder, for example `code-L1-2026-11-12.pdf`. It has the score with its category scores and the open findings only: the new ones and, with a baseline, the ones already known, each with its locations, why it matters and how to fix it. Coverage, probe results, passed checks and manual checks are in the HTML report. A second audit on the same day with the same mode and profile replaces it. aegis prints it with Chrome, Edge, Chromium or Brave in headless mode; set `AEGIS_BROWSER` (or `CHROME_PATH`) to use another Chromium-based browser. On Linux as root, as in most CI containers, it starts the browser with `--no-sandbox`, which Chrome needs there. Without one, the other reports are still written and aegis says why the PDF was skipped.

**Client report.** `client_report: true` in `aegis.yaml` also writes, with every audit, a short report for a client or a reviewer, for example before a penetration test: `client-<mode>-<profile>-<date>.pdf` in the folder of the other reports, in the language of the reports. It says what was audited, that it is not a security certificate, the score, the result for each MASVS control, every open problem with its places, the accepted exceptions with their reason and end date, how many findings are hidden without a reason, the checks turned off, and what was not checked: incomplete checks, controls no check covers, and what a person has to review. It has no code snippets, so no secret can end up in it. Without a browser it is written as HTML, and aegis says why. It is off by default; `aegis init` writes `client_report: false`. The GitHub Action uploads it with the other reports.

## Commands

Run `aegis --help`, or `aegis <command> --help`, for every option. Options go after the command: `aegis run --fail-on high`.

| Command | What it does |
|---|---|
| `aegis init` | Once per project: asks what kind of app it is and writes `aegis.yaml` (`--profile`, `--lang` to skip the questions, `--force` to overwrite). |
| `aegis setup` | Choose Android, iOS or Both. Use `--android`, `--ios` or `--both` to select directly; `--yes` confirms installation, `--remove` uninstalls Aegis tools. |
| `aegis doctor` | Lists the tools the probe needs and whether each is present. Changes nothing. |
| `aegis run` | Audits with the settings in `aegis.yaml`, prints the report, writes `build/aegis-report.html` and opens it, and saves the score and open findings as `build/<mode>-<profile>-<date>.pdf`. |
| `aegis run --mode code\|apk\|aab\|ipa` | What to audit (see Quick start); `mode:` in `aegis.yaml` sets it once. `apk`/`aab`/`ipa` select their respective YAML artifact paths. |
| `aegis run --no-probe` | Audit the APK/AAB without running the resilience probe. |
| `aegis run --runtime-scenario` | Also execute the `runtime_security` scenario from `aegis.yaml`. Its command and tool paths come from the project, so they never run without this flag. |
| `aegis run --no-open` | Don't open the HTML report in the browser. |
| `aegis run --lang ar` / `--profile banking` | Override aegis.yaml for this run. |
| `aegis run -f console,html,pdf,md,json,sarif` | Choose the report formats (`run` defaults to `console,html,pdf`). |
| `aegis fix AEG-A02` | Fixes one rule's findings, after showing the change and asking (see [Automatic fixes](#automatic-fixes)). |
| `aegis fix --all` | The same for every finding that has an automatic fix. |
| `aegis probe` | Only the resilience probe, on `apk:`/`aab:` or a path you pass (`--only root,hooking,network`, `--project`, `--profile`). |
| `aegis [path] [options]` | Full control for CI: console only unless `-f`, never runs the probe. |
| `aegis --apk app-release.apk` | CI: also audit a built APK or AAB. |
| `aegis --update-baseline` | Accept today's findings; later runs fail only on new ones. |
| `aegis --list-rules` | Lists every rule with its MASVS control. |

Exit codes are `0` for success, `1` for findings at or above `fail_on` or a score below `min_score`, and `2` for invalid input or an incomplete audit in `--strict` mode. Reports list incomplete checks separately. An audit with zero completed rules cannot get a score of 100. Use `--strict` in CI when the audit must complete. A requested probe that was skipped or left an applicable check inconclusive fails strict mode under any MAS profile. Explicit opt-outs such as `--offline` and `--no-probe` remain available.

## Automatic fixes

`aegis fix` changes the settings where one answer is right for every app. It edits configuration files only, never your Dart, Kotlin or Swift code.

```bash
aegis fix AEG-A02     # the findings of one rule; several ids work too
aegis fix --all       # everything in this table
```

| Rule | What it changes |
|---|---|
| `AEG-A02` | `android:allowBackup="false"` in the manifest |
| `AEG-A03` | Removes `android:usesCleartextTraffic="true"` |
| `AEG-A07` | Turns R8 on (`minifyEnabled`) in the release build type |
| `AEG-P10` | Adds `--obfuscate --split-debug-info=build/symbols` to release builds in CI files and scripts |

Run it in the project folder, or pass `--project`. It shows the lines that change and what can stop working because of them, and asks before it writes. Then it audits again: if a finding is still there or a new one appears, it puts the files back. Test a release build afterwards: no audit can tell whether R8 or obfuscation broke a feature.

In the HTML report, each of these rules has its command and a button that copies it.

It is meant for your machine: fix, test a release build, commit. Leave the audit to CI (`aegis --fail-on high`). A CI runner is deleted after the job, so a fix made there is lost unless the job opens a pull request with it, and a build from it would ship settings nobody reviewed.

`--apply` writes without asking, for scripts. It refuses files that git could not bring back, because they have uncommitted changes or are not in git; `--allow-dirty` changes them too. Two fixes in a row can touch the same file, so give the rules to one command: `aegis fix AEG-A02 AEG-A03 --apply`. Without a terminal and without `--apply`, the changes are only shown.

`--all` looks at the rules of your MAS profile, so `AEG-P10` needs MAS-R. Findings accepted with `aegis:ignore`, `ignore:` or `exclude:` are left alone; those in the baseline are fixed. The exit code is `0` when all was fixed, only shown, or there was nothing to fix, `1` when something you asked for was not fixed, and `2` for wrong usage.

## Scan the release APK or App Bundle

The source is only half the story. Values injected with `--dart-define`, permissions and components merged from plugins, the certificate that actually signed the build, and whether `--obfuscate` really happened are only visible in the compiled app:

```bash
flutter build apk --release
aegis --apk build/app/outputs/flutter-apk/app-release.apk        # source + APK
aegis /some/empty/folder --apk app-release.apk                   # APK only

flutter build appbundle --release
aegis --apk build/app/outputs/bundle/release/app-release.aab     # source + AAB
```

`--apk` takes an App Bundle too. aegis reads its protobuf manifest and resources, the code of the base and feature modules and the bundle signature. Two differences from an APK:

* **The certificate is your upload key.** Google Play re-signs what it installs with the app signing key, which is not in the bundle. If your RASP package compares signing certificates, give it the app signing key from Play Console too (`AEG-M04`).
* `BUNDLE-METADATA/` (R8 mapping, native debug symbols) goes to Play only and is not scanned.

Findings use APK-style paths (`app-release.aab!/AndroidManifest.xml`), so a baseline made from an APK also matches the AAB.

With both, aegis compares them and does not count a problem twice: if `android:debuggable` is already reported from your source manifest, the APK rule stays quiet; if it only appears in the APK, the finding says a library or build variant added it.

The report also prints the **signing certificate SHA-256 in Base64**, the form RASP packages usually take it in.

| Id | Rule (APK) | MASVS |
|---|---|---|
| AEG-B01 | Debug (JIT) Flutter build shipped (`kernel_blob.bin`) | RESILIENCE-4 |
| AEG-B02 | Final manifest is debuggable | RESILIENCE-4 |
| AEG-B03 | Final manifest / network config weakens backup or TLS | NETWORK-1 |
| AEG-B04 | Exported component without permission in the final manifest (marked when a library added it) | PLATFORM-1 |
| AEG-B05 | Sensitive permissions added by libraries | PRIVACY-1 |
| AEG-B06 | Secrets in libapp.so, dex, the resource table or assets (catches `--dart-define`) | STORAGE-1 |
| AEG-B07 | Dart code not really obfuscated | RESILIENCE-3 |
| AEG-B08 | Secret files inside flutter_assets | STORAGE-1 |
| AEG-B09 | Signed with the Android debug certificate | RESILIENCE-2 |
| AEG-B11 | Old targetSdk / minSdk in the final manifest | CODE-1 |
| AEG-B12 | Native libraries in the APK without hardening: executable stack, writable and executable segments, no RELRO or BIND_NOW (when they have relocations), not position independent, debug sections, unsafe search paths | CODE-4 |
| AEG-B13 | Chucker, Stetho, Flipper or LeakCanary inside the APK (not their no-op versions) | RESILIENCE-4 |
| AEG-B14 | Outdated C libraries inside the APK: end-of-life OpenSSL (supported: 3.5 until 2030-04-08, 4.0 until 2027-05-14, 4.1 until 2027-11-23, compared with the audit's date), zlib before 1.2.13, libpng before 1.6.37, libcurl before 8.4.0, SQLite before 3.39.2 (dated by its source id); `libflutter.so` is skipped | CODE-3 |
| AEG-B15 | APK signed with the v1 scheme only while supporting Android before 7.0 (Janus); app bundles are skipped | RESILIENCE-2 |
| AEG-B16 | FileProvider paths in the APK's merged resources that share the whole storage (also paths added by libraries) | PLATFORM-1 |
| AEG-B17 | App classes in the APK that create a `DexClassLoader` or `InMemoryDexClassLoader` (Play services, Firebase, AndroidX and Flutter are listed, not reported; classes R8 renamed get their names from `mapping.txt` next to the APK or in Gradle's `outputs/mapping/`, otherwise from the package names they use, and are listed for review when there is no clue) | CODE-4 |

aegis reads APKs and AABs itself (zip, binary XML, protobuf XML, v1/v2/v3 signatures) in pure Dart, with no external tools.

## iOS IPA audit and resilience probe

`aegis --ipa path/to/app.ipa` audits the packaged application, with source checks when a Flutter or native iOS project is supplied. It reads the final `Info.plist`, Mach-O architecture and entitlements, and checks ATS, file sharing, debug permissions and potential bundled secret files. On macOS it uses Apple `codesign` to verify the app and nested code. Other hosts report signature verification as incomplete. [Apple code-signing documentation](https://developer.apple.com/documentation/technotes/tn3125-inside-code-signing-provisioning-profiles)

```yaml
ipa: build/ios/ipa/app.ipa
ios_control_device: <stock-device-udid>
ios_jailbreak_device: <jailbroken-device-udid>
ios_resigned_ipa: build/ios/ipa/app-resigned.ipa
```

Run `aegis run --mode ipa --ios-target device --strict` for the combined report or `aegis probe path/to/app.ipa --only debugger` for one runtime check. CLI flags `--ios-control-device`, `--ios-jailbreak-device` and `--ios-resigned-ipa` override YAML. Use `xcrun devicectl list devices` to find the device identifier. The devices must be available to Xcode, unlocked, and provisioned for the test app. Use dedicated devices. Aegis refuses to replace an existing installation of the same bundle ID and removes the test installation afterward. [Xcode device setup](https://developer.apple.com/documentation/Xcode/running-your-app-on-simulated-or-physical-devices)

For Frida on a regular iPhone or iPad, configure `ios_control_device` alone and connect it over USB with Developer Mode enabled. Export a Development IPA for that device with `get-task-allow` enabled. Flutter supports `flutter build ipa --export-method development`. Run `aegis doctor --ios` to check the Mac tools and `aegis setup --ios` to install the pinned Frida client and iOS Gadget. Run `aegis probe path/to/app.ipa --only hooking` for Frida alone. Aegis uses Frida's injection through the iOS debugger service and verifies that a script runs inside the observed PID. The verdict applies to that Development build. [Flutter export options](https://docs.flutter.dev/deployment/ios#add-an-app-bundle) · [Frida iOS setup](https://frida.re/docs/ios/)

* **Jailbreak** uses a separate USB-connected jailbroken device. Install `iproxy` from libusbmuxd and configure key-based root SSH on device port 22. Register the device's independently verified SSH host key under `aegis-<hardware-UDID>` in `known_hosts`. Aegis verifies UID 0 through the selected USB device. When `ios_jailbreak_device` is set, the Frida check also uses that device and needs a compatible `frida-server`. Aegis uses `~/.aegis/venv/bin/python` when available. [Frida iOS setup](https://frida.re/docs/ios/)
* **Debugger** uses LLDB and verifies it attached to the observed PID.
* **Signing identity change** requires a second unencrypted IPA exported from the same build with a different valid Apple signing certificate. Both exports must install on the stock device. Aegis compares payload files with signing data removed before attempting the alternate install. Rejection by iOS during install is reported as incomplete.

### Device-independent iOS binary checks

Every IPA audit also inspects the packaged executable, bundled frameworks,
`.dylib` libraries and app extensions locally. No iPhone, Simulator, MobSF server
or extra dependency is needed for these checks:

* `AEG-I07`: missing `MH_PIE` on executable slices; shared libraries are excluded.
* `AEG-I08`: executable-stack requests or initial writable+executable segment permissions.
* `AEG-I09` (MAS-R): retained source debugging entries (`N_STAB`); ordinary exports and the linker strip marker are excluded.
* A separate **iOS static binary analysis** section inventories jailbreak,
  debugger, Frida/hooking and signing-related references, plus stack-canary and
  ARC symbol references. It reports the binary, architecture and evidence source.
  `sysctl`, for example, can be used for ordinary system information. A Frida
  reference can belong to instrumentation. Neither establishes anti-debugging
  or anti-Frida protection.

```bash
aegis run --mode ipa --no-probe
```

This still produces the static checks and evidence inventory without asking for
an iOS target. Normal IPA runs include the same analysis alongside their selected
runtime tests. HTML, Markdown and JSON include the new section; JSON uses
`iosStaticAnalysis` with `runtimeVerified: false`. The terminal remains English.
The new concrete build findings participate in the usual profile, rule override,
score and `--strict` handling. The reference inventory does not change scoring
or turn `AEG-R05`–`AEG-R08` into passes.

The built-in reader also extracts Objective-C class/category names, instance and
class methods, protocol requirements and adopted-protocol relationships. Swift
context descriptors provide module-qualified classes, structs, enums and protocols;
`__swift5_typeref` is parsed with awareness of embedded symbolic references, rather
than splitting pointer payloads at zero bytes. Simple Swift nominal type symbols
are demangled internally. Complex function/generic/substitution manglings remain
searchable in their original form and are reported as a limitation.

JSON includes `binaries[].slices[].metadata.entries` with kind, name, owner where
known, originating section and slice-relative byte offset (symbol-table name
references have no byte offset). HTML/Markdown summarize counts and show matching
protection references with their owners. Name strings and protocol requirements
are distinguished from class/method definitions. These are metadata relationships,
not recovered source, method bodies, call graphs, or Flutter Dart AOT decompilation.
The expanded jailbreak/integrity reference patterns remain informational.

No external backend, `class-dump`, server, subprocess tool or additional install
is used. Supported layouts include 32/64-bit and both endiannesses, absolute and
relative Objective-C method lists, and dyld chained rebase formats 2 and 6.
Unsupported chained formats (including arm64e authenticated pointers), external
bindings, malformed/cyclic metadata and unsupported Swift descriptor versions are
reported as limited. Metadata work is bounded to 30,000 entries and 2,000,000
reader operations per slice, with 4 KiB strings and 32-level context ancestry.
Encrypted metadata is skipped. Original symbol/string analysis remains available.
The implementation follows the published
[Objective-C runtime layouts](https://github.com/apple-oss-distributions/objc4/blob/main/runtime/objc-runtime-new.h),
[Swift metadata ABI](https://github.com/swiftlang/swift/blob/main/include/swift/ABI/Metadata.h),
[Swift mangling ABI](https://github.com/swiftlang/swift/blob/main/docs/ABI/Mangling.rst)
and [dyld fixup layouts](https://github.com/apple-oss-distributions/dyld/blob/main/include/mach-o/fixup-chains.h).

Presence of a symbol or string is **not proof that protection executes**, and
absence is **not proof that protection is missing**. Encryption, missing symbol
tables, malformed files and analysis limits are reported explicitly. FairPlay
ciphertext is not scanned as plaintext. Inspecting a signature blob is separate
from `AEG-I05` cryptographic verification and from testing the app's reaction to
re-signing. Header permissions do not prove the operating system's runtime
memory policy. ARC and canary references do not prove protection of every function.

The review used [MobSF's Mach-O analysis](https://github.com/MobSF/Mobile-Security-Framework-MobSF/blob/master/mobsf/StaticAnalyzer/views/common/binary/macho.py)
and [iOS binary rule matcher](https://github.com/MobSF/Mobile-Security-Framework-MobSF/blob/master/mobsf/StaticAnalyzer/views/ios/binary_rule_matcher.py)
to identify coverage gaps. The implementation is independent Dart code using
[Apple's Mach-O layout](https://github.com/apple-oss-distributions/xnu/blob/main/EXTERNAL_HEADERS/mach-o/loader.h).
MobSF's [iOS dynamic setup](https://github.com/MobSF/docs/blob/master/dynamic_analyzer_docker.md)
documents Corellium or a jailbroken device; it does not establish full jailbreak
or Apple signing-identity enforcement tests on Xcode Simulator. Aegis's existing
partial Simulator results keep their limitations.

### Automatic platform protection checks

`AEG-P11`, `AEG-N05`–`AEG-N07`, `AEG-I12` and `AEG-A14` add screen,
backup, key-access/biometric, Universal Links, WebView and Android tapjacking
inspection. They require no app-specific configuration or credentials. Existing
`run` probes collect available launch-time metadata, including a separate iOS
Simulator observer and an Android synthetic security-filter comparison when
instrumentation is available. Static references and partial runtime observations
remain distinct; unknown screens or unexercised behavior do not pass.
See [exact coverage, limits and safety](doc/platform-protection.md).
Without a requested runtime observation they are evidence only: outside the
score, never a pass, and not an incomplete audit. A concrete finding still fails
the rule, and a requested observation that did not finish stays incomplete under
`--strict`.

### iOS Simulator

Run `aegis setup --ios` once and boot a dedicated iOS Simulator. Get its UDID with `xcrun simctl list devices booted`. From a Flutter project, `run` builds the Simulator app automatically when it is missing or its identity, version, build number, or platform does not match the IPA. A matching existing app is reused. The build uses `flutter build ios --simulator --debug` with the IPA version and build number; the generated app is verified before installation.

```yaml
ipa: build/ios/ipa/app.ipa
ios_simulator: <booted-simulator-udid>
# Optional; run also finds Flutter's generated Simulator app automatically.
ios_simulator_app: build/ios/iphonesimulator/Runner.app
# Set once for projects using custom build inputs:
# ios_simulator_flavor: prod
# ios_simulator_target: lib/main_prod.dart
```

For Flutter, automatic building requires the source project, Flutter SDK and Xcode dependencies. It respects the project's FVM/Flutter SDK, previous `FLUTTER_TARGET` and `DART_DEFINES`, and `flutter.default-flavor`; a matching local Xcode archive can supply the flavor. Use `ios_simulator_flavor` and `ios_simulator_target` to override these inputs. Build output is saved to `.dart_tool/aegis/ios-simulator-build.log`; a failed or mismatched build leaves the runtime checks incomplete. A configured `.app` path is tried first, then Flutter's generated output. Native Xcode projects also build automatically with `xcodebuild`; IPA-only audits without source still need `ios_simulator_app`. See [native projects](doc/native-projects.md) for discovery, scheme overrides and source-scan limits. Matching version metadata does not prove identical source or protection settings: runtime results describe the Simulator debug build, while static checks describe the original IPA. [Flutter iOS build modes](https://docs.flutter.dev/testing/build-modes) · [Flutter flavors](https://docs.flutter.dev/deployment/flavors-ios)

When `ios_simulator_flavor` or `ios_simulator_target` is explicitly set, an
automatically discovered product is reused only if its recorded Aegis build
inputs and full product-content fingerprint match. Otherwise it is rebuilt and the verified inputs are recorded for
later reuse. An explicitly supplied, matching `ios_simulator_app` remains the
artifact selected by the user; build options apply when a build is needed.

`aegis run --mode ipa --ios-target simulator` audits the IPA statically and runs LLDB and Frida on the Simulator build. `--ios-simulator` and `--ios-simulator-app` override the YAML fields. Use `--ios-target device` to choose the physical-device environment; conflicting CLI options are rejected. For just Frida, run `aegis probe path/to/app.ipa --only hooking` with the Simulator configured. The Simulator uses a separately pinned Frida Gadget `16.5.9`, loaded at app launch. Aegis verifies a fresh script response from the observed PID. `run` also executes two partial Simulator experiments automatically:

* **Jailbreak file indicators:** a temporary native helper simulates Cydia/MobileSubstrate and `/var/jb` paths through `NSFileManager.fileExistsAtPath` and libc `access/stat/lstat`. It first runs a control with the same helper and indicators disabled, then verifies helper self-tests in the observed PID and records queried paths and process behavior. Direct syscalls, URL schemes, kernel state and sandbox escape are outside this test. A normal exit after querying an indicator can establish a partial process reaction; unexplained crashes remain inconclusive. Zero recorded queries is explicitly reported and does not establish that the IPA has no jailbreak protection.
* **Ad-hoc signing metadata:** a disposable copy of the matching Simulator `.app` receives a different CodeDirectory identifier. Aegis verifies the signature/hash change, unchanged unsigned payload and the installed signature before observing the app. The original `.app` and IPA are left intact. This tests neither a different Apple certificate/Team ID nor provisioning or App Store validation.

Reports show an explicit **Simulator-scoped verdict** and a red/green/inconclusive mark from the observed behavior. Continued execution produces a scoped AEG-R05/AEG-R08 finding and affects the score/fail-on policy; it does not claim that the device IPA lacks protection. JSON `status` is the observed Simulator verdict, with `partialStatus`, `scope: ios-simulator`, `coverage: partial`, `fullConditionStatus: inconclusive` and limitations retained. Full MASVS coverage is not granted and `run --strict` remains incomplete. Simulator builds can disable protections present in device builds. These experiments do not change macOS SIP, AMFI or Research Guests settings. [Simulator Gadget compatibility](https://github.com/frida/frida/issues/3551)

The Simulator run also swaps the TLS certificate of each server the app calls (`AEG-R09`), with nothing to set up. Name your own hosts in `network_test: pinned_hosts` to test pinning too. See [the network test](doc/network-test.md).

The iOS probe uses fresh application-console output. An app can report `AegisProbe <check> blocked` or `AegisProbe <check> not-blocked` on stdout after applying its policy, with `jailbreak`, `hooking`, `debugger` or `repackage` as the check. Flush stdout before exiting. A normal exit confirmed by LLDB after debugger attachment, or the same PID remaining alive after a verified condition, provides process-level evidence. An unexplained exit or an unverified condition is inconclusive and fails `--strict`.

To verify automatic Flutter builds, changed IPA build numbers, and reuse with real LLDB/Frida probes, run `bash tool/ios_simulator_build_smoke.sh <booted-simulator-udid>` after `aegis setup --ios`. This creates a temporary Flutter project and a synthetic IPA metadata fixture, and retains reports/logs in the printed temporary directory.

For disposable positive and negative controls of the partial experiments, run `AEGIS_SMOKE_PARTIAL_ONLY=1 AEGIS_SMOKE_IOS_FRIDA=1 bash tool/ios_probe_smoke.sh <booted-simulator-udid>`. The jailbreak positive controls exit after real NSFileManager/POSIX indicator queries without app-event markers; the signing positive control explicitly reports the modified CodeDirectory.

For a disposable test of IPA parsing and LLDB attachment, run `bash tool/ios_probe_smoke.sh <booted-simulator-udid>` on macOS. Set `AEGIS_SMOKE_IOS_FRIDA=1` after `aegis setup --ios` to require a verified Frida result in the combined report.

## MAS profiles

| Profile | For | Presets |
|---|---|---|
| `l1` | every app (default) | `standard`, `basic` |
| `l2` | apps with high-risk sensitive data | `sensitive`, `health` |
| `l1+r` | apps whose business is at risk from tampering (games, media) | `game`, `media` |
| `l2+r` | banking, payments, government | `banking`, `fintech`, `payments`, `government` |

The profile decides which rules run and how severe some findings are. For example, data in SharedPreferences is *medium* for L1 and *high* for L2, and certificate pinning is only required from L2.

## Cross-platform source projects

`aegis run /path/to/project --mode code` discovers React Native/Expo JavaScript
and TypeScript (`.js`, `.jsx`, `.ts`, `.tsx` and module variants), plus KMP shared
and target Kotlin source sets. The same JS/TS checks work on Ionic/Capacitor,
NativeScript and Cordova source trees, including first-party monorepo packages.
Native Android/iOS configuration and bridge sources are inspected alongside them.
No npm install or Gradle execution is needed for source scanning.

The report includes a source inventory and explicit unsupported-input coverage.
These are scoped lexical checks, not complete framework, dependency or runtime
analysis. C#/F#/C++/QML and Vue/Svelte single-file components are currently reported
as unsupported, not silently passed. See [cross-platform coverage](doc/cross-platform.md).

## Native Android and iOS projects

`aegis run --mode code` also scans Kotlin, Java, Swift and Objective-C projects without `pubspec.yaml`. Native Xcode projects can automatically build the matching Simulator `.app` for `aegis run --mode ipa --ios-target simulator`. [Supported checks, setup and limitations](doc/native-projects.md).

## Score

An incomplete audit, or a MAS-R audit where the resilience probe did not run, labels its score **Provisional — some protections have not been verified** beside the number in HTML, Markdown and terminal output. A high provisional score uses a warning color instead of green; verified high/critical failures stay red and retain their full penalty. JSON exposes `score.provisional` and SARIF exposes `properties.scoreProvisional`. This does not change numeric scoring, `--min-score`, or `--strict`; even a completed audit only covers the selected scope, not every possible protection.

Two rules, applied to every failing rule (known baseline findings included):

**1. The worst open problem decides the band and the grade.**

| Worst open problem | Score | Grade |
|---|---|---|
| none, or only `info` | 100 | A |
| low | 90–99 | A |
| medium | 70–89 | B (80+) / C |
| high | 40–69 | D |
| critical | 0–39 | F |

No number of healthy checks can lift a high problem out of D, and fixing the last problem of a severity always moves the score up a band. An `info` finding, such as a rule you set to `info` in `aegis.yaml`, is listed but costs nothing. This is how SonarQube rates security (worst issue decides) and how SSL Labs caps grades.

**2. Inside the band, every open problem costs points.** Each failing rule adds a penalty (critical 10, high 6, medium 3, low 1; ×1.4 for 3 findings of the same rule, up to ×2), and

```
score = band start + band width × e^(−penalty / 20)
```

So two apps with the same high problem but a different number of other problems get different scores, more problems always mean a lower score, and fixing anything never lowers it.

Example (a real app, source only): under L2+R it has two high problems, four medium and two low → **47 (D)**; under L1 only one high and one low are in scope → **58 (D)**. Fixing the two high problems gives **80 (B)** under L2+R; fixing the high one under L1 gives **99 (A)**.

Every report also says which rules keep the score in its band, what it becomes once they are fixed, and the single fixes worth most points. Each MASVS category is scored with the same formula, so a category's number and colour agree (a category with a high problem is red). Every report shows **MASVS coverage** and a list of **manual checks** (backend authorization, server-side attestation verification, …) so a clean score is never mistaken for a secure app.

## Configuration — `aegis.yaml`

`aegis init` writes every supported YAML setting as an editable key, including audit policy, artifacts, AAB probe settings, and physical iOS/Simulator settings. Known defaults are filled in; unknown paths use `<path-to-file>` and device IDs, flavors, and fingerprints have named placeholders. Replace only the values you need. Unfilled `<...>` placeholders are treated as unset, so optional targets stay inactive and automatic Simulator building remains available. `min_score: null` disables the optional score threshold. An unknown setting or a value that isn't valid stops aegis with exit code `2`, so a typo such as `fial_on: high` can't turn a CI check off unnoticed. Existing files are preserved unless you explicitly use `aegis init --force`.

```yaml
profile: banking       # l1, l2, l1+r, l2+r or a preset
lang: ar               # en | ar
fail_on: high          # exit 1 on high or critical findings
min_score: 70          # exit 1 below this score
exclude:
  - lib/generated/**
rules:
  AEG-D07: false       # disable a rule
  AEG-C02: medium      # change a severity
ignore:                # accepted problems, see "Exceptions" below
  - rule: AEG-P07
    until: 2027-03-01  # reported again from this day
    reason: Pinning comes with the new server
scan_packages: true    # also scan git/path dependencies (default)
private_packages:      # names never sent to OSV or pub.dev, see below
  - com.acme.*
package_mirrors:       # hosts that mirror pub.dev or npm, see below
  - artifacts.example.com
baseline: aegis-baseline.json   # default; see "Baselines"
mode: apk              # what aegis run audits without --mode: code, apk, aab or ipa
apk: build/app/outputs/flutter-apk/app-release.apk          # for aegis run --mode apk
aab: build/app/outputs/bundle/release/app-release.aab       # for aegis run --mode aab
# probe_apk: dist/app-release.apks                        # signed .apk, .apks, or APK directory for an AAB
# probe_cert_sha256: "<app signing certificate SHA-256>"
# network_test:                                          # see doc/network-test.md
#   pinned_hosts: [api.example.com]                      # your hosts that use certificate pinning
#   flow: test/login_flow.yaml                           # Maestro flow, if they need steps first
keep_emulators: false  # true keeps the probe's emulators running for the next run
client_report: false   # true also writes a report for a client or a reviewer, see "Client report"
custom_rules:          # your own checks, see "Custom rules"
  - id: X-HTTP-URL
    title: Plain HTTP URL
    severity: medium
    pattern: "http://(?!localhost)"
    message: "Plain HTTP URL: {match}"
    fix: Use https.
```

**Your own packages are scanned too.** Many apps keep auth, networking and storage in internal packages pulled in as git or path dependencies. aegis reads `.dart_tool/package_config.json` (run `flutter pub get` first) and scans the Dart code of every git and path dependency, listing them under "Packages scanned"; findings point to `package:<name>/...`. pub.dev packages are not scanned. Turn this off with `scan_packages: false`.

**Private packages stay private.** To find known vulnerabilities, aegis sends the name and version of each dependency to [OSV](https://osv.dev) (`AEG-C01`), and asks pub.dev about direct ones (`AEG-C03`). Packages that a lock file says come from another host than the public ones (pub.dev, npm, their public mirrors, and GitHub, GitLab and Bitbucket for Swift) are not sent. The report says how many there are and from which hosts, since they are not checked either. Two settings cover what a lock file can't tell:

* `private_packages`: names that are never sent, with `*` for any text (`acme_*`, `@acme/*`, `com.acme.*`). Use it for private Maven libraries, as Gradle files don't say which repository a library comes from, and for private packages on npmjs.com.
* `package_mirrors`: hosts that serve the packages of pub.dev or npm, such as a company proxy. Their packages are looked up, except those in `private_packages`.

`--offline` sends nothing and skips the check.

### Exceptions

Suppress a single finding with a comment on the same line or the line above (works in Dart, XML and Gradle files):

```dart
const devUrl = 'http://10.0.0.5/api'; // aegis:ignore AEG-D02
```

Use `// aegis:ignore-file AEG-D02` to suppress a rule for a whole Dart file. Suppressed findings are counted in every report.

XML allows no comment inside a tag. When aegis reports an attribute of a tag written on several lines, as in the manifest of `flutter create`, put `<!-- aegis:ignore AEG-A02 -->` above the tag. It covers that tag only.

An exception can say why it is there and when it ends:

```dart
// aegis:ignore AEG-D02 until:2027-03-01 reason:"HTTPS on the test server is ticket 412"
const devUrl = 'http://10.0.0.5/api';
```

* `until:` is the day the finding is reported again (`YYYY-MM-DD`, in the audit machine's time zone). It then counts in the score and for `--fail-on` like any other finding, and the report says that its exception ended. A date that can't be read hides nothing, and the report says so.
* `reason:` is free text. Put it in quotes when something follows it.
* Both are optional, work in every file `aegis:ignore` works in, and also with `aegis:ignore-file`. Comments without them hide the finding for good, as before.
* The console, HTML and Markdown reports list these exceptions under "Accepted exceptions", the first to end first; the JSON report has them in `ignored`. The PDF has only open findings, as always.

A finding about the whole project, such as `AEG-P07` (no certificate pinning), has no line to comment on. Accept it in `aegis.yaml`:

```yaml
ignore:
  - rule: AEG-P07
    until: 2027-03-01
    reason: Pinning comes with the new server
```

* An entry needs `until:`, `reason:` or both. A date that isn't one, or an unknown setting, stops aegis with exit code `2`.
* It covers every finding of the rule, new ones too. For a rule that reports lines, such as `AEG-D02`, a comment on the line is safer.
* Until the date, the rule counts as turned off: it is neither failed nor passed, and the reports list it under "Accepted exceptions". To turn a rule off for good, use `rules: {AEG-P07: false}`.

### Custom rules

Teams can add their own checks under `custom_rules:`. Each needs an `id` starting with `X-`, a `title`, a `severity`, a `message`, a `fix`, and either a `pattern` (a regex run on whole files) or a `call` (a Dart function or method name):

```yaml
custom_rules:
  - id: X-HTTP-URL
    title: Plain HTTP URL
    severity: medium
    files: ["lib/**", "android/**/*.kt"]   # default: every text file (pattern) or every Dart file (call); node_modules, Pods, .git and build are never read
    pattern: "http://(?!localhost)[\\w./-]+"
    message: "Plain HTTP URL: {match}"
    fix: Use https.
  - id: X-LAUNCH-EXTERNAL
    title: Links opened in another app
    severity: low
    call: launchUrl
    receiver: "^$"                          # optional regex on the receiver chain
    args:
      - name: mode                          # or index: 0
        matches: externalApplication        # also not_matches, or absent: true
    message: "{call}() opens the link in another app."
    fix: Open links in the in-app browser.
    masvs: MASVS-PLATFORM-2                 # optional; also cwe, description
```

`{match}` in the message is the matched text (or the call), `{call}` the call name. `title_ar`, `message_ar` and `fix_ar` give the Arabic report its own text. Custom findings appear in every report format, count in the score, and work with `aegis:ignore X-...` comments, baselines and `--fail-on`. They run on projects with source, not on an APK or IPA alone.

## Baselines

An existing app usually starts with a list of findings that can't all be fixed this sprint. A baseline records them as *known* so CI only fails on **new** problems:

```bash
aegis --update-baseline        # accept everything found today, writes aegis-baseline.json
git add aegis-baseline.json    # commit it
aegis --fail-on high           # now fails only on findings that are not in the baseline
```

* Findings are matched by rule, file and message, **not by line number**, so editing code above a finding does not make it new. Renaming the APK doesn't either.
* Reports show three groups: **new issues** (fail the build), **known issues** (still listed, still count in the score) and **fixed since the baseline**. Run `--update-baseline` again to drop the fixed ones; the file is sorted so the diff shows exactly what changed.
* The score is never hidden: known issues still lower it, and `--min-score` uses the real score. Only `--fail-on` ignores known issues.
* `--baseline <file>` uses another file, `--ignore-baseline` reports everything as new. SARIF output sets `baselineState` (`new` / `unchanged`) so GitHub code scanning shows the same split.

### Only the lines a change touched

`--changed-since <git-ref>` lists, annotates and fails only on findings on lines changed since that ref (its merge base with `HEAD`), plus uncommitted and new files. The score still covers the whole project, and the report says how many findings it didn't list.

```bash
aegis --changed-since origin/main --fail-on high
```

The GitHub Action does this for pull requests with `changed-only: true`; give `actions/checkout` `fetch-depth: 0` so git can find where the branch started.

## CI

Exit codes: `0` ok, `1` `--fail-on` / `--min-score` threshold reached, `2` wrong usage or input that can't be used (an unknown option, a file that isn't an APK, a report path that can't be written) and, with `--strict`, an audit that did not complete.

`--fail-on` takes `critical`, `high`, `medium`, `low` or `info`, and `--min-score` a whole number from 0 to 100. Both override `aegis.yaml`; `none` turns its `fail_on:` or `min_score:` off for one run. aegis audits one project per run: give it one path.

### GitHub Actions

The [aegis GitHub Action](https://github.com/khaledSayedAbdellah/aegis-action) installs aegis, puts every finding in code scanning (the Security tab and pull requests), annotates the lines, writes the report to the job summary and keeps the HTML/JSON/SARIF reports as an artifact:

```yaml
permissions:
  contents: read
  security-events: write   # code scanning alerts

steps:
  - uses: actions/checkout@v7
  - uses: khaledSayedAbdellah/aegis-action@v2
    with:
      profile: l2
      fail-on: high
```

With `pr-comment: true` and the permission `pull-requests: write`, it also writes the score and the findings as one comment on the pull request and updates it on every push.

It also takes `apk`, `ipa`, `baseline`, `changed-only`, `min-score`, `strict` and the other options, and exposes the score, grade and counts as step outputs; see its [README](https://github.com/khaledSayedAbdellah/aegis-action#readme). `@v2` installs the latest aegis 2.x release; `@vX.Y.Z` stays on aegis X.Y.Z.

Without the action:

```yaml
- run: dart pub global activate aegis
- run: aegis --profile l2 --fail-on high -f console,sarif -o aegis
- uses: github/codeql-action/upload-sarif@v4
  if: always()
  with:
    sarif_file: aegis.sarif
```

### Azure Pipelines

`ci/azure-pipelines/aegis-steps.yml` is a ready-made steps template: it installs aegis, annotates the build with every new finding, adds an **aegis security audit** tab to the build summary, keeps the HTML/JSON/SARIF reports as an artifact and can feed the SARIF Scans tab or GitHub Advanced Security for Azure DevOps.

```yaml
resources:
  repositories:
  - repository: aegis
    type: github
    endpoint: <your GitHub service connection>
    name: khaledSayedAbdellah/aegis
    ref: refs/tags/v2.3.0

steps:
- template: ci/azure-pipelines/aegis-steps.yml@aegis
  parameters:
    aegisVersion: 2.3.0   # installed from pub.dev; keep it equal to the ref above
    failOn: high
```

No GitHub service connection? Copy `aegis-steps.yml` into your repository and use `- template: <path>/aegis-steps.yml`.

See [ci/azure-pipelines/README.md](ci/azure-pipelines/README.md) for all parameters and a full example. `-f azure` prints the same annotations from any script.

### GitLab, Bitbucket and Codemagic

Ready-made files for aegis 2.1.0 and later, with the same settings:

| Service | How | Findings in the merge or pull request |
|---|---|---|
| [GitLab](ci/gitlab/README.md) | `include` the template | Code Quality report, on every tier |
| [Bitbucket](ci/bitbucket/README.md) | Copy the step | Code Insights report and annotations on the lines, with no token |
| [Codemagic](ci/codemagic/README.md) | Copy the workflow or the script | None: Codemagic shows only whether the build passed |

In GitLab:

```yaml
include:
  - remote: https://raw.githubusercontent.com/khaledSayedAbdellah/aegis/v2.3.0/ci/gitlab/aegis.yml
    inputs:
      version: 2.3.0   # from pub.dev; keep it equal to the tag above
      fail-on: high
```

They are tested with every change to aegis and checked against each service's schema, but have not run on the services themselves yet.


## Rules

Run `aegis --list-rules` for the full list. [MASWE coverage](doc/maswe-coverage.md) lists every OWASP MASWE weakness with the rules that check it, and the ones aegis doesn't check yet.

**Each rule has a page** in [doc/rules](doc/rules/README.md) ([بالعربي](doc/rules/ar/README.md)): why it matters, an example that aegis reports and the same code fixed, and how to accept it. The examples are tested: the first is reported, the second passes and no other rule reports it. Rules that read a built APK or IPA, the probe's rules and those that list facts for review say how aegis finds the problem instead. The HTML and Markdown reports link each open problem to its page, in the language of the report, and SARIF has the link in `helpUri`, which GitHub code scanning shows on the alert.

**Runtime protection (RASP) is tested, not looked for.** There are many packages, and their names and APIs change between versions, so neither the source nor the classes in an APK or IPA can tell whether an app is protected. aegis gives a verdict only when [the resilience probe](#the-resilience-probe) runs the app (`AEG-R01`–`AEG-R08`). Without a probe result, a MAS-R report lists runtime protection as not tested (`AEG-M09`), and the score is provisional unless you turned the probe off with `--no-probe`.

| Id | Rule | MASVS |
|---|---|---|
| AEG-P05 | Firestore, Database, Storage, Functions, Auth, AI Logic or Data Connect without App Check *(L2, R)* | RESILIENCE-2 |
| AEG-P06 | App Check debug provider reachable in release | RESILIENCE-2 |
| AEG-P07 | No effective certificate pinning *(L2)* | NETWORK-2 |
| AEG-P08 | Biometrics as a plain boolean *(L2)* | AUTH-2 |
| AEG-P09 | No screenshot protection *(L2)* | PLATFORM-3 |
| AEG-P10 | Release build commands without `--obfuscate` *(R)* | RESILIENCE-3 |
| AEG-P11 | Screens that can be captured: no `FLAG_SECURE` or snapshot protection where secrets are shown, and the app-switcher snapshot on iOS | PLATFORM-3 |
| AEG-P12 | Firebase security rules open to anyone (Firestore, Storage, Realtime Database), including test-mode rules not yet expired | AUTH-1 |
| AEG-P13 | Unsafe OAuth: implicit flow (`response_type=token`), a `client_secret` in the app (also `AuthorizationCodeGrant(secret:)`), a hand-built code flow without PKCE (`flutter_appauth` and `oauth2` add PKCE themselves) | AUTH-1 |
| AEG-P15 | Firebase security rules broader than needed: any signed-in user on all data, or anonymous writes to a path | AUTH-1 |
| AEG-P14 | Card and identity number fields readable by accessibility services (listed for review) | PLATFORM-3 |
| AEG-A01 | Android app debuggable (main or release source-set manifest, or the release build type) | RESILIENCE-4 |
| AEG-A02 | Backup allowed | STORAGE-2 |
| AEG-A03 | Cleartext traffic (manifest) | NETWORK-1 |
| AEG-A04 | Weak network security config | NETWORK-1 |
| AEG-A05 | Expired certificate pins | NETWORK-2 |
| AEG-A06 | Exported component without permission | PLATFORM-1 |
| AEG-A07 | R8 disabled | RESILIENCE-3 |
| AEG-A08 | Release signed with the debug key | RESILIENCE-2 |
| AEG-A09 | Signing secrets exposed | STORAGE-1 |
| AEG-A10 | minSdk below 24 | CODE-1 |
| AEG-A11 | Android App Links: `http(s)` VIEW filters without `autoVerify`, custom schemes others can claim | PLATFORM-1 |
| AEG-A12 | Exported components protected only by a normal or dangerous permission, or providers without read/write permissions | PLATFORM-1 |
| AEG-A13 | App Link hosts without a matching Digital Asset Links association | PLATFORM-1 |
| AEG-A14 | Sensitive screens without protection against overlays and obscured touches (tapjacking) | PLATFORM-3 |
| AEG-A15 | `PendingIntent` that is mutable (`FLAG_MUTABLE`, or no flag below targetSdk 31) and wraps an Intent without an explicit target; flags in a variable or returned by a helper in the same file are followed | PLATFORM-1 |
| AEG-A16 | FileProvider `<root-path>`, or `external-path` / `files-path` with `path="."`, `"/"` or `""` | PLATFORM-1 |
| AEG-A17 | Exported activity with a custom `taskAffinity` and `singleTask`, or `allowTaskReparenting`, with minSdk below 30 (StrandHogg) | PLATFORM-1 |
| AEG-I01 | ATS disabled | NETWORK-1 |
| AEG-I02 | Insecure ATS exception | NETWORK-1 |
| AEG-I03 | `get-task-allow` entitlement | RESILIENCE-4 |
| AEG-I04 | Documents folder exposed | STORAGE-2 |
| AEG-I05 | IPA code signature verification | RESILIENCE-2 |
| AEG-I06 | Potential bundled secret files in IPA | STORAGE-1 |
| AEG-I07 | Missing executable PIE flag | CODE-4 |
| AEG-I08 | Executable stack / initial W+X segments | CODE-4 |
| AEG-I09 | Retained source debug entries (MAS-R) | RESILIENCE-3 |
| AEG-I10 | Entitlements wider than needed (keychain groups, app groups, associated domains) | PLATFORM-1 |
| AEG-I11 | ATS exceptions that turn off forward secrecy | NETWORK-1 |
| AEG-I12 | Universal Links: associated domains, the AASA file and URL handling | PLATFORM-1 |
| AEG-I13 | The same outdated C libraries inside an IPA's binaries (not `Flutter.framework`) | CODE-3 |
| AEG-I14 | The app's own iOS code uses a required-reason API (UserDefaults, file timestamps, disk space, boot time, keyboards) without `PrivacyInfo.xcprivacy`, or without declaring that category in it | PRIVACY-1 |
| AEG-D01 | Hardcoded secret (known formats, JWT/Supabase service role, high-entropy values) | STORAGE-1 |
| AEG-D02 | Cleartext traffic in code: `http://`, `ws://`, `ftp://`, `mqtt://` URLs, gRPC `ChannelCredentials.insecure()`, MQTT clients without `secure = true` | NETWORK-1 |
| AEG-D03 | TLS validation disabled | NETWORK-1 |
| AEG-D04 | Sensitive data in SharedPreferences / GetStorage / Hive; Hive boxes named for secrets without `encryptionCipher`; SQLite tables, drift tables, Isar collections and ObjectBox entities with password or token fields when the database isn't encrypted | STORAGE-1 |
| AEG-D05 | Weak cryptography | CRYPTO-1 |
| AEG-D06 | Hardcoded encryption key or IV. Dart: written in the call (`Key.fromUtf8('...')`), in a constant the call uses, also from another file, or in a name such as `encryptionKey`. Kotlin and Java: strings that become `SecretKeySpec` bytes, fixed IVs | CRYPTO-2 |
| AEG-D07 | `Random()` for security values (Dart; `java.util.Random`, `kotlin.random.Random` and `Math.random()` in Kotlin and Java) | CRYPTO-1 |
| AEG-D08 | Sensitive data in logs (also a log line built from secrets earlier in the function), unguarded `LogInterceptor` | STORAGE-2 |
| AEG-D09 | `.env` / keys bundled as assets | STORAGE-1 |
| AEG-D10 | WebView JS bridge without navigation limits, WebView debugging | PLATFORM-2 |
| AEG-D11 | SQL built from variables (`rawQuery('... WHERE id = $id')`, `where: 'name = \'$q\''`) instead of `?` arguments, also through a query variable built in the same function, in Kotlin and Java (`rawQuery`, `execSQL`) and in Swift (`sqlite3_exec`, `sqlite3_prepare_v2`, FMDB). Numbers, constants, number-typed fields and native values declared with number types pass | CODE-4 |
| AEG-D12 | Values pasted into WebView HTML or JavaScript (`runJavaScript`, `loadHtmlString`, `evaluateJavascript`) without encoding, also through a script variable; the app's own escape helpers count as encoding | PLATFORM-2 |
| AEG-D13 | Debug tools in release builds: Alice, DevicePreview, Stetho, Flipper used outside `kDebugMode`; Chucker, Stetho, Flipper, LeakCanary added with `implementation` in Gradle | RESILIENCE-4 |
| AEG-D14 | Permission, session or integrity check made only inside `assert()`, which release builds remove | CODE-4 |
| AEG-D15 | Password, PIN or card field with keyboard suggestions and autocorrect on (keyboard cache): Flutter, Jetpack Compose and XML `EditText` | STORAGE-2 |
| AEG-D16 | Token, password or key copied to the clipboard (Dart, Swift/Objective-C, Kotlin/Java) | PLATFORM-3 |
| AEG-D17 | Notifications that may show codes, balances or tokens, from Flutter, Android and iOS code (listed for review) | PLATFORM-3 |
| AEG-D18 | `flutter_secure_storage` items that can leave the device (not `_this_device`, or synchronizable) | STORAGE-1 |
| AEG-D19 | Deep-link data (`uni_links`, `app_links`, go_router `state`, Flutter route names) that reaches `launchUrl`, a WebView, a file path or an HTTP request without an `if`/`switch` check, also through helpers that return it; in Kotlin, Java and Swift, Intent extras and incoming URLs that reach `loadUrl`, `startActivity`, files or a WebView; when the Dart code reads links through a link API (`uni_links`, `app_links`, go_router, `onGenerateRoute`) and handles no push payloads, it replaces manual check AEG-M08 and says so in its evidence | PLATFORM-1 |
| AEG-D20 | Generated crypto keys or raw key bytes written to SharedPreferences, Hive, `UserDefaults` or files (Dart and native) | STORAGE-1 |
| AEG-C01 | Dependency with known vulnerabilities (OSV): Dart packages from `pubspec.lock`; Maven from Gradle files, version catalogs, `gradle.lockfile` and the Android code of Flutter plugins; npm from `package-lock.json` / `yarn.lock`; Swift packages from `Package.resolved`. Each finding takes its advisory's severity (GitHub's rating on OSV), at most high; an unrated advisory is high. Libraries used only to build the app (`classpath`, `kapt`, `ksp`, `compileOnly`, and packages `package-lock.json` marks `dev`) are low; `yarn.lock` doesn't mark them. A plugin's library version is skipped when the app's own Gradle files under `android/` ask for a higher one, since Gradle ships the highest. CocoaPods has no OSV data and is listed as not checked, and so are private packages, whose names are not sent (see [Configuration](#configuration--aegisyaml)). Skipped with `--offline` | CODE-3 |
| AEG-C02 | Unpinned git dependencies, `dependency_overrides` | CODE-3 |
| AEG-C03 | Discontinued pub.dev packages (skipped with `--offline`), and Dart or npm names one letter away from popular packages | CODE-3 |
| AEG-C04 | Code loaded from outside the app: `DexClassLoader`, `System.load` or `PathClassLoader` on external or downloaded paths, `dlopen` outside the bundle, `eval` of non-literal JavaScript; CodePush, Expo Updates and Shorebird are listed for review | CODE-4 |
| AEG-C05 | Unsafe deserialization: data from another app, the network or shared storage reaching `ObjectInputStream`, `XMLDecoder`, XStream or `NSKeyedUnarchiver.unarchiveObject`; untyped `getSerializableExtra(name)`; Jackson default typing; `node-serialize`. Unsafe calls on the app's own data are listed for review | CODE-4 |
| AEG-N01 | Kotlin, Java, Swift, Objective-C and JavaScript: TLS validation turned off (trust-all managers, hostname verifiers, `rejectUnauthorized: false`) | NETWORK-1 |
| AEG-N02 | Unsafe WebView settings in native and React Native code (file access, universal access from file URLs, mixed content) | PLATFORM-2 |
| AEG-N03 | Weak cryptography in native code: DES, RC4, ECB, MD5/SHA-1, short RSA and symmetric keys | CRYPTO-1 |
| AEG-N04 | Storage settings: world-readable files, `kSecAttrAccessibleAlways`, no file protection, secrets in `AsyncStorage` / `localStorage` | STORAGE-1 |
| AEG-N05 | Backup exclusion and file protection metadata (listed for review) | STORAGE-2 |
| AEG-N06 | Keychain and Keystore access control and biometric binding | AUTH-2 |
| AEG-N07 | WebView navigation and native bridges exposed to loaded pages | PLATFORM-2 |
| AEG-N08 | Hardcoded secrets in native and script code, and known key formats in `AndroidManifest.xml`, `Info.plist` and string resources (values redacted; Firebase's own config files are public by design and skipped) | STORAGE-1 |
| AEG-N09 | Secrets passed to native or script logging | STORAGE-2 |
| AEG-S01 | Source coverage: which files were read, frameworks found, and inputs aegis can't read (informational) | — |
| AEG-T01 | Tracker SDKs found in the app (inventory) | PRIVACY-2 |

## Development: run from source and run the tests

```bash
git clone https://github.com/khaledSayedAbdellah/aegis.git
cd aegis
dart pub get

dart run bin/aegis.dart --version                       # run without activating
dart run bin/aegis.dart run ~/path/to/app --mode code   # any command, on any project

dart analyze                                            # must print "No issues found!"
dart test                                               # the whole suite
dart test test/cli_test.dart                            # one file
dart test -N "apk mode"                                 # tests whose name contains the text
```

**Benchmark.** `dart run benchmark/run.dart` audits public, intentionally vulnerable apps (DVMA, InsecureBankv2, AndroGoat, DVIA-v2, DVRN, the OWASP MASTG demos and their released binaries), downloaded on demand at pinned versions, and fails when an expected finding is missed or a rule stops firing; it also runs weekly in CI. See `benchmark/README.md`.

The tests need no network, emulator or Android tools: the CLI tests run `bin/aegis.dart` on temporary projects with `--offline` and `--no-probe`, and the probe tests use a fake host and a fake device (`test/support/fake_host.dart`, `test/probe_runner_test.dart`). To try your change as the real `aegis` command, activate the clone with `--source path` (see Install).

**OpenSSL support table.** `openSslSupport` in `lib/src/rules/native_library_rules.dart` holds the supported OpenSSL branches and their end dates. A test fails six months after `openSslTableRead`: re-read [the release strategy](https://openssl-library.org/policies/releasestrat/) and update both.

**Releasing.** Set the new version in `pubspec.yaml` and `lib/src/version.dart`, and where it is pinned in this README, the issue templates and `ci/` (a test fails when a version there is older); add its section to `CHANGELOG.md`, merge to `main`, then push a tag with the same version:

```bash
git tag vX.Y.Z && git push origin vX.Y.Z   # X.Y.Z: the version in pubspec.yaml
```

The `Publish to pub.dev` workflow publishes that tag. It fails when the tag and `pubspec.yaml` disagree. It then creates the GitHub Release and copies `action/` (the GitHub Action) to [aegis-action](https://github.com/khaledSayedAbdellah/aegis-action) with tags `vX.Y.Z` and the major, `vX`, so the action is only edited here. That step needs the repository secret `ACTION_DEPLOY_KEY`: the private half of a deploy key with write access on aegis-action. The `GitHub Action` CI job tests `action/` against this checkout.

## Use from Dart

```dart
import 'package:aegis/aegis.dart';

final report = await runAudit('path/to/app', offline: true);
print(report.score.value);
File('aegis.html').writeAsStringSync(renderHtml(report, lang: 'ar'));
```

## Stability

From 1.0.0 aegis follows [semantic versioning](https://semver.org). These only change in a major release; a minor release can add to them:

* **The CLI:** commands, flags and exit codes (`0` ok, `1` a `--fail-on` or `--min-score` threshold was reached, `2` wrong usage, input that can't be used, or an incomplete audit with `--strict`).
* **`aegis.yaml`:** its keys and what they mean.
* **Rule ids:** `AEG-…` ids keep their meaning; a removed rule's id is never reused.
* **The JSON report:** `formatVersion` is `1`. Fields can be added in a minor release, never removed or renamed. SARIF output follows SARIF 2.1.0.
* **The Dart API:** the names `package:aegis/aegis.dart` exports. Anything under `package:aegis/src/` is internal and can change in any release.

These can change in any release, and the CHANGELOG says when they do:

* **What is found:** new rules, and existing rules that find more or fewer problems. So a score can go down after an update with no change to the app; a baseline keeps CI from failing on the new findings.
* **Severities and scores,** when a risk is better understood.
* **Wording and layout** of messages and of the console, Markdown, HTML and PDF reports, in both languages. A baseline matches findings by rule, file and message, so a reworded message shows as new once; run `--update-baseline` to accept it again.

## Demo

`example/vulnerable_app` is an intentionally insecure project where nearly every rule fires:

```bash
dart run aegis example/vulnerable_app --offline
```

## What aegis cannot see

Without `--apk` it reads source and configuration only, so build-time values, merged manifests and real obfuscation are not checked. Even with the APK, backend authorization, server-side verification of attestation tokens and runtime behavior are out of scope. The report lists these as manual checks.

## Roadmap

* More automatic fixes in `aegis fix`.
* Optional AI-assisted triage (opt-in, local model support, secrets redacted before sending).

## Translation catalogs

Human-facing report text, rule descriptions and findings, and setup/doctor messages
are maintained in [`app_en.arb`](lib/src/l10n/app_en.arb) and
[`app_ar.arb`](lib/src/l10n/app_ar.arb). Use `--lang ar` or `lang: ar` in
`aegis.yaml` for Arabic HTML and Markdown report files. Terminal output stays in
English, including `init`, `setup`, `doctor`, `run`, `probe` and `--list-rules`.
iOS probe evidence, partial-test limitations and incomplete
reasons have explicit Arabic translations; JSON retains English fields and adds
Arabic counterparts. Tool names, paths, code excerpts and original external-tool
logs remain unchanged. Keep technical product/tool names (including full tool display names), symbols,
rule IDs, command flags and paths in their original spelling; translate the
surrounding explanation and interface prose only.

After editing a translation, regenerate and validate it:

```bash
dart run tool/generate_l10n.dart
dart run tool/generate_l10n.dart --check
dart test test/l10n_test.dart
```

Add the same key to both catalogs, a description under `@key` in the English
catalog, and matching `placeholders` metadata for any `{name}` parameters. The
small Dart-only generator supports plain messages and named placeholders; it
rejects ICU plural/select expressions instead of displaying them incorrectly.
Keep separate keys for wording variants. Commit `messages.g.dart` with the ARB
changes. Translations are compiled into the CLI, so global installations work
from any directory without Flutter or runtime access to the ARB files.

## Extended MASVS analysis and runtime scenarios

`run` now includes Android App Link/permission checks, native TLS/WebView/crypto/
storage patterns, iOS entitlement/ATS checks, ELF hardening and tracker inventory.
Reference-only evidence is separate from findings and scoring. `init` includes
`tracker_signatures` and opt-in `runtime_security` configuration.

On Android and the iOS Simulator the [network test](doc/network-test.md) needs
no scenario. Network interception on a physical iPhone and runtime leakage tests need an application-specific
scenario, and run only when `aegis run --runtime-scenario` is passed: enabling
`runtime_security` in `aegis.yaml` alone never executes the project's command.
Missing setup/traffic/channels remains incomplete, never an assumed
protection pass. `--no-probe` disables runtime tests; no host security settings
are changed. See [scope, prerequisites and scenario contract](doc/runtime-security.md).

---

## License

MIT: you may use, change and redistribute the code, keeping the copyright notice and the license. The MIT License covers the code, not the name: a fork or modified version must have a different name, say that it is based on aegis, and not present itself as aegis. See [TRADEMARKS.md](TRADEMARKS.md).
