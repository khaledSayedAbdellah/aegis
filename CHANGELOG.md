## 2.3.0

aegis tests by itself whether the app refuses a swapped TLS certificate, on Android and the iOS Simulator, and `aegis.yaml` can choose what `aegis run` audits.

* `aegis run` tests the app's network connections by itself (`AEG-R09`): with `--mode apk` or `aab` on the rooted emulator, and with `--mode ipa` on the iOS Simulator. aegis swaps the TLS certificate of each server the app calls. An app that still sends its request gets a high finding, so its score can go down. To test certificate pinning, name your hosts in the new `network_test: pinned_hosts` setting; an app that calls them only after some steps can add a Maestro `flow`. Nothing new to install. See [the network test](https://github.com/khaledSayedAbdellah/aegis/blob/main/doc/network-test.md).
* `mode:` and `ios_target:` in `aegis.yaml` choose once what `aegis run` audits and where the tests of an IPA run, so `aegis run` needs no options and asks nothing. `--mode` and `--ios-target` override them. `aegis probe` follows them too.
* `aegis probe --only network` runs only that. `aegis probe` exits with `1` when the app accepted a swapped certificate, under any profile, and with `2` when `pinned_hosts` is set and a host in it, or another one the app reached, has no answer, or a connection did not name its server.
* `AEG-R09` has a new title, "The app accepts a swapped TLS certificate". `--runtime-scenario` works as before, and its findings are added to those of the network test.
* Dart API: `ProbeReport.network`, `NetworkTestResult`, `HostOutcome`, `AegisConfig.mode`, `AegisConfig.iosTarget`, `AegisConfig.networkTest` and `NetworkTestConfig` are new. The JSON report has them under `probe.network`.

## 2.2.1

Fixes: PDF reports in CI containers, Dart files that aren't UTF-8, encryption keys kept in constants, and fewer false findings from names. No new commands or settings.

* PDF reports in CI containers: on Linux as root, as in GitLab, Bitbucket and most Docker images, aegis starts Chrome with `--no-sandbox`. Chrome refuses to start as root without it, so the PDF was skipped with "Running as root without --no-sandbox is not supported". As any other user the sandbox stays on.
* An `info` finding costs nothing: an app whose only open findings are `info` scores 100, not 99, and has no band. A rule set to `info` in `aegis.yaml` still shows in the reports.
* A Dart file with a byte that isn't UTF-8, such as an `é` saved as Latin-1, was left out of the audit without a word, although it compiles and ships with the app. It is read now, so problems in it show for the first time. A Dart file that can't be read at all (UTF-16, no permission) is named by `AEG-S01`, and the audit is not complete: the score is provisional and `--strict` exits with `2`. Such a byte in a changed line no longer stops `--changed-since` with "Missing extension byte".
* `AEG-D06` finds a key or IV that isn't written inside the call. `Key.fromUtf8(_key)`, `Key.fromBase64(Keys.aes)` and `IV.fromUtf8(Env.iv)` are followed to the string, in the same file, in the files it imports and in generated ones (`envied`), and reported where it is written. A key that is passed in, read from storage or made at run time is not reported. The rule also reports strings given to names such as `encryptionKey`, `aesKey`, `hmacKey`, `masterKey` and `signingKey`, unless the string is a name, a path, a text or a public key. An app with such a key gets a new high finding, so its score can go down. A string that `AEG-D01` reports is not reported twice.
* Fewer false findings from names, in every rule that looks for secrets by name (`AEG-D01`, `AEG-D04`, `AEG-D08`, `AEG-D16`, `AEG-N08` and others): `otp`, `ssn`, `iban`, `cvv`, `pwd` and `jwt` count as words, not as letters inside `notpaidCode`, `businessNumber` or `miniBanner`. `cancelToken`, amounts (`maxTokens`, `tokensUsed`, `sessions_opened`) and settings (`session_language`, `tokenTypeId`) are not secrets either.

## 2.2.0

Automatic fixes, a report for clients, a page for every rule, and fixes from a review of 2.0.1.

* `aegis fix AEG-A02` fixes the findings of one rule, and `aegis fix --all` every finding that has an automatic fix: `AEG-A02` (backup), `AEG-A03` (cleartext traffic), `AEG-A07` (R8 off) and `AEG-P10` (no `--obfuscate`). It shows the lines that change and what may stop working, asks, writes, and audits again; when the result is not better it puts the files back. Only configuration files are changed. `--apply` writes without asking, for scripts, and then only files that git can bring back.
* HTML report: the rules with an automatic fix have the command and a button that copies it.
* `client_report: true` in `aegis.yaml` writes a short report for a client or a reviewer with every audit, next to the other reports: `client-<mode>-<profile>-<date>.pdf`, or HTML without a browser. It has what was audited, a statement that it is not a security certificate, the score, the MASVS controls, the open problems and where they are, the accepted exceptions with reason and end date, the checks turned off, and what was not checked. No code snippets. In English and Arabic. Off by default; `aegis init` writes the key.
* Dart API: `AegisConfig.clientReport` is new, and `AegisConfig.copyWith` takes `clearFailOn` and `clearMinScore`.
* A secret that one rule hides no longer shows in the snippet of another rule on the same line, for example a key inside an `http://` address that `AEG-D02` reports. Keys in a known format are hidden in every snippet, even when `AEG-D01` is turned off or its finding is accepted.
* A redacted secret shows only its length, `[redacted, 14 chars]`. It used to show its first and last four characters, which for a 14-character password is more than half of it. Snippets change, findings and baselines don't.
* APK, AAB and IPA files in ZIP64 format are read: more than 65,535 files, or past 4 GB. Such a file used to stop the audit with "Corrupt zip central directory", and one written without ZIP64 records had the files after the 65,535th left out without a word. That is now an error that says so.
* SARIF: equal findings in one file, such as two `print(token)` lines, had the same fingerprint, and GitHub code scanning showed them as one alert. The second and later now get `-2`, `-3` and so on, as in the GitLab report; the first keeps its fingerprint, so open alerts stay open.
* `aegis:ignore` in files that aren't Dart (Gradle, the manifest, `Info.plist`, YAML, custom rules' files) names rules by whole ids, as in Dart: `aegis:ignore X-TODO-LATER` no longer hides `X-TODO`, and an id before the comment or in the words after the ids hides nothing.
* An `AndroidManifest.xml` that can't be read (a byte that isn't UTF-8, XML that doesn't parse) leaves `AEG-A02`, `AEG-A03`, `AEG-A06` and `AEG-A17` incomplete, as `AEG-A01` already was. They said "not applicable", which reads as nothing to fix.
* CLI: `--fail-on` takes `info`, and `none` to turn off `fail_on:` of `aegis.yaml` for one run; `--min-score none` does the same for `min_score:`. `--min-score` outside 0 to 100 is a usage error (exit code `2`), as in `aegis.yaml`; `150` used to fail every audit and `-5` none. Two project paths, `aegis app1 app2`, are a usage error too: only the first was audited, and the exit code said all was well.
* A report or baseline path that can't be written (`-o /dev/null/x`, a folder without permission) stops aegis with "Could not write ..." and exit code `2`, instead of a stack trace and exit code `255`. A PDF that can't be written is skipped with a warning, as before when no browser is found.
* Arabic HTML and PDF reports: code snippets, paths and rule ids read left to right. In the right-to-left page a line such as `const url = 'http://...';` showed with its `;` at the start. Arabic text in a snippet, such as the probe's evidence, stays right to left.
* SARIF: a path is written as a URI, with spaces and Arabic letters encoded (`lib/my%20file.dart`), as the SARIF format requires and CodeQL writes it. A place inside an APK, AAB or IPA (`app.apk!/lib/...`) or a package is given in the message, on a file of the project, as in the GitLab report; findings without a file use that file too, `settings.gradle` or `package.json` where there is no `pubspec.yaml`. The GitHub Action encodes the folder of a project in a subfolder the same way. `renderSarif` takes `projectFile`.
* README: every place that lists the exit codes says that `2` is also an audit that did not complete with `--strict`.
* Every rule has a page, in English and Arabic, in [`doc/rules`](https://github.com/khaledSayedAbdellah/aegis/blob/main/doc/rules/README.md): why it matters, an example that aegis reports and the same code fixed, and how to accept it. The examples are tested: the first is reported, the second passes and no other rule reports it. Rules that read a built APK or IPA, the probe's rules and those that list facts for review say how aegis finds the problem instead.
* The HTML and Markdown reports link each open problem to its rule's page, in the language of the report. SARIF has the link in each rule's `helpUri`, which GitHub code scanning shows on the alert. Custom rules (`X-...`) have no page and no link. Scores, findings and the JSON report don't change.
* `aegis:ignore` above an XML tag written on several lines covers the attributes on its later lines, such as `android:allowBackup` in the manifest of `flutter create`. XML allows no comment inside a tag, so these findings could not be hidden with a comment, and one put inside the tag broke the manifest. Applies to the manifest and other XML files, `Info.plist` and entitlements; the comment covers that tag only.

## 2.1.0

Exceptions that end, findings in the pull request, and three more CI services.

* `aegis:ignore` comments can say when they end and why they are there: `// aegis:ignore AEG-D02 until:2027-03-01 reason:"ticket 412"`. From that day the finding is reported again, counts for `--fail-on`, and the report says that its exception ended. A date that can't be read hides nothing. The reports list these exceptions, and the JSON report has them in `ignored`. Comments without `until:` or `reason:` work as before.
* `ignore:` in `aegis.yaml` does the same for findings about the whole project, which have no line for a comment, such as `AEG-P07` (no certificate pinning): `ignore: [{rule: AEG-P07, until: 2027-03-01, reason: planned}]`. Until the date the rule counts as turned off and the reports list it; a date that isn't one is an error. `aegis init` writes the new key.
* GitHub Action: `pr-comment: true` writes the score and the findings as one comment on the pull request and updates it on every push. It is off by default and needs `pull-requests: write`; without it, or on a pull request from a fork, the job gets a warning and goes on.
* GitLab, Bitbucket and Codemagic: ready-made files in [`ci/`](https://github.com/khaledSayedAbdellah/aegis/tree/main/ci) with the settings of the Azure Pipelines template. GitLab shows the findings in the merge request's Code Quality report, Bitbucket in a Code Insights report with annotations on the lines. They have not run on the services themselves yet.
* Two report formats for them: `-f gitlab` and `-f bitbucket`.
* `AEG-P10` (release builds without `--obfuscate`) also reads `bitbucket-pipelines.yml`.
* The JSON report has the Arabic title of each rule in `titleAr`.
* Dart API: `AegisConfig.exceptions` is new. `runAudit` takes `today`, the day end dates are compared with. `AuditReport.ignored`, `RuleResult.ignored`, `Finding.endedIgnore`, `IgnoredFinding` and `IgnoreNote` are new.

## 2.0.1

Documentation only: the rules, the score and the CLI are those of 2.0.0.

* The report screenshots on GitHub and pub.dev show a current report. The old ones were from 0.12.0 and listed rules that 2.0.0 removed.

## 2.0.0

Runtime protection (RASP) is judged only by running the app, never by reading code. Options that had no effect are gone.

* Removed the rules that looked for runtime protection in the source or in the classes of the built app: `AEG-P01` (RASP present), `AEG-P02` (freeRASP startup), `AEG-P03` (freeRASP configuration), `AEG-P04` (freeRASP callbacks) and `AEG-B10` (freeRASP signing hashes). There are many packages, and their names and APIs change: freeRASP 9.0.0 renamed `signingCertHashes`, `bundleIds` and `teamId`, so a correct setup was reported as a high problem. The resilience probe (`AEG-R01`–`AEG-R08`) is unchanged and gives the verdict. Scores can go up after this update when the probe does not run.
* New manual check `AEG-M09`: a MAS-R report without a probe result says that runtime protection was not tested and how to test it. Its score is marked provisional, unless the probe was turned off with `--no-probe`. `--strict` and exit codes don't change.
* `rasp:` in `aegis.yaml` is not read any more and can be deleted: aegis says so when it finds it. The removed rule ids are ignored in `aegis.yaml`, with a message, and in baselines.

Fixed:

* Healthy apps no longer end as an incomplete audit, which made `--strict` fail and `--update-baseline` refuse to write:
  * `AEG-A12` knows the protection level of Android's own permissions and of the Google Play services ones. Every Flutter release APK has a component protected by `android.permission.DUMP`, which was reported as unknown. It also reports exported components protected only by a normal or dangerous platform permission such as `INTERNET`.
  * `AEG-S01`: the `windows/` and `linux/` runners of a Flutter project are outside the mobile audit.
  * `AEG-A13`: App Links are listed as not tested, instead of incomplete, without the signed APK or with `--offline`. A `*.example.com` host is checked on `example.com`, and up to 32 hosts are checked instead of 8.
  * `AEG-A02`: backup rules are listed for review.
  * `AEG-A01`: Flutter plugin packages have no Android app to read.
* `AEG-P12` and `AEG-P15`: a `//` inside a string of a Firebase rules file (`'https://...'`) hid the rules after it, so rules open to everyone could pass. In `database.rules.json` it made the file unreadable.
* `--update-baseline` names the incomplete checks when it refuses.
* `aegis probe` uses the same two emulators as `aegis run`. It started only the rooted one, so the root check (`AEG-R01`) never reached a verdict unless `--control-avd` and `--root-avd` were given.
* `AEG-P10` judges only commands that build a release. Comments, text that mentions the command (`echo`, a step's `name:`) and `--debug`, `--profile` and `--simulator` builds were reported too, often with the line of another command, and only the first of several commands on one line was read.
* `AEG-C01`:
  * The names of private packages are no longer sent to OSV. Packages that a lock file says come from a host that isn't public (a company pub server or npm registry) are listed as not checked, with their hosts. `AEG-C03` doesn't ask pub.dev about them either. New in `aegis.yaml`: `private_packages`, for names that are never sent, and `package_mirrors`, for hosts that mirror pub.dev or npm. If your lock files point at a company proxy, add it to `package_mirrors` to keep its packages checked.
  * npm: every installed version of a package is looked up, not only the last one in the lock file, which could hide a vulnerable copy. Packages that `package-lock.json` marks `dev` are low, like other build-only libraries. A package installed under another name is looked up by its real one.
  * Gradle: commented-out dependencies are not read. They were reported, and a higher version in a comment hid the one a plugin really ships. The same for Firebase libraries in `AEG-P05`.
* Findings point at the right line when a comment, another build type or another element has the same text, so `aegis:ignore` and `--changed-since` work for them: `AEG-A01` to `AEG-A10` and `AEG-A17` in the manifest, `build.gradle` and the network security config, and `AEG-I01`, `AEG-I02` and `AEG-I04` in `Info.plist`.
* `AEG-A15` and `AEG-A17` read `targetSdk` and `minSdk` from a commented-out line of `build.gradle`, so a problem could be reported that isn't there, or a real one missed. `AEG-A01` did the same with `android:debuggable` in a comment of the release manifest.
* `--changed-since`: an added line starting with `++ ` was read as a file name, and git's `diff.mnemonicPrefix` setting hid every changed file.

Mistakes that were ignored are errors now (exit code 2), since they could turn a CI check off without a word:

* `aegis.yaml`: an unknown setting (`fial_on:`), a `fail_on`, `min_score`, `lang` or rule severity that isn't valid, and `scan_packages` or `keep_emulators` that isn't `true` or `false`. `fail_on` also takes `none`.
* An option written before the command, such as `aegis --fail-on high run`: write it after `run`. The same for an option the command doesn't have.

Removed, so check scripts that use them:

* Dart API: `raspPackages` and `notProtection` of `AegisConfig`.
* `aegis setup --aab`: use `--android`, which did the same.
* `--lang` on `aegis setup`, `aegis doctor` and `aegis probe`: it had no effect, their output is always English. It stays on `aegis`, `aegis run` and `aegis init`, for the report files.
* GitHub Action: 2.x releases move the tag `v2`. `aegis-action@v1` stays on aegis 1.0.7; use `@v2` to update.

## 1.0.7

AEG-C01 rates each vulnerable dependency by its advisory, and libraries that only build the app no longer cap the score.

* `AEG-C01`: each finding takes its advisory's severity from GitHub's rating on OSV, at most high. An advisory without a rating, or whose record cannot be read, stays high. Before, every advisory was high, so a moderate one held the score in the 40–69 band.
* `AEG-C01`: libraries used only to build the app, never packaged in it (the Gradle `buildscript` classpath, `kapt`, `ksp`, `compileOnly`), are low: their advisories concern the build machine. The report says how many there are. Before, an advisory on the Kotlin Gradle plugin of a Flutter plugin counted as a high problem in the app.
* `AEG-C01`: a Flutter plugin's library version is not looked up when the app's own Gradle files under `android/` ask for a higher one, since Gradle ships the highest version requested. Forcing a fixed version in `android/app/build.gradle` now clears the finding.
* `AEG-C01`: Gradle findings show the line and the declaration. Messages are unchanged, so existing baselines keep matching.

## 1.0.6

AEG-P05 judges App Check only for the Firebase services it protects, and now on native and cross-platform apps too.

* `AEG-P05` reports a missing App Check only when the app uses a Firebase service that App Check protects: Firestore, Realtime Database, Storage, Callable Functions, Auth, AI Logic or Data Connect. An app that uses Firebase only for Cloud Messaging, Analytics, Crashlytics and the like gets no finding, since App Check has no enforcement for those. It now also runs on native Android, native iOS and cross-platform projects, where it used to say "Firebase not used": it reads Gradle files and version catalogs, the Podfile and its lock, Xcode projects and `Package.swift`, React Native and Capacitor Firebase packages, and imports of the Firebase web SDK. The finding names the services it found and points at the file that declares the first one.

## 1.0.5

The probe closes the emulators it started, and says when Android Studio holds the app's debugger.

* Probe: when it finishes, it shuts down the emulators it started, and waits until adb no longer sees them. An emulator that was already running is left alone. `keep_emulators: true` in `aegis.yaml` keeps them running, so the next run skips the boot. Before, every emulator stayed running headless after `aegis run` or `aegis probe`. `aegis init` writes the new key.
* Probe, debugger check: when the app's JDWP connection closes before the handshake, the inconclusive result now says that another debugger, usually Android Studio, is probably attached, and to close it and run the probe again (in English and Arabic). The VM accepts one debugger per process, so an open Android Studio left this check inconclusive with only "JDWP closed before the VM replied".

## 1.0.4

`aegis setup` reuses the emulator images you already have instead of always downloading Android 14.

* `aegis setup --android` and `aegis doctor`: both AVDs use one API level from Android 11 (API 30) to Android 16 (API 36), the newest that the pinned Frida supports: the one that already has more of the Google APIs and Google Play images, the newest on a tie. Android 14 is downloaded only when no such level is installed. AVDs created earlier keep their image.

## 1.0.3

Source checks judge a value only when they can read it for certain; otherwise they accept that it is set. Values are written in too many shapes to guess.

* `AEG-P03`: a `signingCertHashes` list built at run time, with a `for`, `if` or spread element (`[for (final h in kHashes) hashConverter.fromSha256toBase64(h)]`), only needs to be there. Before, the `for` element counted as one hash and was reported as "Only one signing hash". `AEG-B10` gives no verdict for such a list.
* Constants are read only from a `const` or `final` declaration, so an assignment such as `hash = '...'` elsewhere in the project is no longer taken as the value of a variable of the same name.
* `AEG-P08`: `biometricOnly` given as a variable or parameter is not reported, since its default is not what every caller passes. A literal `biometricOnly: false`, or none at all, still is.

## 1.0.2

Fewer false positives where a rule judged a value it could not read, found by auditing a production app.

* `AEG-P03` reads `packageName`, `bundleIds` and `teamId` only from a string literal or a constant holding one (a list constant for `bundleIds` too). Before, it took the first string anywhere in the expression, so `packageName: idFor('prod')` or `teamId: Env.get('TEAM_ID')` was reported as the value `prod` / `TEAM_ID`. `signingCertHashes` given as a call or a lookup is no longer read either.
* `AEG-P07`: `SecurityContext()` without `withTrustedRoots` counts as pinning, as Dart's default is `false`. Only `withTrustedRoots: true` is reported; a value aegis can't read is not.
* `AEG-P08` checks only `authenticate()` calls on local_auth's `LocalAuthentication`, not an app method of the same name (`_service.authenticate()` on a `BiometricService`). `biometricOnly` given as a variable is read from its default (`{bool biometricOnly = true}`), and one aegis can't read is not reported.
* `AEG-D01` and `AEG-N08` no longer report a constant whose value is its own name (`otpCode = 'otpCode'`) or a translation key in capitals (`'AUTH.OTP.ERROR.CODE_4_DIGITS_REQUIRED'`) because the name mentions an OTP or a token.

## 1.0.1

* Fixed: `AEG-P03` reported `signingCertHashes` as empty when its elements were not string literals, such as `[hashConverter.fromSha256toBase64(kSha256)]` or a function of the app's. It now counts the list's elements, and reads freeRASP's `hashConverter.fromSha256toBase64(...)` of a literal or a constant (adjacent literals joined) the way the package encodes it, so a hex fingerprint passed through it is not reported as hex either. `AEG-B10` compares that value with the APK's certificate, and gives no verdict when an element can't be read, instead of reporting the certificate as missing.

## 1.0.0

The first stable release. From now on aegis follows semantic versioning: the CLI, `aegis.yaml`, rule ids, the JSON report (`formatVersion: 1`) and the Dart API only change in a major release. The README's "Stability" section has the details.

* Debug-only code is read from the code's structure, not from the text of nearby lines. Code counts as debug-only inside `if (kDebugMode)` / `if (!kReleaseMode)` (or the `else` of `if (kReleaseMode)`), after a braceless or collection `if`, in the true branch of `kDebugMode ? ... : ...` (a nullable type such as `DevConfig?` is not one), inside `assert(...)`, or after `if (!kDebugMode) return;`. Before, `if (!kDebugMode) { ... }`, a line after a debug block, any `assert(` above, a comment saying `kDebugMode` or `isDebuggerAttached()` hid the finding. Used by `AEG-D02`, `D03`, `D08`, `D10` and the debug-tool, UI-leak and protection rules.
* `AEG-D03` is no longer turned off by words in the callback's strings or comments (`print('cert from provider ignored'); return true;`) or by reading the certificate without deciding on it (`debugPrint(c.subject); return true;`): only a comparison or check in an `if`/`while`/`for`/`switch` condition, or another return value, counts. It also reports a callback kept in a variable or function (`final cb = (c, h, p) => true; client.badCertificateCallback = cb;`), resolved in its own scope like Dart does.
* Secret findings (`AEG-D01`, `AEG-N08`, `AEG-B06`) have their pattern's severity: an AWS key, a private key or a live Stripe key is critical, a Google API key medium. The rule's result takes the worst one, so a leaked AWS key puts the score in the critical band. JSON findings have a `severity` field and SARIF results their own level. `--fail-on`, Azure annotations and the new-findings sections of the console, Markdown, HTML and PDF reports go by the new findings' own severity (and are sorted by it), so a baselined critical key doesn't make a new high finding fail `--fail-on critical`. A severity set in `aegis.yaml` still wins, for every finding of the rule.
* Baselines: an advisory id (CVE, GHSA, OSV and others) is part of the fingerprint, so a new advisory on a package that is already in the baseline is reported as new and `--fail-on` fails. Fingerprints of findings without an advisory id are unchanged (baselines and GitHub code-scanning alerts keep matching), and existing baseline files keep working: fingerprints are worked out again when they are read.
* `AEG-D01` reads generated Dart files (`*.g.dart`, `*.freezed.dart` and others), so a key in `envied` output is found. Other Dart rules still skip them.
* `AEG-D02`: an allowed host must end where the host ends: `http://localhost.acme-prod.com`, `http://example.com.acme.io` and `http://10.0.2.25` are reported; `localhost:8080`, `10.0.2.2` and `127.0.0.1` are not. XML namespace hosts (`schemas.android.com`, `www.w3.org` and others) are listed by name.
* **Breaking, for the Dart API only:** `package:aegis/aegis.dart` no longer exports internal helpers (`ApkContext`, `IpaContext`, `SigningCert`, `findBuiltBinary`, `findNewestBinary`, `flutterApkDir`, `flutterBundleDir`, `projectOf`, `parseMenuChoice`, `ProbeRule`, `probeRules`). The CLI, the GitHub Action and the reports are unchanged. The README's new "Stability" section says what 1.0.0 promises.
* The JSON report has `formatVersion: 1`: fields can be added under it, never removed or renamed.
* Markdown report (shown in GitHub job summaries and Azure build summaries): text from the audited project, such as file names, matched values and custom rule text, can no longer add HTML to it; file locations are code spans a backtick in a file name can't end.
* `--list-rules` lists the Android resilience probe rules (`AEG-R01` to `AEG-R04`) too, and each rule once.
* Faster on large React Native and native projects: Kotlin, Java, Swift and JavaScript files are scanned once per audit instead of once per rule, and secret patterns are compiled once. Bluesky's app (312,000 lines of TypeScript): 35 s → 8.5 s.
* Faster on large files: the value flow (since 0.17.0) was quadratic on big Dart files: a 36,000-line file took 19 s, now about 1 s. File searches no longer enter `node_modules`, `.git`, `Pods`, `build` and other tool folders, so a React Native project with 100,000 installed files is audited in half a second instead of 1.5 s.
* Windows: finding paths and `exclude:` patterns use `/` for native files too, so excludes work and baselines match across systems; a Firebase rules file named in `firebase.json` is no longer counted twice; `--changed-since` reads git's output as UTF-8. CI now tests on Windows.
* `AEG-B14` / `AEG-I13`: OpenSSL support is a table of branches with their end dates, compared with the audit's date, so 4.0 becomes end of life on 2027-05-15 without a new aegis release. A branch newer than the table counts as supported. A test fails when the table hasn't been re-read for six months.
* `AEG-N08` also reads `AndroidManifest.xml`, `Info.plist` and `res/values*/*.xml` for known key formats, so a Google Maps key in a manifest `<meta-data>` is reported like the same key in Swift code. Firebase's `google-services.json` and `GoogleService-Info.plist` stay out (public by design), as do debug and test source sets. `AEG-B06` reports a Google API key in the APK's manifest `<meta-data>` too.
* `AEG-P03` and `AEG-B08` read `signingCertHashes` given as `const [...]`, `<String>[...]` or a variable declared in any file, not only as a `[...]` literal.
* `AEG-D11` knows more numbers: class fields and top-level values that are `const`, `final` with a literal, or declared `int`/`double`/`bool`, and Kotlin, Java and Swift values declared with number types (`id: Int`, `long id`, `id: Int32`) or counts (`.size`, `.length`).
* `AEG-D12` accepts a value encoded into a variable first (`final json = jsonEncode(data); runJavaScript('set($json)')`).
* `AEG-D07` no longer takes Flutter widget keys (`super.key`, `ValueKey`) or map keys for crypto keys near `Random()`.
* Value flow: `uri.toString().isEmpty` is a presence test, not a check of the value; a helper that checks a link before returning it no longer passes link data on.
* Docs: every rule has a row in the README rule tables (a test keeps it so), `aegis init` writes a commented `custom_rules` example, the native and cross-platform guides list the Dart rules that now read native code, and the Azure Pipelines template has a `changedOnly` option for pull requests.
* Fewer false positives, found by auditing well-kept public apps (Now in Android, LocalSend, Ice Cubes, Bluesky): `AEG-I14` no longer reports a model property named `creationDate`, the macOS target, or an Expo app that declares its manifest in `app.config.js`; `AEG-A02` no longer reports a library module that leaves backup unset; `AEG-N09` no longer reports a yes/no flag named like a secret (`pin`).

## 0.17.2

* Fixed: the HTML, Markdown and console reports crashed when evidence came from a rule without extra metadata (`AEG-B17` library loaders, `AEG-C04` update tools, `AEG-C05` local unarchiving), since 0.16.0. The benchmark now renders every report format for every app.
* `AEG-D19` no longer treats building query parameters as link data (`replace(queryParameters: ...)`, a variable named `queryParameters`); only `uri.queryParameters` read from a Uri counts.
* Value flow takes a called function from the calling file first, keeps `_private` functions to their own file, and leaves a name declared in several files unknown. Before, a same-named function elsewhere could hide an injection.
* `AEG-D08` follows a logged variable only when its text was built from a secret (`'password=$password'`, `+`, or a project function that returns it pasted in), not when a secret was only an argument (`signIn(email, password)`) or became a number or a yes/no.
* Manual check `AEG-M08` is replaced by `AEG-D19` only when the Dart code reads links through a link API (`uni_links`, `app_links`, go_router, `onGenerateRoute`), and the report says so in `AEG-D19`'s evidence.
* `--changed-since` reads file names outside ASCII correctly (git's quoted paths), and refuses a ref that starts with `-`.
* Native `AEG-D19`: handing data to one of the app's own screens (`Intent(this, X::class.java)`) is not reported; Java's `getIntent().getData()`, `getDataString()` and `getExtras()` are sources.
* Custom `pattern` rules no longer match `aegis.yaml`, the baseline or aegis's reports.
* Releases wait until pub.dev really serves the new version before the GitHub Action is updated, and the action retries the install for about five minutes.

## 0.17.1

* New `AEG-C05` (high): unsafe deserialization in Kotlin, Java, Swift, Objective-C and JavaScript. Data from another app (Intents, links), the network or shared storage that reaches `ObjectInputStream`, `XMLDecoder`, XStream's `fromXML` or `NSKeyedUnarchiver.unarchiveObject` is reported, and so are untyped `getSerializableExtra(name)`, Jackson default typing and `node-serialize`. A class filter (`ObjectInputFilter`, `resolveClass`) makes it safe; unsafe calls on the app's own data are listed as evidence.
* `AEG-D19` in native code also reports Intent data that reaches a call on the line where it is assigned (`val file = File(filesDir, requested)`).

## 0.17.0

* Value flow inside a function: aegis now follows `final x = ...`, reassignments, `for (... in ...)`, parameters and closures, and knows where data comes from (deep links, typed text, HTTP responses, platform channels, push messages).
  * `AEG-D11` and `AEG-D12` also report a query or script variable built from data earlier in the function, and no longer report numbers, `int` parameters and local constants.
  * New `AEG-D19` (medium, high for L2): deep-link data (`uni_links`, `app_links`, go_router `state`) that reaches `launchUrl`, a WebView, a file path or an HTTP request without an `if`/`switch` check. When it can decide and the app handles no push payloads, it replaces manual check `AEG-M08`.
  * `AEG-D08` also reports a log line built from secrets earlier in the function.
* Custom rules in `aegis.yaml` under `custom_rules:`: an `X-` id, a title, a severity, a regex (`pattern`) or a call with argument conditions (`call`, `receiver`, `args`), and the message and fix. They show in every report, count in the score, and work with `aegis:ignore`, baselines and `--fail-on`.
* `--changed-since <git-ref>` lists and fails only on findings on lines changed since that ref (uncommitted and new files included); the score still covers the whole project. The GitHub Action does this for pull requests with `changed-only: true`.
* Found by auditing public vulnerable apps (DVMA, InsecureBankv2, AndroGoat, DVIA-v2, DVRN, the OWASP MASTG demos and their releases):
  * `AEG-D11` also reads Kotlin and Java `rawQuery`, `execSQL` and `compileStatement`, and runs on native Android projects.
  * `AEG-D06` also finds Kotlin and Java keys written as strings that become `SecretKeySpec` bytes, and fixed IVs, and runs on native Android projects.
  * `AEG-A01` reads the release source-set manifest (`src/release/AndroidManifest.xml`).
  * `AEG-A15` follows flags returned by a helper function in the same file, and uses the nearest declaration of a flags variable.
  * `AEG-D16` names the value behind `.text` (`_secret.text` is `_secret`).
  * `AEG-D12` treats the app's own escape helpers as encoding, and no longer splits a call like `value.substring('javascript:'.length)` as a template.
  * `AEG-B12` asks for RELRO only when the library has relocations; Flutter's `libapp.so` has none and was reported in every Flutter app.
  * `AEG-B17`: classes that R8 renamed (for example with `-repackageclasses`) are matched to their owner by the package names in their strings; with no clue they are listed for review instead of reported.
  * `AEG-I14` ignores header files.
  * `AEG-B04` is now called "Exported component without permission in the final manifest": without source it lists every exported component, not only those added by libraries.
* Value flow follows calls into the project's own functions and static methods, in any file: a helper that returns link data passes it on, and one that checks it first does not.
* `AEG-D19` also reads Flutter route names (`onGenerateRoute`), and Kotlin, Java and Swift: Intent extras and data, `getQueryParameter`, `open url:` handlers and `onOpenURL` that reach `loadUrl`, `startActivity`, files or a WebView without a check.
* Native code in more rules: `AEG-D07` (`java.util.Random`, `kotlin.random.Random`, `Math.random()` near security code), `AEG-D15` (Jetpack Compose text fields and XML `EditText`s for secrets with suggestions on), `AEG-D17` (Android and iOS notifications showing codes or tokens), `AEG-N03` (RSA keys under 2048 bits, symmetric keys under 128 bits) and `AEG-D11` (Swift `sqlite3_exec` / `sqlite3_prepare_v2` and FMDB with `\(x)` interpolation). They run on native projects too.
* `AEG-B17` reads R8's `mapping.txt` next to the APK or in Gradle's `outputs/mapping/<variant>/` to name renamed classes.
* The benchmark (`dart run benchmark/run.dart`) runs weekly in CI.

## 0.16.0

* New rules for sign-in and platform IPC:
  * `AEG-P13` (high): unsafe OAuth flows: the implicit flow (`response_type=token`), a `client_secret` sent from the app, and a code flow without PKCE when `flutter_web_auth` drives it by hand.
  * `AEG-A15` (medium): `PendingIntent` that is mutable (`FLAG_MUTABLE`, or no flag below targetSdk 31) and wraps an Intent without an explicit target.
  * `AEG-A16` (medium): FileProvider paths that share the whole storage (`<root-path>`, or `path="."`, `"/"`, `""`).
  * `AEG-A17` (low): task hijacking setups (custom `taskAffinity` with `singleTask`, or `allowTaskReparenting`) while minSdk is below 30.
  * `AEG-B15` (high): an APK signed with the v1 scheme only while it supports Android before 7.0 (Janus, CVE-2017-13156). App bundles are skipped.
  * `AEG-I14` (low): the app's own iOS code uses a required-reason API without `PrivacyInfo.xcprivacy` (source and IPA).
  * `AEG-C04` (high): code loaded from outside the app: dex loaders, `System.load` and `PathClassLoader` on external or downloaded paths, `dlopen` outside the app bundle, and `eval` of non-literal JavaScript.
* New `AEG-B16` (medium): FileProvider paths in an APK's merged resources that share the whole storage, including paths added by libraries. New `AEG-B17` (high): app classes in an APK that create a `DexClassLoader` or `InMemoryDexClassLoader`; Play services, Firebase, AndroidX and Flutter are listed as evidence, not reported.
* `AEG-P13` also reports hand-built code flows without PKCE (any flow not using `flutter_appauth` or `oauth2`) and `AuthorizationCodeGrant(secret: ...)`. `AEG-A15` follows flags kept in a variable. `AEG-I14` also reports a privacy manifest that doesn't declare a category the code uses. `AEG-C04` lists CodePush, Expo Updates and Shorebird as evidence.
* `AEG-P01` also lists emulator and app-virtualization (cloner) checks in its evidence. They are extras and not required for a pass.

## 0.15.0

* `AEG-C01` also looks up native dependencies in OSV: Maven libraries from Gradle files, version catalogs, `gradle.lockfile` and the Android code of the app's Flutter plugins; npm packages from `package-lock.json` and `yarn.lock`; Swift packages from `Package.resolved`. OSV has no CocoaPods data, so a `Podfile.lock` is listed as not checked. Dart findings keep their message. `AEG-C01` now also runs for native Android and iOS projects.
* New `AEG-B14` (APK, AAB) and `AEG-I13` (IPA), medium (high for L2): outdated C libraries compiled into the app, from their version strings: end-of-life OpenSSL branches, zlib before 1.2.13, libpng before 1.6.37, libcurl before 8.4.0. All versions found are listed as evidence. The Flutter engine's own copies are skipped.
* New `AEG-C03` (low): direct dependencies discontinued on pub.dev (with their replacement), and Dart or npm package names one letter away from a popular package (a swapped pair of letters counts as one), which may be a typo or an imitation. The pub.dev lookup is skipped with `--offline`.
* `AEG-C01` resolves Gradle versions written as variables (`$okhttpVersion`, `ext {}` blocks, `gradle.properties`). `AEG-B14` and `AEG-I13` also date bundled SQLite by its source id (before 3.39.2: CVE-2022-35737), and treat every OpenSSL branch except the supported 3.5, 4.0 and 4.1 as end of life.

## 0.14.0

* New rules for data leaking through the UI and local storage:
  * `AEG-D15` (medium): password, PIN, card or similar fields with keyboard suggestions and autocorrect on, so the keyboard can learn them.
  * `AEG-D16` (medium): tokens, passwords or keys copied to the clipboard.
  * `AEG-D17` (low, listed for review): `flutter_local_notifications` notifications that may show codes, balances or tokens on the lock screen.
  * `AEG-D18` (low): `flutter_secure_storage` items saved with an accessibility that isn't `_this_device`, or as synchronizable.
  * `AEG-D20` (medium, high for L2): crypto keys the app generates, or key material, written to SharedPreferences, Hive or files instead of the Keystore or Keychain.
  * `AEG-P14` (low, listed for review): card and identity number fields that accessibility services can read.
* `AEG-D04` also reports Hive boxes named for secrets opened without `encryptionCipher`, and SQLite tables, drift tables, Isar collections and ObjectBox entities with password or token fields when the database isn't encrypted (no SQLCipher, no Isar `encryptionKey`).
* `AEG-D16` and `AEG-D20` also read Swift, Objective-C, Kotlin and Java: `UIPasteboard` and `ClipData` with secrets, and raw key bytes (`key.encoded`, `rawRepresentation`, `SecKeyCopyExternalRepresentation`) saved with `putString`, `UserDefaults` or file writes. Both now also run for native Android and iOS projects.

## 0.13.0

* `aegis.yaml` can tell `AEG-P01` about runtime protection it doesn't know (`rasp: packages:`) and about libraries whose device checks are not protection (`rasp: not_protection:`). Names are Dart packages, Android class prefixes or iOS frameworks and class prefixes, and work for source, APK and IPA audits. `aegis init` writes the section.
* `AEG-D02` now also reports `ws://`, `ftp://` and `mqtt://` URLs, gRPC channels with `ChannelCredentials.insecure()` and `mqtt_client` connections without `secure = true`, outside debug-only code. Its title is now "Cleartext traffic in code"; existing `http://` findings keep their message, so baselines still match.
* New `AEG-D14` (medium): a security decision (`hasPermission`, `isAuthenticated`, `verify...`, `isRooted`, ...) made only inside `assert()`, which release builds remove. Not reported when the same check is also made outside an assert.
* New `AEG-D13` (medium): debug tools that ship in release builds. Dart: Alice, DevicePreview, Stetho and Flipper used outside a `kDebugMode` check (files and folders named dev, debug, mock or staging are skipped), and Chucker with `showOnRelease = true`. Gradle: Chucker, Stetho, Flipper and LeakCanary added with `implementation` instead of `debugImplementation`. New `AEG-B13` finds them inside an APK or AAB from their manifest entries and classes; Chucker's `library-no-op` passes.
* New `AEG-D11` (high): SQL built by pasting values into the query text in sqflite, drift and sqlite3 (`rawQuery`, `execute`, `customSelect`, the `where:` of `query`, ...), where SQL expects a value (`= $id`, `LIKE '%$q%'`, `IN (...)`, `VALUES (...)`). Table and column names and constants are not reported.
* New `AEG-D12` (medium, high for L2): values pasted without encoding into code run by a WebView (`runJavaScript`, `runJavaScriptReturningResult`, `evaluateJavascript`, `loadHtmlString`, `loadData`). `jsonEncode`, `htmlEscape` and similar encodings pass.
* New `AEG-P12` (critical): Firebase security rules that let anyone, without signing in, read or write all data in Cloud Firestore, Cloud Storage or the Realtime Database, including test-mode rules (`request.time < timestamp.date(...)`) until they expire. New `AEG-P15` (medium, high for L2): rules that let any signed-in user reach all data, or let anyone write to a path. The rules files are found through `firebase.json` and by name; when the app uses these services but the rules are not in the repository, `AEG-P12` lists that for review. These rules add findings to existing reports; use `--update-baseline` to accept them.
* IPA audits now read Swift's short string literals (up to 15 bytes), which the compiler keeps inside arm64 instructions instead of the string table. An app's own check such as `name.contains("FridaGadget")` is now found by `AEG-P01` and listed in the iOS binary evidence. Checked on real release builds.
* [MASWE coverage](doc/maswe-coverage.md) lists every OWASP MASWE weakness with the aegis rules that check it. It is generated from the rules (`dart run tool/maswe_coverage.dart`) and a test keeps it current.
* 31 rules that cited no MASWE weakness now do, so their findings show it in the HTML, Markdown and JSON reports: the native and platform checks (`AEG-A11` to `AEG-A14`, `AEG-N01` to `AEG-N09`, `AEG-P11`, `AEG-I12`), the IPA checks (`AEG-I06` to `AEG-I09`), `AEG-B12`, the runtime scenarios (`AEG-R09`, `AEG-R10`) and the resilience probe results (`AEG-R01` to `AEG-R08`).
* The GitHub Action retries installing aegis when pub.dev is briefly unreachable, and a release now updates the action only once pub.dev serves the new version.

## 0.12.1

* The README opens with a screenshot of the HTML report, and pub.dev shows it as the package screenshot.
* New [GitHub Action](https://github.com/khaledSayedAbdellah/aegis-action): `uses: khaledSayedAbdellah/aegis-action@v1` runs aegis and reports to code scanning, annotations, the job summary and a reports artifact, with the score and counts as step outputs. It is kept in `action/` and published with each release.

## 0.12.0

* `AEG-P01` (no runtime protection) no longer checks only for a few RASP packages in `pubspec.yaml`. It looks at Android and iOS separately and counts a Dart package only when the code imports it: known RASP packages, packages named for it, and any package whose own native code checks for root or jailbreak. It also finds native SDKs (freeRASP, RootBeer, IOSSecuritySuite, DTTJailbreakDetection, Approov, Zimperium, DexGuard, DexProtector) declared in Gradle, CocoaPods, Swift Package Manager or package.json and used by the native code, and the app's own root/jailbreak, debugger and hooking checks in Dart, Kotlin/Java or Swift/Objective-C. Own checks that cover only some of these are reported with what is missing, and declared but unused protection is reported as such. What was found is listed as evidence.
* `AEG-P01` now also runs for native Android and iOS projects.
* `AEG-P01` now also runs when only an APK, AAB or IPA is audited. It reads the DEX files, the native libraries and the iOS binaries and attributes each root, jailbreak, debugger and hooking check to the code that holds it: a RASP SDK (passes), the app's own classes or compiled Dart code (judged like own checks in source), or a crash or analytics library.
* Root and jailbreak checks of crash and analytics libraries (Sentry, Firebase Crashlytics, Bugsnag, Instabug, Datadog, AppsFlyer, Adjust, New Relic, App Center, Embrace) are never counted as runtime protection, in source or in a binary: they only label that library's reports. When they are the only checks the finding says so. When a binary's checks are in renamed or unidentifiable code next to one of these libraries, the rule gives no verdict and lists them for review. An encrypted App Store IPA makes the rule incomplete.
* To read the native code of packages, aegis now also finds them in the pub cache at the versions in `pubspec.lock`, and runs `flutter pub get` or `dart pub get` when the dependencies are not resolved (with `--enforce-lockfile` when a lock file exists, and `--offline` in an offline audit). The new `--no-pub-get` flag turns this off. The evidence section says when pub get ran and which packages could not be read.

## 0.11.0

* `aegis run` also saves a short PDF report named `<mode>-<profile>-<date>.pdf` (for example `apk-L2+R-2026-11-12.pdf`) next to the other reports. It contains the score, the category scores and the open findings only, new and previously known, each with its details. The new `pdf` format is on by default for `run` and available with `-f pdf` everywhere. It is printed in the report language with a headless Chrome, Edge, Chromium or Brave, or the browser in `AEGIS_BROWSER` / `CHROME_PATH`. Without a browser the PDF is skipped with a message and the run continues.
* The HTML report has print styles: light colors, A4 pages and no cards split across pages.

## 0.10.2

* The README starts with a table of contents linking every section. The translation catalog and extended MASVS analysis sections now come before License.

## 0.10.1

* The README installs aegis from pub.dev (`dart pub global activate aegis`), shows the pub.dev version, pub points and CI badges, and documents the release steps. Installing from GitHub or a local clone remains available.
* Releases are published from version tags through pub.dev's GitHub Actions publishing.

## 0.10.0

### Breaking changes

* Remove `run --mode all` and automatic artifact selection. `run` now asks for `code`, `apk`, `aab` or `ipa` when no mode is supplied; non-interactive runs must pass `--mode`. Explicit artifact overrides must match the chosen mode.
* Ask IPA runtime audits to choose iOS Simulator or a physical iPhone/iPad. Add `--ios-target simulator|device` for explicit/CI selection, isolate the chosen environment from the other YAML settings, reject conflicting CLI options and never fall back to another target. Static-only `--no-probe` runs need no target.
* Keep terminal messages, menus and console summaries in English regardless of `--lang`, YAML or system locale. HTML and Markdown report files retain the selected language.

### Added and changed

* Discover React Native/Expo and other JavaScript/TypeScript source trees plus KMP shared/target sources. Add lexical secret/logging, TLS, WebView, crypto and direct sensitive-storage checks, preserve native bridge/configuration inspection, and report source inventory and unsupported inputs without awarding score for discovery.
* Build native Xcode Simulator apps automatically, matching IPA identity and version with explicit ambiguity handling, verified output receipts and optional project/scheme/configuration settings.
* Discover standalone Kotlin/Java/Swift/Objective-C projects, inspect native modules and platform configuration, reuse native security checks and add redacted source-secret/sensitive-logging rules. Keep Flutter-only rules out of native audits and preserve incomplete coverage for unreadable inputs.
* Label scores from incomplete audits as provisional beside the score in HTML, Markdown and terminal output, with matching JSON/SARIF flags; preserve scoring and verified failures.
* Group supporting security evidence into one expandable HTML card or Markdown heading per rule, preserving each observation and source without changing findings or JSON data.
* Show verified Simulator jailbreak/signing failure verdicts before coverage limitations in report summaries and probe evidence, consistently in Arabic and English.
* Prevent reuse of incomplete Simulator app bundles after failed or interrupted automatic builds, including disk-full failures during Flutter's final copy.
* Observe both UIApplication and UIScene background transitions with bounded polling on iOS Simulator.
* Add six generic platform protection check families (`AEG-P11`, `AEG-N05`–`AEG-N07`, `AEG-I12`, `AEG-A14`) for screen exposure, backup policy, key access, iOS Universal Links, WebViews and Android obscured-touch filtering. Collect bounded launch-time facts without app-specific inputs and leave host security unchanged. Without a requested runtime observation their output is evidence only: outside the score, never a pass, and not an incomplete audit, so static audits still complete under `--strict` and `--update-baseline`. A concrete finding fails the rule and stays in the score even with partial coverage; a requested observation that returned nothing or stopped at a collector bound stays incomplete. The probe records which automatic observers it started (`platformObserverAttempts` in JSON), so an observer that failed is distinguished from one that never ran: the optional Android instrumented observer is requested only once it started, which happens only when the app kept running under the Frida check.
* Add the `evidenceOnly` rule status for rules that finish with review evidence and no verdict (the platform protection rules, `AEG-T01`, compiled-reference-only native checks, a finished `AEG-R09` scenario without interception). It is outside the score and MASVS coverage, is never a pass, and does not make the audit incomplete. JSON reports it as `"status": "evidenceOnly"` with a `summary.evidenceOnly` count; the console lists these rules under their own heading.
* Extend offline IPA analysis with built-in Objective-C relationships, Swift context/type-reference metadata, conservative nominal-name demangling and expanded protection references. Reports retain provenance and localized extraction limits; no external backend or runtime verdict changes.
* Show explicit Simulator jailbreak/signing verdicts and scoped failure findings when execution continues; preserve full-iOS coverage limitations and strict incompleteness.
* Add AEG-A11–A13, N01–N04, I10–I11, B12 and T01: final-manifest link/permission checks, bounded domain association verification, native API/configuration analysis, entitlement/ATS review, ELF hardening and tracker inventory.
* Add bilingual evidence outside scoring/coverage, and bounded ZIP decompression for binary inspection.
* Add opt-in R09/R10 runtime scenario orchestration, certificate-substitution capture and redacted synthetic-marker collection; absent evidence and unsupported channels remain incomplete. The scenario runs a command and tool paths taken from the project's `aegis.yaml`, so it executes only when `aegis run --runtime-scenario` is passed; `enabled: true` in the file alone never runs it. A finished scenario ends R09 as failed (interception accepted) or evidence only (silence is never a pinning pass); it stays incomplete only when a requested phase, the baseline or cleanup did not finish. A scenario part with nothing configured (`hosts` for R09, `marker_env` for R10) is not applicable rather than incomplete.
* Include all new configuration in `init`; keep terminal output English and report translations in ARB.
* Add device-independent IPA Mach-O checks for PIE, executable-memory requests and source debug entries, plus a separate static resilience-reference inventory. Inspect bundled frameworks and extensions; keep runtime verdicts distinct and report encrypted, missing or unreadable evidence.

## 0.9.0

* Make `setup` ask for Android, iOS or Both. `--android` prepares both Android AVDs and bundletool; `--ios` stays iOS-only; `--both` runs independent stages in Android-first order and reports unsupported iOS on non-Mac hosts without undoing Android setup. Keep `--aab` as an Android alias; CI must select a platform explicitly.
* Honor explicit Simulator flavor/target changes for automatically discovered products, and retain verified build inputs for reuse. Correct release installation references and declare synthetic credential fixtures for Pub validation.
* Move report, rule and setup/doctor translations to validated ARB catalogs with generated Dart accessors. Translate iOS probe evidence, limitations, finding excerpts and incomplete/skip reasons in Arabic reports while preserving English JSON evidence and original code/tool output.
* Add partial Xcode Simulator jailbreak-file-indicator and ad-hoc signing-metadata experiments, with verified controls, separate observations and explicit Arabic/English limitations. Full jailbreak/signing checks remain incomplete in strict mode; no macOS security settings are changed.
* `aegis init` now writes every supported YAML setting, with defaults and editable placeholders for unknown paths, device IDs, flavors, and fingerprints. Unfilled placeholders are treated as unset.
* Automatically build missing or mismatched Flutter iOS Simulator apps during `run`/`probe`, using the IPA version/build, verifying the generated platform and identity, and retaining build logs. Add optional `ios_simulator_flavor` and `ios_simulator_target` settings to `init`.
* Audit iOS IPAs with `--ipa` or `aegis run --mode ipa`. The iOS runtime probe uses Xcode on dedicated devices for jailbreak, Frida, LLDB, and signing identity changes. Configure `ios_simulator` and `ios_simulator_app` in `aegis.yaml` to run LLDB and Frida automatically on a matching Simulator build.
* `aegis setup --ios` installs Frida and the pinned iOS Gadget. A provisioned Development IPA can be probed for Frida on a stock USB-connected device configured as `ios_control_device`.
* `aegis setup` prepares separate rooted and unrooted Android 14 emulators. APK and AAB audits use both by default. The runtime probe verifies each test condition and reports continued execution under verified conditions as a process-level finding under MAS-R. Android self-exit records provide process-level blocking evidence. Optional app events provide a verdict on a specific operation.
* AAB probes accept a signed companion APK, a bundletool `.apks` archive or a folder with one device-specific set of signed APKs. Aegis verifies the first-install APKs for each emulator and can require an expected app-signing certificate fingerprint. Set `probe_apk` and `probe_cert_sha256` in `aegis.yaml` or override them on the command line. `aegis init` includes both settings as active keys with editable placeholders.
* `--strict` rejects an incomplete requested probe under any MAS profile. Reports distinguish incomplete checks from checks outside the profile or checks that do not apply.
* The binary audit rejects unreadable Android manifests and resolves the network security configuration referenced by the manifest, including resource aliases and configuration variants.

## 0.7.0

* **The resilience probe is part of `aegis run`.** `aegis run --mode apk|aab|all` runs the probe on the emulator first, then the static audit, and writes one report with both. Its results are new rules **AEG-R01** (root, RESILIENCE-1), **AEG-R02** (Frida, RESILIENCE-4), **AEG-R03** (debugger, RESILIENCE-4) and **AEG-R04** (re-signed copy, RESILIENCE-2), profile MAS-R: a gap is an ordinary finding that lowers the score, enters the baseline and triggers `fail_on`; an inconclusive check, a skipped probe or an app that does not stay alive on a clean emulator is not applicable, with the reason. Findings point to `<app>!/runtime`, so the baseline matches across builds.
* Every report format has a probe section: the baseline, each check's result, what was observed, its MASVS/MASTG controls and rule, or why the probe was skipped. JSON has a `probe` object.
* **The APK/AAB comes from aegis.yaml.** New keys `apk:` and `aab:` (relative to the project, or absolute). `--mode apk`/`aab` require them and stop with the line to add, or the build command when the file is missing; `--mode all` uses `apk:`, else `aab:`, else audits the code only. `aegis run` no longer picks the newest file in `build/` by itself (build names change with flavors and versions). `aegis init` writes both keys as commented examples.
* Missing probe tools, an unreadable package name or an AAB that won't convert: the probe is skipped with the reason and the static audit continues. `--no-probe` skips it on purpose. Plain `aegis` (CI) never runs the probe, even with `--apk`.
* `aegis probe` stays as a probe-only shortcut. Without a path it uses `apk:`/`aab:` from the project's aegis.yaml instead of searching `build/`.

## 0.6.0

* `aegis probe`: verify an app's anti-tampering on an emulator. It installs the app on the `aegis-probe` AVD, checks it stays alive on a clean emulator (the baseline gate), then applies each standard OWASP MASTG resilience condition — root (MASTG-TEST-0048), debugger (0045), Frida instrumentation (0046) and a re-signed build (0047) — and reports whether the app's own protection reacted (blocked), did not (notBlocked) or the check was inconclusive, mapped to MASVS-RESILIENCE. Vendor-agnostic: it sets the standard condition and observes, it does not try to defeat a specific protection. A gap is a finding only under a profile that includes MAS-R. Observations come only from the device (process state, logcat) and only from the app's own process, never assumed; on a crash after re-signing it shows the app's crash line and whether it points to an integrity check or a signature-bound service. Takes an APK or an AAB (converted to a universal APK with bundletool). Reads the profile from the app's own project (`--project`/`--profile` to override), stops frida-server before the baseline and after the Frida check, and ends with a static line saying whether the build is obfuscated.

* `aegis doctor` and `aegis setup`: prepare the toolchain for the resilience probe. `doctor` checks Java, the Android SDK and its command-line/platform/build tools, the emulator and an Android 14 image, the `aegis-probe` AVD, Python, Frida and `frida-server` (and bundletool with `--aab`), reporting each as present, installable or install-it-yourself; it changes nothing. `setup` installs the missing ones and skips the present ones, so a second run does nothing. The Android SDK and JDK are resolved the way Flutter resolves them (`flutter config`, then the usual locations, then `flutter doctor -v`), and are never installed by aegis. What aegis installs lives under `~/.aegis`; the SDK packages are installed with one `sdkmanager` call that asks you to accept the licenses. Downloads (frida-server, bundletool) are pinned and checked against their SHA-256; a mismatch is deleted and the step fails. `aegis setup --remove` deletes what aegis installed under `~/.aegis` and the `aegis-probe` AVD, never your Java or Android SDK. Resolved paths are cached in `~/.aegis/tools.json`. New dependency: `archive` (unpacks `frida-server`'s `.xz`).

## 0.5.0

* `aegis init`: asks what kind of app it is (or takes `--profile`/`--lang`) and writes aegis.yaml.
* `aegis run [--mode all|code|apk|aab]`: friendly defaults for people, not CI. It finds the newest release APK/AAB under `build/app/outputs/` by itself, prints the report, writes `build/aegis-report.html` in the project and opens it in the browser when run in a terminal (`--no-open` to skip), and follows the system language when aegis.yaml has no `lang:`.
* Plain `aegis` with options is unchanged, for scripts and CI.
* AEG-D01: values assigned to names ending in `Hash`, `Digest`, `Sha256`, `Checksum` or `Fingerprint` are hashes, not secrets (storing a password's hash instead of the password is the fix D01 asks for).
* **New score.** The worst open problem picks the band (none 100, low 90–99, medium 70–89, high 40–69, critical 0–39) and the grade (A, A, B/C, D, F); inside the band every failing rule lowers the score (`band start + width × e^(−penalty/20)`, penalty critical 10 / high 6 / medium 3 / low 1, more findings of one rule up to ×2). Apps with the same worst problem but more other problems now score lower, more profile rules show up in the number, and fixing anything never lowers it. Scores are lower than with 0.4 while a high or critical problem is open: check `min_score`.
* Reports say which rules keep the score in its band, the score once they are fixed, and the single fixes worth most points. JSON score: `worstSeverity`, `band`, `blockingRules`, `afterBlockingFixed`, `gains`, `penalty`.
* Categories use the same formula and are coloured by their worst open problem (console, HTML, Markdown 🔴🟠🟡✅), listing their failing rules; JSON categories get `failedRuleIds` and `worstSeverity`.
* MASVS coverage table (Markdown, Azure summary tab): a control is ✅ only when all its rules passed and ❌ when one failed (known findings included), with the failing rules in bold. It used to show ✅ for every control that was merely checked. JSON controls get `failedRules`.

## 0.4.0

* Android App Bundles: `--apk` also takes an `.aab`. aegis decodes the protobuf manifest and res/xml files (aapt2 format) in pure Dart, scans the base and feature modules' code, resource table and assets, and skips `BUNDLE-METADATA/`. All APK rules apply.
* AEG-B10 knows that Google Play re-signs bundles: it fails when freeRASP's `signingCertHashes` only has the upload key, and is not applicable when the upload key is not listed.
* Reports label the binary as "App bundle (AAB)" and mark its certificate as the upload key; JSON `binary.kind` is `APK` or `AAB`.
* Binary rule titles, descriptions and findings say "AAB" instead of "APK" when a bundle is audited.
* Baselines: `x.aab!/...` and `x.apk!/...` findings match each other.

## 0.3.0

* Baselines: `--update-baseline` records today's findings in `aegis-baseline.json`; later runs report **new**, **known** and **fixed** findings separately and `--fail-on` only reacts to new ones. Matching ignores line numbers and the APK file name. Known findings still count in the score.
* `--baseline <file>`, `--ignore-baseline` and `baseline:` in `aegis.yaml`.
* JSON findings carry a stable `fingerprint`; SARIF results carry `partialFingerprints` and `baselineState`.
* Azure Pipelines: `ci/azure-pipelines/aegis-steps.yml` steps template (install from pub.dev/git/path, build annotations, summary tab, report artifact, optional Scans tab and Advanced Security) and a full example pipeline.
* `-f azure` prints Azure Pipelines annotations for new findings and marks the step "succeeded with issues" when they are below `--fail-on`.
* A run without `--apk` no longer lists the baseline's APK findings as fixed.

## 0.2.0

* `--apk`: audit the release APK, alone or together with the source. aegis reads the zip, binary XML manifests and v1/v2/v3 signing certificates itself, with no external tools.
* 11 APK rules (AEG-B01..B11): debug builds, merged manifest, library-added components and permissions, build-time secrets in libapp.so / dex / resources / assets, real obfuscation, debug certificate, freeRASP hash mismatch, SDK levels.
* Source and APK findings are de-duplicated.
* Reports show the APK signing certificate SHA-256 in Base64 (the value freeRASP expects).
* Git and path dependencies (your own packages) are scanned with the app (`scan_packages`, on by default); reports list them.
* Debug-only guards such as `if (config.enableLogging)` are recognized, not just `kDebugMode`.
* AEG-P08 is "not applicable" instead of passing when no `authenticate()` call is visible.
* Passed rules show a "healthy" title (e.g. "App Transport Security is enabled").

## 0.1.0

* First release.
* 36 rules across protection correctness (freeRASP wiring/config/reactions, App Check, pinning, local_auth, screen protection, obfuscation), Android, iOS, Dart code and dependencies.
* OWASP MAS profiles (L1, L2, R) with presets, severity caps and MASVS coverage.
* Console, JSON, Markdown, HTML and SARIF reports in English and Arabic.
* `aegis.yaml` configuration and inline `aegis:ignore` suppression.
