# Benchmark

Audits public, intentionally vulnerable apps and checks that aegis finds what
each one documents. It is for developing aegis and is not part of the pub
package.

```bash
dart run benchmark/run.dart                 # every app
dart run benchmark/run.dart --app dvma      # one app
dart run benchmark/run.dart --update        # save results.json
```

- `apps.yaml` lists each app, pinned to a commit (source) or to a release
  file and its SHA-256 (binaries), with the rules that must fail and why.
- Downloads go to `~/.cache/aegis-benchmark` (or `AEGIS_BENCHMARK_CACHE`),
  outside the repository, so audits of aegis itself never see them. Nothing
  from the apps is committed; each keeps its own license.
- `results.json` is the last saved run. A rule that failed there and no
  longer fails is a regression; a rule that fails for the first time is
  listed as `new` to review.
- For the OWASP MASTG demos it also counts how many demo folders get at least
  one finding and lists the rest with their titles.
- Well-kept public apps (`clean: true`) catch false positives: every rule
  that fails on them must be listed under `allowed`, with why the finding is
  real or acceptable there.
- Every report format is rendered for every app, in English and Arabic.

The run exits with code 1 when an expected rule is missed or a regression
shows up.

## The network test

`run.dart` never opens an app, so the network test (`AEG-R09`) has its own
benchmark, on a real device:

```bash
dart run benchmark/network.dart         # the Android emulator
dart run benchmark/network.dart --ios   # an iOS Simulator
```

It needs Flutter and internet access, with `aegis setup --android` for Android
or Xcode for iOS, and takes a few minutes. Run both before a release that
changes the probe. It is not in the weekly workflow, which has no emulator.

- `network_app` is a small Flutter app that calls nine public hosts, each with
  a different TLS setup: no pinning, code that only looks like pinning, and
  the common ways to pin in Dart and in native code.
- `network.dart` lists what aegis must say about each host, and fails when a
  result differs. It first checks that every call works with nothing changed,
  since a wrong pin refuses a swapped certificate too.
- One host differs on purpose: Dart ignores the pins of Android's network
  security config, but follows `NSPinnedDomains` on iOS.
- `network_app/assets/pins.json` holds the pins, and the app reads them from
  there. The hosts renew their certificates every few weeks, so each run first
  updates that file and builds the app again. To update only the file:
  `dart run benchmark/network_pins.dart`. When a run changed it, commit it.
- For iOS it uses the booted iPhone Simulator, or starts one and closes it.
