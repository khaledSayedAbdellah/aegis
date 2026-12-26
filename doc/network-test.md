# The network test

`aegis run` tests whether the app refuses a TLS certificate that was swapped on its way to the server. The result is rule [AEG-R09](rules/AEG-R09.md). It runs with `--mode apk` or `aab`, and with `--mode ipa --ios-target simulator`. Nothing has to be installed beyond `aegis setup`, and no proxy or certificate is set up on your computer.

## What it does

The app runs on the rooted `aegis-probe` emulator, or on your `ios_simulator`. Its HTTPS connections are sent to a small relay inside aegis:

1. **Nothing changed.** The relay passes everything on, and lists the servers the app reaches.
2. **A certificate no device trusts**, for every server from step 1. An app that still sends its request has certificate validation turned off.
3. **A certificate the device does trust**, for your `pinned_hosts` only. An app without pinning accepts it. Refusing it is what pinning is for.

Refusing one server can stop the app before it calls the next, such as a login before the API. So in steps 2 and 3 the servers it did not get to are tested again without the others: first together, then up to five of them one by one. The app is opened once more for each.

The app starts with cleared data each time, and the redirect and the test certificate are removed at the end:

- **Android:** both live in the emulator's memory, so a restart removes them too.
- **iOS:** the redirect is a small library loaded into the app's process only, so your Mac's own connections are not touched. The certificate is added to that Simulator, never to your Mac's keychain, and only that one is removed again. If a run is killed halfway, the next one removes it; its private key is deleted with each run.

The relay does not store, log or report what the app sends, only that it sent a request.

## Order

The app is installed again for this test, so nothing is shared with the other tests of the probe (root, debugger, Frida, re-signing). It is opened again for each step, with no debugger attached. So an app that closes when it finds a debugger is still tested here.

On iOS the Simulator build is usually a *debug build*. That is not the same as a *debugger*, and does not fail this test by itself:

| The app | Result |
|---|---|
| Same TLS and pinning code in debug and release | The real result |
| Turns pinning off in debug builds | Failed, although the release build may be fine |
| Closes on a Simulator or in a debug build, before any test | Incomplete, with the reason. Not a failure |

For the last two, leave pinning on and turn off only the protection that closes the app, in debug builds: `if (kReleaseMode) startProtection();`. The Simulator then reports that protection as missing (AEG-R05 to AEG-R08), since that build has none: test it on a physical device.

## Settings

Both are optional:

```yaml
network_test:
  pinned_hosts: [api.example.com]
  flow: test/login_flow.yaml
```

- `pinned_hosts`: your own hosts that must refuse any other certificate. Without it steps 1 and 2 still run, and the report lists the servers the app reached, so you can pick yours. Hosts of SDKs, such as Firebase, are normally not pinned: don't list them.
- `flow`: a [Maestro](https://maestro.mobile.dev) flow, for an app that calls its servers only after some steps, such as a login or opening a screen. Install Maestro yourself. It runs in every step; after a certificate is refused it may stop early, which is expected.

On iOS the flow must not start the app again, since the new process would not have the redirect: use `launchApp: {stopApp: false}`.

An app without a login needs no `flow` if it calls its servers when it opens.

**Never write a password in the flow or in `aegis.yaml`.** Maestro reads environment variables that start with `MAESTRO_`, so export `MAESTRO_PASSWORD` in your shell and use `${MAESTRO_PASSWORD}` in the flow. Use a test account.

## Results

| Result | When |
|---|---|
| Failed | A server accepted the untrusted certificate, or a pinned host accepted the trusted one. |
| Passed | Every host in `pinned_hosts` refused, every other server the app reached refused the untrusted one, and every connection named its server. |
| Incomplete | `network_test` is set, but a server has no answer (the report names it), a connection did not name its server, the flow did not finish, the app closed, or the probe did not run. |
| For review | `network_test` is not set, so pinning was not tested. The report also names the servers without an answer, and says when a connection did not name its server. The audit still counts as complete. |

A refusal counts only while the app is running, and in step 3 only when the app can see the test certificate in the device's trust store. An app that opens the connection and then sends nothing counts as refusing only if it did send that server a request in step 1.

## Limits

- **iOS: the Simulator only.** For a physical iPhone, use [the runtime scenario](runtime-security.md). The Simulator build is usually a debug one, so code that changes TLS or pinning between debug and release (`kDebugMode`, `#if DEBUG`) is tested as debug. The report says so.
- iOS: a `WKWebView` and background downloads connect from another process, so they are not seen.
- An app that closes on a rooted device can't be tested on Android. Test a build without that protection.
- Only port 443. HTTP/3 and IPv6 are blocked during the test, so the app falls back to TCP over IPv4.
- Only connections that name their server. Native code that calls an IP address, such as `https://203.0.113.10`, doesn't: aegis can't tell where that connection goes, so it closes it, and the report says so. Dart sends the address as the name, so its calls are tested.
- It covers the servers the app called during the test, not every server in its code. Each step watches the app for at least 10 seconds after it opened, or after the `flow`: a call that comes later is not seen.

To turn it off: `rules: {AEG-R09: false}`, or `--no-probe` for the whole probe. To run only this: `aegis probe --only network`.
