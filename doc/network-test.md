# The network test

`aegis run --mode apk` (or `aab`) tests whether the app refuses a TLS certificate that was swapped on its way to the server. The result is rule [AEG-R09](rules/AEG-R09.md). Nothing has to be installed beyond `aegis setup --android`, and no proxy or certificate is set up on your computer.

## What it does

On the rooted `aegis-probe` emulator, the app's HTTPS connections are sent to a small relay inside aegis:

1. **Nothing changed.** The relay passes everything on, and lists the servers the app reaches.
2. **A certificate no device trusts**, for every server from step 1. An app that still sends its request has certificate validation turned off.
3. **A certificate the emulator does trust**, for your `pinned_hosts` only. An app without pinning accepts it. Refusing it is what pinning is for.

The app starts with cleared data before each step. The redirect and the test certificate are removed at the end; both live in the emulator's memory, so a restart removes them too. The relay does not store, log or report what the app sends, only that it sent a request.

## Settings

Both are optional:

```yaml
network_test:
  pinned_hosts: [api.example.com]
  flow: test/login_flow.yaml
```

- `pinned_hosts`: your own hosts that must refuse any other certificate. Without it steps 1 and 2 still run, and the report lists the servers the app reached, so you can pick yours. Hosts of SDKs, such as Firebase, are normally not pinned: don't list them.
- `flow`: a [Maestro](https://maestro.mobile.dev) flow, for an app that calls its servers only after some steps, such as a login or opening a screen. Install Maestro yourself. It runs in every step; after a certificate is refused it may stop early, which is expected.

An app without a login needs no `flow` if it calls its servers when it opens.

**Never write a password in the flow or in `aegis.yaml`.** Maestro reads environment variables that start with `MAESTRO_`, so export `MAESTRO_PASSWORD` in your shell and use `${MAESTRO_PASSWORD}` in the flow. Use a test account.

## Results

| Result | When |
|---|---|
| Failed | A server accepted the untrusted certificate, or a pinned host accepted the trusted one. |
| Passed | Every host in `pinned_hosts` refused, and no server accepted the untrusted one. |
| Incomplete | `network_test` is set, but a pinned host was not reached, the flow did not finish, the app closed, or the probe did not run. |
| For review | `network_test` is not set, so pinning was not tested. The audit still counts as complete. |

A refusal counts only while the app is running, and in step 3 only when the app can see the test certificate in the emulator's trust store. An app that opens the connection and then sends nothing counts as refusing only if it did send that server a request in step 1.

## Limits

- Android only. For iOS, use [the runtime scenario](runtime-security.md).
- An app that closes on a rooted device can't be tested here. Test a build without that protection.
- Only port 443, and only connections that name their server. HTTP/3 and IPv6 are blocked during the test, so the app falls back to TCP over IPv4.
- It covers the servers the app called during the test, not every server in its code.

To turn it off: `rules: {AEG-R09: false}`, or `--no-probe` for the whole probe. To run only this: `aegis probe --only network`.
