<!--
SPDX-FileCopyrightText: 2026 Philip Eklöf

SPDX-License-Identifier: Apache-2.0
-->

# Testing

`make check` runs all tests and checks. It needs `staticcheck` and `reuse`.
Its parts can also be run on their own.

- `make test` runs the Go tests.
- `make race` runs them with the race detector, which needs a C compiler.
- `make vet` runs `go vet` and `staticcheck`.

The rest of `make check` runs `gofmt` and `reuse lint` and checks that the
Markdown files keep to 80 columns.

On pushes and pull requests, GitHub Actions builds the signer and manual page
on Linux and runs `make check` with Android's `apksigner` on the path. A
separate workflow reports REUSE compliance.

## What the tests cover

The tests use temporary keys in memory behind a simulated card. They never
access a real card.

- The tests of the command check option syntax, help and version output and
  exit statuses. They also check slot and reader selection, rejection of file
  and PIN options, signature counts, certificate mismatches, failed operations
  and output collisions. An APK with too many files for a v1 signature has to
  be refused, and the terminal has to be restored when the PIN prompt is
  interrupted. The messages are compared for slots with different PIN and touch
  policies, and for a wrong or blocked PIN, a missed touch and a certificate of
  another key.
- The tests of the APK formats sign small generated APKs and verify them with
  the packages `internal/apkverifier` and `internal/verifier`. Only the tests
  use these packages.
- APKs that changed after signing have to be rejected. This covers v1, v2, v3,
  v3.1 and v4. For v1 it includes added and removed files.
- Signatures in v2 and v4 whose public key is not the one in the certificate
  have to be rejected, and so do v4 signatures of another APK or by another
  signer.

The helpers in `internal/testutil` make the keys, certificates and ZIP files.

## Android's apksigner

If `apksigner` is on the path, `TestAndroidVerifier` asks it to verify the
generated signatures. `TestAndroidSigner` checks that the Go verifier accepts
signatures made by `apksigner`, with and without verity digests. Both are
skipped when it is missing.

`TestAndroidVerifier` can sign a real build instead of the small test APK.

```sh
TEST_UNSIGNED_APK=/path/to/unsigned.apk make test
```

The APK is only read, and the other tests don't use it. The tests fail if the
variable is set and `apksigner` is missing.

## Hardware

No test covers entering a PIN, the touch or the card itself. Test these by hand
with a known APK before a release. Choose a new output name each time.

1. Sign it with the default options and
   [verify the result](../README.md#verify). With an RSA key, the same APK gives
   the same signed APK every time, and `cmp` can compare it with one from an
   earlier version.
2. Sign it with `--v1 --v2 --v3.1 --v4`. This asks for the PIN once and makes
   six signatures. Verify the APK with `--min-sdk-version 23`, as `apksigner`
   otherwise skips v1 and v2 when the app doesn't need them.
3. Enter a wrong PIN once. Only do this with a test YubiKey, and check with
   `ykman piv info` that it has at least two PIN tries left, as the last one
   blocks the PIN. The command says how many tries are left and stops. Sign
   again with the right PIN, which resets the count.
4. Let a touch time out. The error names the signature and the missed touch.
5. Press Ctrl-C at the PIN prompt. The terminal has to show what you type
   afterwards.
