<!--
SPDX-FileCopyrightText: 2026 Philip Eklöf

SPDX-License-Identifier: Apache-2.0
-->

# apk-piv-sign

apk-piv-sign signs an Android APK with a YubiKey through
[piv-go](https://github.com/go-piv/piv-go). It reads the certificate from
the selected PIV slot and asks that slot to sign. The private key stays
on the card. The command has no file, environment or software key option.

The default uses slot `9c` and APK Signature Scheme v3. This takes one
signature and suits apps that require Android 9 or later. Apps that also
support older versions need [more signatures](#choose-the-signatures).

## Build

apk-piv-sign supports Linux only.

On Debian, install Go 1.26 or later, Make, a C compiler, `pkg-config`
and `libpcsclite-dev`. Build on a machine compatible with the signing
computer:

```sh
make
```

This builds `build/apk-piv-sign`. To read the [manual](doc/apk-piv-sign.1.md)
in a terminal, install `go-md2man` and run:

```sh
make man
man -l build/man/apk-piv-sign.1
```

`make clean` removes the executable and the generated manual page. It
leaves any APKs in place.

You can also install the latest release with Go. This needs the packages
above except Make, but no copy of the repository. Go puts the executable
in `~/go/bin` unless you have set another directory, and doesn't install
the manual page:

```sh
go install pxy.se/go/apk-piv-sign/cmd/apk-piv-sign@latest
```

Copy the trusted `apk-piv-sign` executable to the signing computer.
On Debian that computer needs `libpcsclite1`, `pcscd` and a smart card
driver such as `libccid`. Enable the PC/SC service or its socket.
Signing works offline without Go, Java, the Android SDK or a PKCS #11
module.

## Sign

Use a slot that already has an RSA or ECDSA key and its matching X.509
certificate. For updates, check that the certificate fingerprint matches
the one from your previous release. The command never provisions a slot.

Transfer the unsigned, aligned APK to the signing computer. Check that it
is the build you intend to sign. Run this in a terminal:

```sh
./apk-piv-sign -o app-release.apk app-release-unsigned.apk
```

Give the unsigned APK as the only argument. Use `-o` or `--output` to
choose a new file for the signed APK. Options can come before or after
the argument. Use `--` before an input name that starts with a dash.

The command first shows the slot, its certificate with the SHA-256
fingerprint and the signatures it is about to make. Stop it with Ctrl-C
if something is wrong. It then says when to enter the PIV PIN and when to
touch the key, and which signature this is for:

```
Signing app-release-unsigned.apk
  Reader:       Yubico YubiKey CCID 00 00
  Slot:         9c (RSA 2048)
  Certificate:  CN=Example
  SHA-256:      0a1b2c...
  Signatures:   v3

This slot needs the PIN and a touch for each signature.

v3: Enter PIV PIN:
v3: Touch the YubiKey now
v3: Signed

Wrote app-release.apk
```

The slot policy determines when the card needs a PIN or touch. YubiKeys
with firmware older than 5.3 can't report it, and the command then always
asks for the PIN. When there are several signatures, you enter the PIN
once. The command keeps it in memory until they are made. The prompt hides
the PIN and refuses redirected input. A failed operation stops signing
without retrying the PIN.

If there are several readers, the command lists them and stops. Pass the
exact name with `-r` or `--reader`. Use `-s` or `--slot` to select a
hexadecimal slot number such as `9c`, `9a`, `9d`, `9e` or `82` through `95`.

```sh
./apk-piv-sign --reader 'reader name' -s 9a -o signed.apk unsigned.apk
```

The input and signed APK must fit in memory together. The command checks
each signature against the slot's public key before writing the results.
Choose new output names. It refuses to overwrite an existing file.

## Verify

Copy the signed APK back. You can check it on the build computer with
[Android's verifier](https://developer.android.com/tools/apksigner):

```sh
apksigner verify --verbose --print-certs app-release.apk
```

Compare the reported certificate SHA-256 digest with the fingerprint
shown on the signing computer.

If you made a detached v4 signature with `--v4`, copy the `.idsig` file
too and name it when you verify the APK:

```sh
apksigner verify --verbose --print-certs \
  --v4-signature-file app-release.apk.idsig app-release.apk
```

Check that the line `Verified using v4 scheme` ends with `true`. A v4
signature that doesn't match can leave it at `false` while `apksigner`
still reports success. Without `--v4-signature-file` it ignores the
`.idsig` file.

With `--v1`, `apksigner` can warn that files in `META-INF` are not
protected by the signature. This is expected, as v1 never covers these.
The v2 and v3 signatures cover the whole APK.

## Choose the signatures

The oldest Android version that the app supports decides which signatures
it needs. Android can't install an APK that only has newer ones.

| Oldest Android version | `minSdkVersion` | Options     |
|------------------------|-----------------|-------------|
| 9 or later             | 28 or higher    | none        |
| 7 or 8                 | 24 to 27        | `--v2`      |
| 4.3 to 6               | 18 to 23        | `--v1 --v2` |

The v1 signature uses SHA-256, which older versions don't support. With an
ECDSA key it needs Android 5 (`minSdkVersion` 21) or later.

Check this yourself, as `apksigner` also accepts an APK that only has a v3
signature when the app supports Android 7 or 8.

Each Android version uses the newest signature that it knows. Adding older
ones doesn't make the APK safer on new phones. Each additional signature
can require another touch. All of them use the same PIV slot and
certificate.

- `--v1` adds a JAR signature. `--v2` adds an APK v2 signature.
- `--no-v3` disables the default. For example, `--v2 --no-v3` writes
  only a v2 signature.
- `--v3.1` adds a v3.1 block starting at SDK 33 and ends the v3 range just
  before it. This option does not rotate keys or create a signing lineage.
  It has no benefit for a release, as both signatures use the same key.
- `--v4` also writes a detached signature to the output name plus `.idsig`.
  It is for incremental installs with `adb` on Android 11 or later. It
  needs v2 or v3 and includes v4.1 when combined with `--v3.1`. The
  verifier needs the APK to reconstruct the Merkle tree. Use `--v4-out`
  to choose a different name.
- `-a` or `--align` aligns stored ZIP entries to four bytes. For apps
  with native libraries, do any required page alignment before signing.

Run `apk-piv-sign -h` or `apk-piv-sign --help` to see all options,
including SDK ranges. Use `-V` or `--version` to see which version you
have. The command exits with status 0 on success, 2 for invalid arguments
and 1 if signing fails.

## Tests

Run `make test` for the Go tests or `make check` for all tests and checks.
They use temporary keys in memory and never access a real card. See
[Testing](doc/testing.md) for what they cover, the tools they need and how
to test with your own APK.

## Origin

This fork of [apksig-go](https://github.com/agusibrahim/apksig-go)
retains its APK signing and verification packages. Only the tests use the
verification packages. The fork replaces the signing command and removes
the inspection commands, keystore loaders and browser demo.

See [LICENSE](LICENSE) and [NOTICE](NOTICE) for the Apache 2.0 licence
and attribution. The workflows and the module files are under CC0 1.0
instead.
