<!--
SPDX-FileCopyrightText: 2026 Philip Eklöf

SPDX-License-Identifier: Apache-2.0
-->

apk-piv-sign 1 "" apk-piv-sign "User Commands"
==============================================

# NAME

apk-piv-sign - sign an Android APK with a YubiKey

# SYNOPSIS

**apk-piv-sign** [*options*] **-o** *file* *apk*

**apk-piv-sign** **--help**

**apk-piv-sign** **--version**

# DESCRIPTION

**apk-piv-sign** reads the unsigned *apk* and writes a signed copy to
*file*. It leaves the input unchanged and refuses to overwrite an existing
file. By default it makes one v3 signature using PIV slot **9c**.

The signing computer needs Linux and a working PC/SC service. The selected
slot must already contain an RSA or ECDSA key and its matching X.509
certificate. The command reads the certificate from the slot and asks the
YubiKey to sign. The private key stays on the YubiKey.

Before it signs, the command prints the slot, its certificate with the
SHA-256 fingerprint and the signatures it is about to make. For an update,
check that the fingerprint matches the one from the previous release. The
command then says when to enter the PIV PIN or touch the YubiKey, and which
signature this is for. YubiKeys with firmware older than 5.3 can't report
what the slot needs, and the command then always asks for the PIN. All
of this goes to standard error.

The PIN prompt requires a terminal on standard input and hides what you
type. When there are several signatures, you enter the PIN once, and the
command keeps it in memory until they are made. It does not retry a failed
PIN.

The input and signed APK must fit in memory together. The command checks
each signature against the certificate before writing any output files.

# OPTIONS

Options may precede or follow *apk*. Use **--** before an input name that
starts with a dash.

**-o**, **--output** *file*
:   Write the signed APK to *file*. This option is required.

**-s**, **--slot** *hex*
:   Use the PIV slot with this hexadecimal number. The default is **9c**.
    Other choices are **9a**, **9d**, **9e** and **82** through **95**.

**-r**, **--reader** *name*
:   Select a PC/SC reader by its exact name. If several readers are
    available and you omit this option, the command lists them and exits.

**-a**, **--align**
:   Align uncompressed ZIP entries to four bytes. This requires v2 or v3.
    If native libraries need page alignment, align them before signing.

**-h**, **--help**
:   Print help on standard output and exit.

**-V**, **--version**
:   Print the version on standard output and exit. Builds made with
    **make** use **git describe** for it. Other builds use the version of
    the module that Go has recorded, or **unknown** when there is none.

### Signature schemes

The default v3 signature is enough for apps that need Android 9 or later.
Android 8 and older can't install an APK that only has this one. Add
**--v2** for apps that support Android 7 or 8, and both **--v1** and
**--v2** for Android 4.3 to 6. With an ECDSA key, **--v1** needs Android 5
or later. Older versions are not supported.

All signatures use the same slot and certificate. Each additional
signature may require another touch.

**--v1**
:   Add a v1 signature using JAR signing.

**--v2**
:   Add a v2 signature.

**--no-v3**
:   Omit the default v3 signature. Enable **--v1** or **--v2** or both.

**--v3.1**
:   Add a v3.1 signature and end the v3 range just before the v3.1 range.
    This requires v3 and does not rotate keys. It has no benefit for a
    release, as both signatures use the same key.

**--v4**
:   Write a detached signature to the signed APK's filename with **.idsig**
    appended, for incremental installs on Android 11 or later. This
    requires v2 or v3. With **--v3.1**, the detached file
    also includes a v4.1 signature.

**--v4-out** *file*
:   Write the detached signature to *file* instead. This requires **--v4**.
    Choose a new filename distinct from the signed APK.

### SDK ranges

The SDK numbers are inclusive Android API levels. These options set the
ranges for the signatures without changing the app's manifest.

**--v3-min-sdk** *n*
:   Start the v3 range at *n*. The default and minimum are 28.

**--v3-max-sdk** *n*
:   End the v3 range at *n*. By default there is no upper limit.
    With **--v3.1**, the v3 range must reach the level immediately before
    v3.1 starts. The command cuts off any overlap at that level.

**--v3.1-min-sdk** *n*
:   Start the v3.1 range at *n*. The default and minimum are 33.
    The range must start after the first level of the v3 range.

**--v3.1-max-sdk** *n*
:   End the v3.1 range at *n*. By default there is no upper limit.

# EXIT STATUS

**0**
:   The command signed the APK or displayed help or the version.

**1**
:   The operation failed. For example, the reader was unavailable or
    an output file already existed.

**2**
:   The command line was invalid.

# EXAMPLES

### Sign with the default slot and verify the result

    apk-piv-sign -o signed.apk unsigned.apk
    apksigner verify --verbose --print-certs signed.apk

### Select a reader and slot

    apk-piv-sign -r "reader name" -s 9a -o signed.apk unsigned.apk

### Add v1 and v2 signatures to the default v3 signature

    apk-piv-sign --v1 --v2 -o signed.apk unsigned.apk

### Write a detached signature to signed.apk.idsig and verify it

    apk-piv-sign --v4 -o signed.apk unsigned.apk
    apksigner verify --verbose --print-certs \
        --v4-signature-file signed.apk.idsig signed.apk

Check that the line "Verified using v4 scheme" ends with "true".
**apksigner** can report success when the v4 signature doesn't match, and
it ignores the detached file without **--v4-signature-file**.

# SEE ALSO

**apksigner**(1), **pcscd**(8)
