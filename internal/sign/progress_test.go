// SPDX-FileCopyrightText: 2026 Philip Eklöf
//
// SPDX-License-Identifier: Apache-2.0

package sign

import (
	"bytes"
	"crypto/sha256"
	"errors"
	"fmt"
	"strings"
	"testing"

	"github.com/go-piv/piv-go/v2/piv"

	"pxy.se/go/apk-piv-sign/internal/datasource"
	"pxy.se/go/apk-piv-sign/internal/testutil"
)

// The messages have to say what each signature is for and what the card needs.
func TestProgress(t *testing.T) {
	src := datasource.NewBytes(unsigned(t))
	for _, tc := range []struct {
		name     string
		flags    string
		setup    func(c *testCard)
		list     string
		messages string
		wantErr  string
		pins     int
	}{
		{"one signature", "", func(*testCard) {}, "v3", `
This slot needs the PIN and a touch for each signature.

v3: Enter PIV PIN: *
v3: Touch the YubiKey now
v3: Signed
`, "", 1},
		{"all signatures", "--v1 --v2 --v3.1 --v4", func(*testCard) {}, "v1, v2, v3, v3.1, v4, v4.1", `
This slot needs the PIN and a touch for each of the 6 signatures.
You only have to enter the PIN once.

[1/6] v1: Enter PIV PIN: *
[1/6] v1: Touch the YubiKey now
[1/6] v1: Signed
[2/6] v2: Touch the YubiKey now
[2/6] v2: Signed
[3/6] v3: Touch the YubiKey now
[3/6] v3: Signed
[4/6] v3.1: Touch the YubiKey now
[4/6] v3.1: Signed
[5/6] v4: Touch the YubiKey now
[5/6] v4: Signed
[6/6] v4.1: Touch the YubiKey now
[6/6] v4.1: Signed
`, "", 1},
		{"no touch", "--v4", func(c *testCard) { c.touch = piv.TouchPolicyNever }, "v3, v4", `
This slot needs the PIN for each of the 2 signatures. It doesn't need a touch.
You only have to enter the PIN once.

[1/2] v3: Enter PIV PIN: *
[1/2] v3: Signed
[2/2] v4: Signed
`, "", 1},
		{"PIN once", "--v2", func(c *testCard) { c.pins, c.touch = piv.PINPolicyOnce, piv.TouchPolicyCached }, "v2, v3", `
This slot needs the PIN once. It needs a touch, which lasts for 15 seconds.

[1/2] v2: Enter PIV PIN: *
[1/2] v2: Touch the YubiKey if it flashes
[1/2] v2: Signed
[2/2] v3: Touch the YubiKey if it flashes
[2/2] v3: Signed
`, "", 1},
		{"no PIN or touch", "", func(c *testCard) { c.pins, c.touch = piv.PINPolicyNever, piv.TouchPolicyNever }, "v3", `
This slot doesn't need the PIN. It doesn't need a touch.

v3: Signed
`, "", 0},
		{"fingerprint", "", func(c *testCard) { c.pins = piv.PINPolicyMatchOnce }, "v3", `
This slot needs your fingerprint.

v3: Scan your fingerprint if the YubiKey flashes
v3: Signed
`, "", 0},
		{"old firmware", "", func(c *testCard) { c.old = true }, "v3", `
This slot needs the PIN for each signature. This YubiKey can't tell if it needs a touch.

v3: Enter PIV PIN: *
v3: Touch the YubiKey if it flashes
v3: Signed
`, "", 1},
		{"wrong PIN", "", func(c *testCard) { c.pinErr = fmt.Errorf("verify: %w", piv.AuthErr{Retries: 2}) }, "v3", `
This slot needs the PIN and a touch for each signature.

v3: Enter PIV PIN: *
`, "v3 signature: wrong PIV PIN, 2 tries left", 1},
		{"last try", "", func(c *testCard) { c.pinErr = piv.AuthErr{Retries: 1} }, "v3", `
This slot needs the PIN and a touch for each signature.

v3: Enter PIV PIN: *
`, "v3 signature: wrong PIV PIN, 1 try left", 1},
		{"blocked PIN", "", func(c *testCard) { c.pinErr = piv.AuthErr{} }, "v3", `
This slot needs the PIN and a touch for each signature.

v3: Enter PIV PIN: *
`, "v3 signature: the PIV PIN is blocked", 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			o := testOptions(t, strings.Fields(tc.flags)...)
			o.in, o.reader = "in.apk", "test reader"
			c := newCard(t, true)
			tc.setup(c)
			var out bytes.Buffer
			ui := console{&out, func(prompt string) (string, error) {
				out.WriteString(prompt + "*\n")
				return testPIN, nil
			}}
			apk, _, err := signAPK(src, o, c, ui)
			if tc.wantErr == "" && err != nil {
				t.Fatal(err)
			}
			if tc.wantErr != "" && (err == nil || err.Error() != tc.wantErr || apk != nil || c.calls != 0) {
				t.Fatalf("%d signatures, error %v", c.calls, err)
			}
			want := fmt.Sprintf(`Signing in.apk
  Reader:       test reader
  Slot:         9c (ECDSA P-256)
  Certificate:  CN=test
  SHA-256:      %x
  Signatures:   %s
`, sha256.Sum256(c.cert.Raw), tc.list) + tc.messages
			if got := out.String(); got != want {
				t.Errorf("got:\n%s\nwant:\n%s", got, want)
			}
			if c.verified != tc.pins {
				t.Errorf("checked the PIN %d times, want %d", c.verified, tc.pins)
			}
		})
	}
}

type statusError uint16

func (e statusError) Error() string  { return fmt.Sprintf("status %04x", uint16(e)) }
func (e statusError) Status() uint16 { return uint16(e) }

// A failed signature has to be named, and a missed touch explained.
func TestCardRefusal(t *testing.T) {
	const missed = "the YubiKey refused, perhaps because it wasn't touched in time: "
	for _, tc := range []struct {
		name   string
		failAt int
		err    error
		touch  piv.TouchPolicy
		want   string
	}{
		{"missed touch", 1, statusError(0x6982), piv.TouchPolicyAlways, "v1 signature: " + missed + "status 6982"},
		{"missed touch for v4", 4, statusError(0x6982), piv.TouchPolicyCached, "v4 signature: " + missed + "status 6982"},
		{"no touch needed", 2, statusError(0x6982), piv.TouchPolicyNever, "v2 signature: status 6982"},
		{"other error", 3, errTouch, piv.TouchPolicyAlways, "v3 signature: " + errTouch.Error()},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c := newCard(t, true)
			c.failAt, c.failErr, c.touch = tc.failAt, tc.err, tc.touch
			_, _, err := signAPK(datasource.NewBytes(unsigned(t)), testOptions(t, "--v1", "--v2", "--v4"), c, quiet)
			if err == nil || err.Error() != tc.want || !errors.Is(err, tc.err) {
				t.Errorf("got %v, want %s", err, tc.want)
			}
		})
	}
}

// A signature by another key than the one in the certificate must not be
// reported as made.
func TestOtherCertificate(t *testing.T) {
	for _, flags := range []string{"--v1 --no-v3", "--v2 --no-v3", ""} {
		for _, ec := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s ec=%t", flags, ec), func(t *testing.T) {
				o := testOptions(t, strings.Fields(flags)...)
				c := newCard(t, ec)
				c.cert = newCard(t, ec).cert
				var out bytes.Buffer
				apk, _, err := signAPK(datasource.NewBytes(unsigned(t)), o, c, console{&out, quiet.readPIN})
				want := signatureNames(o)[0] + " signature: it doesn't match the certificate in PIV slot 9c"
				if apk != nil || c.calls != 1 || err == nil || err.Error() != want {
					t.Errorf("%d signatures, error %v", c.calls, err)
				}
				if strings.Contains(out.String(), ": Signed") {
					t.Errorf("reported a signature:\n%s", out.String())
				}
			})
		}
	}
}

// The certificate must not be able to change what the terminal shows.
func TestSubjectControlCharacters(t *testing.T) {
	c := newCard(t, true)
	c.cert = testutil.Cert(t, c.key, "a\x1b[2Jb\nc")
	var out bytes.Buffer
	if _, _, err := signAPK(datasource.NewBytes(unsigned(t)), testOptions(t), c, console{&out, quiet.readPIN}); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out.String(), "CN=a?[2Jb?c\n") {
		t.Errorf("got:\n%s", out.String())
	}
}
