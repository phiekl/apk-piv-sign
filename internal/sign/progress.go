// SPDX-FileCopyrightText: 2026 Philip Eklöf
//
// SPDX-License-Identifier: Apache-2.0

package sign

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"strings"
	"unicode"

	"github.com/go-piv/piv-go/v2/piv"
)

// console shows the progress and asks for the PIN.
type console struct {
	out     io.Writer
	readPIN func(prompt string) (string, error)
}

// cardSigner signs with the key in a PIV slot. It says what each signature is
// for, and when the card needs a PIN or a touch.
type cardSigner struct {
	crypto.Signer
	ui    console
	token card
	slot  piv.Slot
	pins  piv.PINPolicy
	touch piv.TouchPolicy // Zero when the card can't tell.

	names  []string // The signatures in the order they are made.
	made   int
	pin    string // Set once the card has accepted it.
	failed error  // Why the card didn't make a signature.
}

// signatureNames lists the signatures for o in the order they are made.
func signatureNames(o options) []string {
	var names []string
	for _, s := range []struct {
		name string
		on   bool
	}{
		{"v1", o.v1}, {"v2", o.v2}, {"v3", o.v3}, {"v3.1", o.v31}, {"v4", o.v4}, {"v4.1", o.v4 && o.v31},
	} {
		if s.on {
			names = append(names, s.name)
		}
	}
	return names
}

// label names the signature being made, with a count when there are several.
func (s *cardSigner) label() string {
	if len(s.names) == 1 {
		return s.names[0]
	}
	return fmt.Sprintf("[%d/%d] %s", s.made+1, len(s.names), s.names[s.made])
}

// Sign makes the next signature.
func (s *cardSigner) Sign(rand io.Reader, digest []byte, opts crypto.SignerOpts) ([]byte, error) {
	if s.made == len(s.names) {
		return nil, errors.New("more signatures than expected")
	}
	sig, err := s.sign(rand, digest, opts)
	if err != nil {
		s.failed = fmt.Errorf("%s signature: %w", s.names[s.made], err)
		return nil, s.failed
	}
	fmt.Fprintf(s.ui.out, "%s: Signed\n", s.label())
	s.made++
	return sig, nil
}

func (s *cardSigner) sign(rand io.Reader, digest []byte, opts crypto.SignerOpts) ([]byte, error) {
	if (s.pins == piv.PINPolicyAlways || s.pins == piv.PINPolicyOnce) && s.pin == "" {
		if err := s.login(); err != nil {
			return nil, err
		}
	}
	switch {
	case s.pins == piv.PINPolicyMatchOnce || s.pins == piv.PINPolicyMatchAlways:
		fmt.Fprintf(s.ui.out, "%s: Scan your fingerprint if the YubiKey flashes\n", s.label())
	case s.touch == piv.TouchPolicyAlways:
		fmt.Fprintf(s.ui.out, "%s: Touch the YubiKey now\n", s.label())
	case s.touch != piv.TouchPolicyNever:
		fmt.Fprintf(s.ui.out, "%s: Touch the YubiKey if it flashes\n", s.label())
	}
	sig, err := s.Signer.Sign(rand, digest, opts)
	// A YubiKey only says that the security status is not satisfied when nobody
	// touches it in time.
	var status interface{ Status() uint16 }
	if errors.As(err, &status) && status.Status() == 0x6982 && s.touch != piv.TouchPolicyNever {
		return nil, fmt.Errorf("the YubiKey refused, perhaps because it wasn't touched in time: %w", err)
	}
	if err != nil {
		return nil, err
	}
	// The certificate can outlive its key. Check this before the signature is
	// reported as made.
	if !verifyDigest(s.Public(), digest, sig, opts) {
		return nil, fmt.Errorf("it doesn't match the certificate in PIV slot %s", s.slot)
	}
	return sig, nil
}

// verifyDigest checks a signature made with one of the algorithms that
// algo.PickAlgorithm returns.
func verifyDigest(key crypto.PublicKey, digest, sig []byte, opts crypto.SignerOpts) bool {
	switch k := key.(type) {
	case *rsa.PublicKey:
		return rsa.VerifyPKCS1v15(k, opts.HashFunc(), digest, sig) == nil
	case *ecdsa.PublicKey:
		return ecdsa.VerifyASN1(k, digest, sig)
	}
	return false
}

// login asks for the PIN and checks it with the card before the message about
// the touch. The other signatures use the same PIN.
func (s *cardSigner) login() error {
	pin, err := s.ui.readPIN(s.label() + ": Enter PIV PIN: ")
	if err != nil {
		return err
	}
	err = s.token.VerifyPIN(pin)
	var auth piv.AuthErr
	switch {
	case errors.As(err, &auth) && auth.Retries == 0:
		return errors.New("the PIV PIN is blocked")
	case errors.As(err, &auth) && auth.Retries == 1:
		return errors.New("wrong PIV PIN, 1 try left")
	case errors.As(err, &auth):
		return fmt.Errorf("wrong PIV PIN, %d tries left", auth.Retries)
	case err != nil:
		return fmt.Errorf("check PIV PIN: %w", err)
	}
	s.pin = pin
	return nil
}

// cardPIN gives piv-go the PIN, which it needs right before each signature when
// the policy is to always ask.
func (s *cardSigner) cardPIN() (string, error) {
	if s.pin == "" {
		if err := s.login(); err != nil {
			return "", err
		}
	}
	return s.pin, nil
}

// describe shows what is about to be signed and with which key, before the card
// asks for anything.
func (s *cardSigner) describe(o options, cert *x509.Certificate) {
	subject := strings.Map(func(r rune) rune {
		if unicode.IsPrint(r) {
			return r
		}
		return '?'
	}, cert.Subject.String())
	if subject == "" {
		subject = "(no subject)"
	}
	fmt.Fprintf(s.ui.out, "Signing %s\n", o.in)
	if o.reader != "" {
		fmt.Fprintf(s.ui.out, "  Reader:       %s\n", o.reader)
	}
	fmt.Fprintf(s.ui.out, "  Slot:         %s (%s)\n", s.slot, keyName(cert.PublicKey))
	fmt.Fprintf(s.ui.out, "  Certificate:  %s\n", subject)
	fmt.Fprintf(s.ui.out, "  SHA-256:      %x\n", sha256.Sum256(cert.Raw))
	fmt.Fprintf(s.ui.out, "  Signatures:   %s\n", strings.Join(s.names, ", "))
	fmt.Fprintf(s.ui.out, "\n%s\n\n", policyNote(s.pins, s.touch, len(s.names)))
}

func keyName(key crypto.PublicKey) string {
	switch k := key.(type) {
	case *rsa.PublicKey:
		return fmt.Sprintf("RSA %d", k.N.BitLen())
	case *ecdsa.PublicKey:
		return "ECDSA " + k.Params().Name
	}
	return "unsupported key"
}

// policyNote says how often the slot needs a PIN and a touch.
func policyNote(pins piv.PINPolicy, touch piv.TouchPolicy, signatures int) string {
	note := slotNote(pins, touch, signatures)
	if pins == piv.PINPolicyAlways && signatures > 1 {
		note += "\nYou only have to enter the PIN once."
	}
	return note
}

func slotNote(pins piv.PINPolicy, touch piv.TouchPolicy, signatures int) string {
	each := "for each signature"
	if signatures > 1 {
		each = fmt.Sprintf("for each of the %d signatures", signatures)
	}
	if pins == piv.PINPolicyAlways && touch == piv.TouchPolicyAlways {
		return "This slot needs the PIN and a touch " + each + "."
	}
	var note string
	switch pins {
	case piv.PINPolicyNever:
		note = "This slot doesn't need the PIN."
	case piv.PINPolicyOnce:
		note = "This slot needs the PIN once."
	case piv.PINPolicyMatchOnce, piv.PINPolicyMatchAlways:
		return "This slot needs your fingerprint."
	default:
		note = "This slot needs the PIN " + each + "."
	}
	switch touch {
	case piv.TouchPolicyNever:
		return note + " It doesn't need a touch."
	case piv.TouchPolicyAlways:
		return note + " It needs a touch " + each + "."
	case piv.TouchPolicyCached:
		return note + " It needs a touch, which lasts for 15 seconds."
	}
	return note + " This YubiKey can't tell if it needs a touch."
}
