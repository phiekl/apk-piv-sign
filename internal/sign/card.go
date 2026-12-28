// SPDX-FileCopyrightText: 2026 Philip Eklöf
//
// SPDX-License-Identifier: Apache-2.0

package sign

import (
	"context"
	"crypto"
	"crypto/x509"
	"errors"
	"fmt"
	"os"
	"os/signal"
	"slices"
	"strconv"
	"syscall"

	"github.com/go-piv/piv-go/v2/piv"
	"golang.org/x/term"
)

func parseSlot(name string) (piv.Slot, error) {
	n, err := strconv.ParseUint(name, 16, 8)
	if err == nil && len(name) == 2 {
		for _, slot := range []piv.Slot{
			piv.SlotSignature, piv.SlotAuthentication, piv.SlotKeyManagement, piv.SlotCardAuthentication,
		} {
			if slot.Key == uint32(n) {
				return slot, nil
			}
		}
		if slot, ok := piv.RetiredKeyManagementSlot(uint32(n)); ok {
			return slot, nil
		}
	}
	return piv.Slot{}, fmt.Errorf("invalid PIV slot %q (use 9a, 9c, 9d, 9e or 82 through 95)", name)
}

func selectReader(readers []string, name string) (string, error) {
	if len(readers) == 0 {
		return "", errors.New("no smart card readers found, check the YubiKey and PC/SC service")
	}
	if name != "" {
		if !slices.Contains(readers, name) {
			return "", fmt.Errorf("reader %q not found, available readers are %q", name, readers)
		}
		return name, nil
	}
	if len(readers) != 1 {
		return "", fmt.Errorf("select one reader with --reader from %q", readers)
	}
	return readers[0], nil
}

// readPIN shows the prompt on standard error and reads a PIN from the terminal.
func readPIN(ctx context.Context, fd int, prompt string) (string, error) {
	if err := ctx.Err(); err != nil {
		return "", err
	}
	if !term.IsTerminal(fd) {
		return "", errors.New("the PIV PIN must be entered at a terminal")
	}
	state, err := term.GetState(fd)
	if err != nil {
		return "", fmt.Errorf("read terminal state: %w", err)
	}
	stop := restoreOnInterrupt(fd, state)
	defer stop()
	fmt.Fprint(os.Stderr, prompt)
	pin, err := term.ReadPassword(fd)
	defer clear(pin)
	fmt.Fprintln(os.Stderr)
	if err != nil {
		return "", fmt.Errorf("read PIV PIN: %w", err)
	}
	if len(pin) == 0 {
		return "", errors.New("no PIN entered")
	}
	return string(pin), nil
}

// restoreOnInterrupt puts the terminal back in state when a signal ends the
// process, as the PIN prompt turns off the echo. The returned function stops
// this.
func restoreOnInterrupt(fd int, state *term.State) (stop func()) {
	interrupted := make(chan os.Signal, 1)
	for _, sig := range []os.Signal{os.Interrupt, syscall.SIGTERM, syscall.SIGHUP} {
		if !signal.Ignored(sig) {
			signal.Notify(interrupted, sig)
		}
	}
	done, finished := make(chan struct{}), make(chan struct{})
	go func() {
		defer close(finished)
		select {
		case sig := <-interrupted:
			_ = term.Restore(fd, state)
			fmt.Fprintln(os.Stderr)
			// Let the signal end the process, which tells a calling shell or
			// make that it was interrupted.
			signal.Reset(sig)
			if err := syscall.Kill(os.Getpid(), sig.(syscall.Signal)); err != nil {
				os.Exit(1)
			}
			select {}
		case <-done:
		}
	}()
	return func() {
		signal.Stop(interrupted)
		close(done)
		<-finished
	}
}

type card interface {
	Certificate(piv.Slot) (*x509.Certificate, error)
	PrivateKey(piv.Slot, crypto.PublicKey, piv.KeyAuth) (crypto.PrivateKey, error)
	KeyInfo(piv.Slot) (piv.KeyInfo, error)
	VerifyPIN(string) error
	Version() piv.Version
}

// openKey returns the key and the certificate in the slot. The names are those
// of the signatures it is going to make.
func openKey(token card, slot piv.Slot, names []string, ui console) (*cardSigner, *x509.Certificate, error) {
	cert, err := token.Certificate(slot)
	if err != nil {
		return nil, nil, fmt.Errorf("read certificate from PIV slot %s: %w", slot, err)
	}
	s := &cardSigner{ui: ui, token: token, slot: slot, names: names}
	if v := token.Version(); v.Major < 5 || v.Major == 5 && v.Minor < 3 {
		// Older cards cannot report the policies for an imported key.
		s.pins = piv.PINPolicyAlways
	} else {
		info, err := token.KeyInfo(slot)
		if err != nil {
			return nil, nil, fmt.Errorf("read key information from PIV slot %s: %w", slot, err)
		}
		s.pins, s.touch = info.PINPolicy, info.TouchPolicy
	}
	key, err := token.PrivateKey(slot, cert.PublicKey, piv.KeyAuth{PINPrompt: s.cardPIN, PINPolicy: s.pins})
	if err != nil {
		return nil, nil, fmt.Errorf("access key in PIV slot %s: %w", slot, err)
	}
	signer, ok := key.(crypto.Signer)
	if !ok {
		return nil, nil, fmt.Errorf("key in PIV slot %s cannot sign", slot)
	}
	s.Signer = signer
	return s, cert, nil
}
