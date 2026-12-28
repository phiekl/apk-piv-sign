// SPDX-FileCopyrightText: 2026 Philip Eklöf
//
// SPDX-License-Identifier: Apache-2.0

package sign

import (
	"errors"
	"fmt"
	"os"
	"os/exec"
	"reflect"
	"syscall"
	"testing"
	"time"
	"unsafe"

	"golang.org/x/term"
)

// openTerminal returns both ends of a new pseudo terminal.
func openTerminal(t *testing.T) (master, terminal *os.File) {
	t.Helper()
	open := func(name string) *os.File {
		f, err := os.OpenFile(name, os.O_RDWR|syscall.O_NOCTTY, 0)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() {
			if err := f.Close(); err != nil {
				t.Error(err)
			}
		})
		return f
	}
	master = open("/dev/ptmx")
	ioctl := func(request uintptr, value *int32) {
		if _, _, errno := syscall.Syscall(syscall.SYS_IOCTL, master.Fd(), request, uintptr(unsafe.Pointer(value))); errno != 0 {
			t.Fatal(errno)
		}
	}
	var unlock, number int32
	ioctl(syscall.TIOCSPTLCK, &unlock)
	ioctl(syscall.TIOCGPTN, &number)
	return master, open(fmt.Sprintf("/dev/pts/%d", number))
}

// The prompt turns off the echo, which has to be back on after a signal.
func TestPINInterrupted(t *testing.T) {
	if os.Getenv("TEST_PIN_PROMPT") != "" {
		_, err := readPIN(t.Context(), int(os.Stdin.Fd()), "PIN: ")
		t.Fatalf("the prompt returned: %v", err)
	}
	for _, tc := range []struct {
		name string
		sig  syscall.Signal
		send func(master *os.File, p *os.Process) error
	}{
		{"Ctrl-C", syscall.SIGINT, func(master *os.File, _ *os.Process) error {
			_, err := master.Write([]byte{3})
			return err
		}},
		{"SIGTERM", syscall.SIGTERM, func(_ *os.File, p *os.Process) error {
			return p.Signal(syscall.SIGTERM)
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			master, terminal := openTerminal(t)
			state := func() *term.State {
				s, err := term.GetState(int(terminal.Fd()))
				if err != nil {
					t.Fatal(err)
				}
				return s
			}
			before := state()

			cmd := exec.CommandContext(t.Context(), os.Args[0], "-test.run=^TestPINInterrupted$")
			cmd.Env = append(os.Environ(), "TEST_PIN_PROMPT=1")
			cmd.Stdin, cmd.Stdout, cmd.Stderr = terminal, terminal, terminal
			cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true, Setctty: true}
			cmd.WaitDelay = time.Second
			if err := cmd.Start(); err != nil {
				t.Fatal(err)
			}
			timer := time.AfterFunc(20*time.Second, func() { _ = cmd.Process.Kill() })
			defer timer.Stop()
			for deadline := time.Now().Add(10 * time.Second); reflect.DeepEqual(state(), before); time.Sleep(5 * time.Millisecond) {
				if time.Now().After(deadline) {
					t.Error("the prompt did not turn off the echo")
					break
				}
			}
			if err := tc.send(master, cmd.Process); err != nil {
				t.Error(err)
			}

			var exit *exec.ExitError
			if err := cmd.Wait(); !errors.As(err, &exit) || exit.Sys().(syscall.WaitStatus).Signal() != tc.sig {
				t.Errorf("got %v, want an end by %v", err, tc.sig)
			}
			if !reflect.DeepEqual(state(), before) {
				t.Error("the terminal was not restored")
			}
		})
	}
}
