// SPDX-FileCopyrightText: 2026 Philip Eklöf
//
// SPDX-License-Identifier: Apache-2.0

package sign

import (
	"context"
	"errors"
	"fmt"
	"io"
	"math"
	"runtime/debug"
	"strconv"
	"strings"

	"github.com/go-piv/piv-go/v2/piv"
)

const usage = "usage: apk-piv-sign [option]... -o <file> <apk>"

const help = usage + `

Sign an APK with a YubiKey PIV key. By default, sign once using v3.

arguments:
  apk                     unsigned APK to sign

options:
  -o, --output file       write the signed APK to a new file
  -s, --slot hex          use this PIV slot (default 9c)
  -r, --reader name       select a PC/SC reader by its exact name
  -a, --align             align stored ZIP entries to four bytes
  -h, --help              show help and exit
  -V, --version           show the version and exit

signatures:
      --v1                add a v1 (JAR) signature
      --v2                add a v2 signature
      --no-v3             omit v3 (requires --v1 or --v2)
      --v3.1              add a v3.1 signature with the same key
      --v4                write a detached signature (requires v2 or v3)
      --v4-out file       set the --v4 output (default <output>.idsig)

SDK ranges:
      --v3-min-sdk n      first SDK for v3 (default 28)
      --v3-max-sdk n      last SDK for v3 (ends before v3.1 if enabled)
      --v3.1-min-sdk n    first SDK for v3.1 (default 33)
      --v3.1-max-sdk n    last SDK for v3.1 (default no limit)

example:
  apk-piv-sign -o signed.apk unsigned.apk
`

// Run handles the command line and returns the process exit status.
func Run(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	o, err := parse(args)
	if errors.Is(err, errHelp) {
		if _, err := io.WriteString(stdout, help); err != nil {
			fmt.Fprintf(stderr, "error: apk-piv-sign: write help: %v\n", err)
			return 1
		}
		return 0
	}
	if errors.Is(err, errVersion) {
		info, ok := debug.ReadBuildInfo()
		if _, err := fmt.Fprintln(stdout, "apk-piv-sign", resolveVersion(version, info, ok)); err != nil {
			fmt.Fprintf(stderr, "error: apk-piv-sign: write version: %v\n", err)
			return 1
		}
		return 0
	}
	if err != nil {
		fmt.Fprintf(stderr, "error: apk-piv-sign: %v\n%s\n", err, usage)
		return 2
	}
	if err := signFile(ctx, o, stderr); err != nil {
		fmt.Fprintf(stderr, "error: apk-piv-sign: %v\n", err)
		return 1
	}
	return 0
}

var (
	errHelp    = errors.New("help requested")
	errVersion = errors.New("version requested")
)

type options struct {
	in, out, idsig, reader     string
	slot                       piv.Slot
	v1, v2, v3, v31, v4, align bool
	min3, max3, min31, max31   int
}

func parse(args []string) (options, error) {
	o := options{
		slot: piv.SlotSignature, v3: true,
		min3: 28, max3: math.MaxInt32, min31: 33, max31: math.MaxInt32,
	}
	var inputs []string
	var slotName string
	for len(args) > 0 {
		arg := args[0]
		args = args[1:]
		if arg == "--" {
			inputs = append(inputs, args...)
			break
		}
		if len(arg) < 2 || arg[0] != '-' {
			inputs = append(inputs, arg)
			continue
		}
		rest, err := o.parseOption(arg, args, &slotName)
		if err != nil {
			return o, err
		}
		args = rest
	}
	if len(inputs) != 1 || inputs[0] == "" {
		return o, errors.New("expected one unsigned APK")
	}
	o.in = inputs[0]
	if slotName != "" {
		slot, err := parseSlot(slotName)
		if err != nil {
			return o, err
		}
		o.slot = slot
	}
	if o.out == "" {
		return o, errors.New("specify the signed APK with --output")
	}
	switch {
	case !o.v1 && !o.v2 && !o.v3:
		return o, errors.New("--no-v3 requires --v1 or --v2")
	case o.v3 && (o.min3 < 28 || o.max3 < o.min3):
		return o, errors.New("invalid v3 SDK range")
	case o.v31 && (!o.v3 || o.min31 < 33 || o.min31 <= o.min3 || o.min31-1 > o.max3 || o.max31 < o.min31):
		return o, errors.New("v3.1 requires a preceding v3 range and a valid SDK range starting at 33 or later")
	case o.v4 && !o.v2 && !o.v3:
		return o, errors.New("--v4 requires v2 or v3")
	case o.v4 && o.idsig == o.out:
		return o, errors.New("the APK and v4 signature need different output names")
	case !o.v4 && o.idsig != "":
		return o, errors.New("--v4-out requires --v4")
	case o.align && !o.v2 && !o.v3:
		return o, errors.New("--align requires v2 or v3")
	}
	if o.v4 && o.idsig == "" {
		o.idsig = o.out + ".idsig"
	}
	return o, nil
}

// Short switches can be grouped. An option that takes a value consumes
// the rest of the group or the next argument.
func (o *options) parseOption(arg string, rest []string, slotName *string) ([]string, error) {
	name, value, attached := strings.Cut(arg, "=")
	if !strings.HasPrefix(arg, "--") {
		// Avoid reading the old -out option as -o with the filename "ut".
		switch name {
		case "-out", "-slot", "-reader", "-help", "-version":
			return nil, fmt.Errorf("unknown option %s", name)
		}
		for i := 1; i < len(arg); i++ {
			name = "-" + arg[i:i+1]
			if name == "-o" || name == "-r" || name == "-s" {
				value = strings.TrimPrefix(arg[i+1:], "=")
				attached = i+1 < len(arg)
				break
			}
			if err := o.setSwitch(name, strings.HasPrefix(arg[i+1:], "=")); err != nil {
				return nil, err
			}
			if i+1 == len(arg) {
				return rest, nil
			}
		}
	}

	var text *string
	var sdk *int
	switch name {
	case "-o", "--output":
		text = &o.out
	case "-r", "--reader":
		text = &o.reader
	case "-s", "--slot":
		text = slotName
	case "--v4-out":
		text = &o.idsig
	case "--v3-min-sdk":
		sdk = &o.min3
	case "--v3-max-sdk":
		sdk = &o.max3
	case "--v3.1-min-sdk":
		sdk = &o.min31
	case "--v3.1-max-sdk":
		sdk = &o.max31
	default:
		return rest, o.setSwitch(name, attached)
	}

	if !attached && len(rest) > 0 && !strings.HasPrefix(rest[0], "-") {
		value, rest = rest[0], rest[1:]
	}
	if value == "" {
		return nil, fmt.Errorf("%s requires a value", name)
	}
	if text != nil {
		if *text != "" {
			return nil, fmt.Errorf("specify %s only once", name)
		}
		*text = value
	} else {
		n, err := strconv.ParseUint(value, 10, 31)
		if err != nil {
			return nil, fmt.Errorf("%s: invalid SDK %q", name, value)
		}
		*sdk = int(n)
	}
	return rest, nil
}

func (o *options) setSwitch(name string, attached bool) error {
	switch name {
	case "-h", "--help":
		if !attached {
			return errHelp
		}
	case "-V", "--version":
		if !attached {
			return errVersion
		}
	case "-a", "--align":
		o.align = true
	case "--v1":
		o.v1 = true
	case "--v2":
		o.v2 = true
	case "--no-v3":
		o.v3 = false
	case "--v3.1":
		o.v31 = true
	case "--v4":
		o.v4 = true
	default:
		return fmt.Errorf("unknown option %s", name)
	}
	if attached {
		return fmt.Errorf("%s takes no value", name)
	}
	return nil
}
