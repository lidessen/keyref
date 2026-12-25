package main

import (
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"strings"
)

// parseArgs parses a command line whose flags may appear before or
// after the positional arguments, and returns the positionals.
//
// Go's flag package stops at the first non-flag argument, so
// "keyref get ref --format json" would otherwise be read as three
// positional arguments and fail. Flags are permuted only up to a "--"
// separator; everything after it is returned verbatim as positionals.
func parseArgs(fs *flag.FlagSet, args []string) ([]string, error) {
	_, before, after := scanArgs(fs, args)
	positional, err := parseArgsPermuted(fs, before)
	if err != nil {
		return nil, err
	}
	return append(positional, after...), nil
}

func parseArgsPermuted(fs *flag.FlagSet, args []string) ([]string, error) {
	var positional []string
	for {
		if err := fs.Parse(args); err != nil {
			return nil, err
		}
		rest := fs.Args()
		if len(rest) == 0 {
			return positional, nil
		}
		positional = append(positional, rest[0])
		args = rest[1:]
	}
}

// scanArgs locates an explicit help request and the "--" separator
// while skipping over the values of flags that take one. Nothing after
// "--" is ever inspected as keyref's own flag or help request.
func scanArgs(fs *flag.FlagSet, args []string) (help bool, before, after []string) {
	for i := 0; i < len(args); i++ {
		a := args[i]
		if a == "--" {
			return help, args[:i], args[i+1:]
		}
		if a == "-h" || a == "--help" {
			help = true
			continue
		}
		if len(a) < 2 || a[0] != '-' || strings.Contains(a, "=") {
			continue
		}
		name := strings.TrimLeft(a, "-")
		f := fs.Lookup(name)
		if f == nil {
			continue
		}
		if bf, ok := f.Value.(interface{ IsBoolFlag() bool }); ok && bf.IsBoolFlag() {
			continue
		}
		// The next token is this flag's value, even if it looks like a flag.
		i++
	}
	return help, args, nil
}

// prepareHelp configures the flag set for explicit help and keeps the
// standard library parser from printing its own raw message or invoking
// Usage on a parse error.
func prepareHelp(fs *flag.FlagSet, args []string) {
	help, _, _ := scanArgs(fs, args)
	if help {
		fs.SetOutput(os.Stdout)
		return
	}
	fs.SetOutput(io.Discard)
	fs.Usage = func() {}
}

// usageError writes a concise usage error:
//
//	keyref <cmd>: <reason>
//	Run "keyref <cmd> --help" for usage.
func usageError(cmd, format string, args ...any) int {
	return usageErrorTo(os.Stderr, cmd, format, args...)
}

func usageErrorTo(w io.Writer, cmd, format string, args ...any) int {
	reason := fmt.Sprintf(format, args...)
	if cmd == "" {
		fmt.Fprintf(w, "keyref: %s\nRun \"keyref --help\" for usage.\n", reason)
	} else {
		fmt.Fprintf(w, "keyref %s: %s\nRun \"keyref %s --help\" for usage.\n", cmd, reason, cmd)
	}
	return 2
}

// parseError maps a flag parse error to an exit code: an explicit help
// request exits 0, every other parse error is a concise usage error (§17.8).
func parseError(cmd string, err error) int {
	if errors.Is(err, flag.ErrHelp) {
		return 0
	}
	return usageError(cmd, "%s", flagErrorReason(err))
}

func flagErrorReason(err error) string {
	msg := err.Error()
	const undefined = "flag provided but not defined: "
	if name, ok := strings.CutPrefix(msg, undefined); ok {
		return "unknown flag: --" + strings.TrimLeft(name, "-")
	}
	const needsArg = "flag needs an argument: "
	if name, ok := strings.CutPrefix(msg, needsArg); ok {
		return "flag requires a value: --" + strings.TrimLeft(name, "-")
	}
	for _, prefix := range []string{"invalid value ", "invalid boolean value "} {
		if rest, ok := strings.CutPrefix(msg, prefix); ok {
			if i := strings.Index(rest, " for "); i >= 0 {
				rest = strings.TrimPrefix(rest[i+5:], "flag ")
				if name, _, ok := strings.Cut(rest, ":"); ok {
					return "invalid value for --" + strings.TrimLeft(name, "-")
				}
			}
			return "invalid flag value"
		}
	}
	if strings.HasPrefix(msg, "bad flag syntax: ") {
		return "bad flag syntax"
	}
	return msg
}
