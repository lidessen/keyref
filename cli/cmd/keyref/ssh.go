package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"slices"
	"strconv"
	"strings"
	"syscall"

	"github.com/lidessen/keyref/cli/internal/config"
	"github.com/lidessen/keyref/cli/internal/source"
	"github.com/lidessen/keyref/lib/exitcode"
	"github.com/lidessen/keyref/lib/local"
	"github.com/lidessen/keyref/lib/secret"
	"golang.org/x/crypto/ssh"
	"golang.org/x/term"
)

// readTerminalLine reads without buffering ahead into a later secret prompt.
func readTerminalLine(input io.Reader) (string, error) {
	line := make([]byte, 0, 64)
	var b [1]byte
	for len(line) < maxLocalSecretBytes {
		if _, err := io.ReadFull(input, b[:]); err != nil {
			return "", err
		}
		if b[0] == '\n' {
			return strings.TrimSuffix(string(line), "\r"), nil
		}
		line = append(line, b[0])
	}
	return "", errors.New("terminal input is too long")
}

func promptSSHField(label, prompt string) string {
	fmt.Fprint(os.Stderr, prompt)
	value, err := readTerminalLine(os.Stdin)
	if err != nil {
		panic(fatalExit{fatalf(2, "could not read %s", label)})
	}
	return value
}

func readSSHCredential(opts *local.PutOptions, visited map[string]bool, keyFile string, raw bool) []byte {
	interactive := term.IsTerminal(int(os.Stdin.Fd()))
	if !visited["auth"] {
		switch {
		case keyFile != "":
			opts.SSHAuth = "key"
		case interactive:
			opts.SSHAuth = promptSSHField("SSH auth", "ssh auth (password/key): ")
		default:
			panic(fatalExit{usageError("set", "--type ssh requires --auth password|key (or --key-file) when stdin is not a terminal")})
		}
	}
	if opts.SSHAuth != "password" && opts.SSHAuth != "key" {
		panic(fatalExit{usageError("set", "--auth must be password or key")})
	}
	if opts.SSHAuth == "password" && keyFile != "" {
		panic(fatalExit{usageError("set", "--key-file requires --auth key")})
	}
	if opts.SSHAuth == "key" && interactive && keyFile == "" {
		panic(fatalExit{usageError("set", "pass --key-file PATH or pipe the private key on stdin")})
	}
	if interactive {
		if !visited["host"] {
			opts.Host = promptSSHField("host", "host: ")
		}
		if !visited["username"] {
			if username := promptSSHField("username", "username: "); username != "" {
				opts.Username = &username
			}
		}
		if !visited["port"] {
			if port := promptSSHField("port", "port (optional): "); port != "" {
				n, err := strconv.Atoi(port)
				if err != nil || n < 0 || n > 65535 {
					panic(fatalExit{usageError("set", "--port must be between 0 and 65535")})
				}
				opts.Port = n
			}
		}
	}

	if opts.SSHAuth == "password" {
		if interactive {
			fmt.Fprint(os.Stderr, "password: ")
		}
		value, err := readLocalSecret(os.Stdin, raw)
		if err != nil {
			panic(fatalExit{fatalf(1, "%v", err)})
		}
		return value
	}

	value, err := readSSHKey(keyFile)
	if err != nil {
		panic(fatalExit{usageError("set", "%v", err)})
	}
	// Keep ownership here until parsing and any terminal read succeed.
	keep := false
	defer func() {
		if !keep {
			secret.Wipe(value)
		}
	}()
	_, err = ssh.ParseRawPrivateKey(value)
	var missing *ssh.PassphraseMissingError
	switch {
	case errors.As(err, &missing):
		opts.Passphrase = readSSHKeyPassphrase()
	case err != nil:
		panic(fatalExit{usageError("set", "could not parse SSH private key")})
	}
	keep = true
	return value
}

func readSSHKey(path string) ([]byte, error) {
	if path == "" {
		return readPipedSecret(os.Stdin, true)
	}
	// Nonblocking open keeps a FIFO from hanging before the file type check.
	file, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NONBLOCK, 0)
	if err != nil {
		return nil, errors.New("could not open SSH private key file")
	}
	defer file.Close()
	info, err := file.Stat()
	if err != nil || !info.Mode().IsRegular() || info.Size() < 1 || info.Size() > maxLocalSecretBytes {
		return nil, errors.New("SSH private key file must be a regular file of 1 to 1048576 bytes")
	}
	return readPipedSecret(file, true)
}

func readSSHKeyPassphrase() []byte {
	tty, err := os.OpenFile("/dev/tty", os.O_RDWR, 0)
	if err != nil {
		panic(fatalExit{usageError("set", "encrypted SSH key requires a passphrase on a controlling terminal")})
	}
	defer tty.Close()
	fmt.Fprint(tty, "passphrase: ")
	passphrase, err := readTerminalSecret(int(tty.Fd()))
	fmt.Fprintln(tty)
	if err != nil || len(passphrase) == 0 {
		secret.Wipe(passphrase)
		panic(fatalExit{usageError("set", "could not read SSH key passphrase")})
	}
	return passphrase
}

func cmdSSH(args []string) int {
	fs := flag.NewFlagSet("ssh", flag.ContinueOnError)
	sourceName := fs.String("vault", "", "local vault to operate on")
	dryRun := fs.Bool("dry-run", false, "check policy without resolving secret values or starting SSH")
	var remoteArgs []string
	if i := slices.Index(args, "--"); i >= 0 {
		args, remoteArgs = args[:i], args[i+1:]
	}
	doc := commandHelp{
		args:    "<ref> [--vault NAME] [--dry-run] [-- <remote-cmd...>]",
		summary: "Connect to the host and username stored in a local SSH item. Omit the remote command for an interactive session.",
		groups: []flagGroup{
			{"Vault", []string{"vault NAME"}},
			{"Execution", []string{"dry-run"}},
		},
		examples: []string{
			"keyref ssh prod",
			"keyref ssh prod --dry-run",
			"keyref ssh prod -- ls --help",
		},
	}
	if handleHelp(fs, doc, args) {
		return 0
	}
	rest, err := parseArgs(fs, args)
	if err != nil {
		return parseError("ssh", err)
	}
	if len(rest) == 0 {
		return usageError("ssh", "missing required argument <ref>")
	}
	if len(rest) > 1 {
		return usageError("ssh", "unexpected argument %q", rest[1])
	}
	ref := rest[0]
	var p config.Paths
	if *dryRun {
		p, err = config.Locate()
	} else {
		p, err = config.Resolve()
	}
	if err != nil {
		return fatalf(1, "%v", err)
	}
	spec, err := source.Resolve(p, *sourceName)
	if err != nil {
		return usageError("ssh", "%v", err)
	}
	if spec.Kind != source.KindLocal {
		return usageError("ssh", "SSH credentials are supported on local vaults")
	}
	var vault *local.Store
	if *dryRun {
		vault, err = openLocalReadOnly(p, spec)
	} else {
		vault, err = openLocal(p, spec)
	}
	if err != nil {
		return localOpenError(err)
	}
	m, err := vault.Stat(context.Background(), ref)
	vault.Close()
	if errors.Is(err, local.ErrNotFound) {
		return fatalf(exitcode.UnknownRef, "unknown ref %q in source %q", ref, spec.Name)
	}
	if err != nil {
		return fatalf(1, "could not read %q: %v", ref, err)
	}
	if m.Type != "ssh" {
		return fatalf(exitcode.InjectionInvalid, "keyref ssh requires an ssh item")
	}
	if m.Host == "" {
		return usageError("ssh", "ssh item %q has no host configured; re-save with --host or use keyref exec --ssh %s -- ssh ...", ref, ref)
	}
	argv, err := sshCommand(m, remoteArgs)
	if err != nil {
		return usageError("ssh", "%v", err)
	}
	return runExecCore(execOptions{
		DryRun: *dryRun, SSHRef: ref, Argv: argv, Source: *sourceName,
		Paths: &p, Spec: &spec, Stdout: os.Stdout, Stderr: os.Stderr, Stdin: os.Stdin,
	})
}

func sshCommand(m *local.Meta, remoteArgs []string) ([]string, error) {
	target := m.Host
	if m.Username != "" {
		target = m.Username + "@" + target
	}
	if strings.HasPrefix(target, "-") {
		return nil, errors.New("SSH destination must not begin with '-'")
	}
	argv := []string{"ssh"}
	if m.Port > 0 {
		argv = append(argv, "-p", strconv.Itoa(m.Port))
	}
	argv = append(argv, target)
	// OpenSSH also accepts options after the destination. End option parsing
	// before forwarding a remote command that starts with a dash.
	if len(remoteArgs) > 0 && strings.HasPrefix(remoteArgs[0], "-") {
		argv = append(argv[:len(argv)-1], "--", target)
	}
	argv = append(argv, remoteArgs...)
	return argv, nil
}
