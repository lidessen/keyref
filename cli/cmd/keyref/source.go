package main

import (
	"bufio"
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"

	"github.com/lidessen/keyref/cli/internal/config"
	"github.com/lidessen/keyref/cli/internal/meta"
	"github.com/lidessen/keyref/cli/internal/source"
	"github.com/lidessen/keyref/lib/exec"
	"github.com/lidessen/keyref/lib/exitcode"
	"github.com/lidessen/keyref/lib/local"
	"github.com/lidessen/keyref/lib/localvault"
	"github.com/lidessen/keyref/lib/secret"
	"github.com/lidessen/keyref/proto/remote"
	"golang.org/x/term"
)

const maxLocalSecretBytes = 1 << 20

// stringList collects a repeatable flag value.
type stringList []string

func (l *stringList) String() string { return strings.Join(*l, ",") }

func (l *stringList) Set(v string) error {
	if v == "" {
		return errors.New("must not be empty")
	}
	*l = append(*l, v)
	return nil
}

// secretStore is the OS keyring, or the directory implementation the
// tests and e2e runs point at. The MCP layer uses secretStoreOrError:
// a tool call reports failures as results, never through a panic.
func secretStore() localvault.SecretStore {
	ks, err := secretStoreOrError()
	if err != nil {
		fmt.Fprintln(os.Stderr, "keyref:", err)
		panic(fatalExit{1})
	}
	return ks
}

func secretStoreOrError() (localvault.SecretStore, error) {
	return localvault.OpenKeyring(localvault.Options{LookupEnv: os.LookupEnv}, false)
}

func secretStoreReadOnlyOrError() (localvault.SecretStore, error) {
	return localvault.OpenKeyring(localvault.Options{LookupEnv: os.LookupEnv}, true)
}

// checkPrivateDir reports the reason a vault's directory is unusable.
// The local backend refuses a vault whose parent directory is readable
// by others, and says so here rather than "invalid local vault".
func checkPrivateDir(path string) error {
	parent := filepath.Dir(path)
	info, err := os.Lstat(parent)
	if err != nil {
		return fmt.Errorf("the directory %s is not usable: %v", parent, err)
	}
	if !info.IsDir() {
		return fmt.Errorf("%s is not a directory", parent)
	}
	if info.Mode().Perm()&0o077 != 0 {
		return fmt.Errorf("the directory %s must be private (mode 0700) to hold a local vault", parent)
	}
	return nil
}

// errLocalLocked is the local-source view of `keyref lock`. The master
// key stays in the keyring, but nothing is unwrapped while locked (review
// 2026-11: local sources used to ignore the flag).
var errLocalLocked = errors.New("the session is locked; run `keyref unlock`")

// localOpenCode is the exit code for an openLocal failure: a lock is
// exit 12, everything else is a generic failure (design §17.8).
func localOpenCode(err error) int {
	if errors.Is(err, errLocalLocked) {
		return exitcode.SessionLocked
	}
	return 1
}

// localOpenError reports an openLocal failure on the process stderr and
// returns its exit code. Command paths use it; the MCP tool layer calls
// localOpenCode instead, because an MCP client never sees stderr
// (design §17.5).
func localOpenError(err error) int {
	return fatalf(localOpenCode(err), "%v", err)
}

// openLocal opens a local source's vault for writing (retaining schema
// and metadata migration). The master key is wiped as soon as the backend
// has derived its own keys from it.
func openLocal(p config.Paths, spec source.Spec) (*local.Store, error) {
	return openLocalMode(p, spec, false)
}

// openLocalReadOnly opens a local source's vault strictly read-only
// without creating keyring directories, changing permissions, or migrating
// schema or metadata.
func openLocalReadOnly(p config.Paths, spec source.Spec) (*local.Store, error) {
	return openLocalMode(p, spec, true)
}

func openLocalMode(p config.Paths, spec source.Spec, readOnly bool) (*local.Store, error) {
	if _, err := os.Stat(spec.Path); errors.Is(err, os.ErrNotExist) {
		return nil, fmt.Errorf("local source %q has no vault yet; run `keyref init --vault %s`", spec.Name, spec.Name)
	}
	if err := checkPrivateDir(spec.Path); err != nil {
		return nil, err
	}
	opts := localvault.Options{Home: p.Dir, VaultPath: spec.Path, LookupEnv: os.LookupEnv}
	var vault *local.Store
	var err error
	if readOnly {
		vault, err = localvault.OpenReadOnly(opts)
	} else {
		vault, err = localvault.Open(opts)
	}
	if err != nil {
		// The library's classification decides the wording (design
		// §17.7): an embedder and the CLI say the same thing about the
		// same failure.
		switch {
		case errors.Is(err, localvault.ErrVaultLocked):
			return nil, errLocalLocked
		case errors.Is(err, local.ErrInvalidKey):
			return nil, fmt.Errorf("the master key does not match local source %q", spec.Name)
		case errors.Is(err, local.ErrStoreNotFound):
			// The vault disappeared between the check above and the open.
			return nil, fmt.Errorf("local source %q has no vault yet; run `keyref init --vault %s`", spec.Name, spec.Name)
		case errors.Is(err, local.ErrInsecurePermissions):
			// The directory was checked above; this is the vault file's
			// own mode.
			return nil, fmt.Errorf("the vault file of local source %q must be private (mode 0600)", spec.Name)
		default:
			return nil, fmt.Errorf("could not open local source %q: %w", spec.Name, err)
		}
	}
	return vault, nil
}

// ---- vault ----

func vaultRootHelp() commandHelp {
	return commandHelp{
		args:     "<list|default|add|remove>",
		summary:  "Show or configure credential vaults.",
		examples: []string{"keyref vault list", "keyref vault add team", "keyref vault default team"},
	}
}

func cmdVault(args []string) int {
	if len(args) == 0 {
		return usageError("vault", "missing command")
	}
	cmd, rest := args[0], args[1:]
	switch cmd {
	case "-h", "--help":
		fs := flag.NewFlagSet("vault", flag.ContinueOnError)
		handleHelp(fs, vaultRootHelp(), args[:1])
		return 0
	case "list":
		fs := flag.NewFlagSet("vault list", flag.ContinueOnError)
		jsonOut := fs.Bool("json", false, "output compact JSON")
		doc := commandHelp{
			args:     "[--json]",
			summary:  "List configured vaults.",
			groups:   []flagGroup{{"Output", []string{"json"}}},
			examples: []string{"keyref vault list", "keyref vault list --json"},
		}
		if handleHelp(fs, doc, rest) {
			return 0
		}
		pos, err := parseArgs(fs, rest)
		if err != nil {
			return parseError("vault list", err)
		}
		if len(pos) != 0 {
			return usageError("vault list", "unexpected argument %q", pos[0])
		}
		p, err := config.Locate()
		if err != nil {
			return fatalf(1, "%v", err)
		}
		cfg, err := source.Load(p)
		if err != nil {
			return fatalf(1, "%v", err)
		}
		def, err := source.DefaultSelection(p)
		if err != nil {
			return fatalf(1, "%v", err)
		}
		specs := cfg.Specs()
		if *jsonOut {
			out := make([]vaultInfo, 0, len(specs))
			for _, spec := range specs {
				out = append(out, vaultInfo{
					Name:    spec.Name,
					Kind:    string(spec.Kind),
					Path:    spec.Path,
					Default: spec.Name == def.Spec.Name,
				})
			}
			return printJSON(out)
		}
		for _, spec := range specs {
			where := spec.Path
			if spec.Kind == source.KindSync {
				where = "paired vault"
			}
			mark := ""
			if spec.Name == def.Spec.Name {
				mark = "  (default)"
			}
			fmt.Printf("%-16s %-6s %s%s\n", spec.Name, spec.Kind, where, mark)
		}
		return 0
	case "default":
		fs := flag.NewFlagSet("vault default", flag.ContinueOnError)
		jsonOut := fs.Bool("json", false, "output compact JSON")
		doc := commandHelp{
			args:     "[NAME] [--json]",
			summary:  "Show the current default vault or set it to NAME.",
			groups:   []flagGroup{{"Output", []string{"json"}}},
			examples: []string{"keyref vault default", "keyref vault default local --json"},
		}
		if handleHelp(fs, doc, rest) {
			return 0
		}
		pos, err := parseArgs(fs, rest)
		if err != nil {
			return parseError("vault default", err)
		}
		if len(pos) > 1 {
			return usageError("vault default", "unexpected argument %q", pos[1])
		}
		if len(pos) == 0 {
			p, err := config.Locate()
			if err != nil {
				return fatalf(1, "%v", err)
			}
			spec, err := source.Resolve(p, "")
			if err != nil {
				return fatalf(1, "%v", err)
			}
			if *jsonOut {
				return printJSON(struct {
					Vault string `json:"vault"`
				}{Vault: spec.Name})
			}
			fmt.Println(spec.Name)
			return 0
		}
		if err := source.SetDefault(mustPaths(), pos[0]); err != nil {
			return fatalf(1, "%v", err)
		}
		return printReceipt(*jsonOut, writeReceipt{Action: "default", Vault: pos[0]}, fmt.Sprintf("Default vault set to %s", pos[0]))
	case "add":
		fs := flag.NewFlagSet("vault add", flag.ContinueOnError)
		path := fs.String("path", "", "absolute path of the new local vault")
		jsonOut := fs.Bool("json", false, "output compact JSON")
		doc := commandHelp{
			args:     "NAME [--path /absolute/vault.db] [--json]",
			summary:  "Register a local vault. Use keyref init --vault NAME to create its vault.",
			groups:   []flagGroup{{"Vault", []string{"path PATH"}}, {"Output", []string{"json"}}},
			examples: []string{"keyref vault add team", "keyref vault add team --path /path/to/team/vault.db --json"},
		}
		if handleHelp(fs, doc, rest) {
			return 0
		}
		pos, err := parseArgs(fs, rest)
		if err != nil {
			return parseError("vault add", err)
		}
		if len(pos) == 0 {
			return usageError("vault add", "missing required argument NAME")
		}
		if len(pos) > 1 {
			return usageError("vault add", "unexpected argument %q", pos[1])
		}
		if err := source.ValidateAdd(pos[0], *path); err != nil {
			return usageError("vault add", "%v", err)
		}
		spec, err := source.Add(mustPaths(), pos[0], *path)
		if err != nil {
			return fatalf(1, "%v", err)
		}
		fmt.Fprintf(os.Stderr, "keyref: run `keyref init --vault %s` to create the vault\n", spec.Name)
		return printReceipt(*jsonOut, writeReceipt{Action: "add", Vault: spec.Name, Path: spec.Path}, fmt.Sprintf("Added %s (%s)", spec.Name, spec.Path))
	case "remove":
		fs := flag.NewFlagSet("vault remove", flag.ContinueOnError)
		jsonOut := fs.Bool("json", false, "output compact JSON")
		doc := commandHelp{
			args:     "NAME [--json]",
			summary:  "Remove a vault from the configuration and keep its vault file.",
			groups:   []flagGroup{{"Output", []string{"json"}}},
			examples: []string{"keyref vault remove team", "keyref vault remove team --json"},
		}
		if handleHelp(fs, doc, rest) {
			return 0
		}
		pos, err := parseArgs(fs, rest)
		if err != nil {
			return parseError("vault remove", err)
		}
		if len(pos) == 0 {
			return usageError("vault remove", "missing required argument NAME")
		}
		if len(pos) > 1 {
			return usageError("vault remove", "unexpected argument %q", pos[1])
		}
		if err := source.Remove(mustPaths(), pos[0]); err != nil {
			return fatalf(1, "%v", err)
		}
		fmt.Fprintf(os.Stderr, "keyref: vault %q removed; its vault file was left in place\n", pos[0])
		return printReceipt(*jsonOut, writeReceipt{Action: "remove", Vault: pos[0]}, fmt.Sprintf("Removed %s", pos[0]))
	default:
		if strings.HasPrefix(cmd, "-") {
			return usageError("vault", "unknown flag: %s", cmd)
		}
		return usageError("vault", "unknown command %q", cmd)
	}
}

// ---- init / set / delete (local sources) ----

func cmdInit(args []string) int {
	fs := flag.NewFlagSet("init", flag.ContinueOnError)
	sourceName := fs.String("vault", "", "vault to operate on")
	jsonOut := fs.Bool("json", false, "output compact JSON")
	doc := commandHelp{
		args:    "[--vault NAME] [--json]",
		summary: "Create an encrypted local vault. The master key is stored in the OS keyring unless supplied through KEYREF_LOCAL_MASTER.",
		groups: []flagGroup{
			{"Vault", []string{"vault NAME"}},
			{"Output", []string{"json"}},
		},
		examples: []string{
			"keyref init",
			"keyref init --vault team --json",
		},
	}
	if handleHelp(fs, doc, args) {
		return 0
	}
	rest, err := parseArgs(fs, args)
	if err != nil {
		return parseError("init", err)
	}
	if len(rest) != 0 {
		return usageError("init", "unexpected argument %q", rest[0])
	}
	p := mustPaths()
	spec, err := source.Resolve(p, *sourceName)
	if err != nil {
		return fatalf(1, "%v", err)
	}
	if spec.Kind != source.KindLocal {
		return usageError("init", "init creates a local vault; the paired vault is created on iOS")
	}
	if locked(p) {
		return fatalf(exitcode.SessionLocked, "%v", errLocalLocked)
	}
	if _, err := os.Stat(spec.Path); err == nil {
		return fatalf(1, "local source %q already has a vault at %s; refusing to overwrite it", spec.Name, spec.Path)
	}
	if err := checkPrivateDir(spec.Path); err != nil {
		return fatalf(1, "%v", err)
	}
	vault, _, err := localvault.Create(localvault.Options{Home: p.Dir, VaultPath: spec.Path, LookupEnv: os.LookupEnv})
	if err != nil {
		if errors.Is(err, localvault.ErrVaultLocked) {
			return fatalf(exitcode.SessionLocked, "%v", errLocalLocked)
		}
		if errors.Is(err, localvault.ErrKey) || errors.Is(err, localvault.ErrKeyExists) {
			return fatalf(1, "%v", err)
		}
		return fatalf(1, "could not create the local vault: %v", err)
	}
	if err := vault.Close(); err != nil {
		return fatalf(1, "could not close the local vault: %v", err)
	}
	return printReceipt(*jsonOut, writeReceipt{Action: "init", Vault: spec.Name}, fmt.Sprintf("Initialized %s", spec.Name))
}

func cmdSet(args []string) int {
	fs := flag.NewFlagSet("set", flag.ContinueOnError)
	sourceName := fs.String("vault", "", "vault to operate on")
	jsonOut := fs.Bool("json", false, "output compact JSON")
	raw := fs.Bool("raw", false, "store piped stdin byte for byte (default: strip one trailing newline)")
	description := fs.String("description", "", "description stored in the entry meta")
	var allowHosts, expectedCommands stringList
	allowArgv := fs.Bool("allow-argv", false, "allow secret injection into arguments")
	entryType := fs.String("type", "", "entry type: secret, login, or ssh")
	auth := fs.String("auth", "", "SSH auth method: password or key (used with --type ssh)")
	host := fs.String("host", "", "SSH host (used with --type ssh)")
	port := fs.Int("port", 0, "SSH port (used with --type ssh; optional)")
	keyFile := fs.String("key-file", "", "path to SSH private key file (used with --type ssh --auth key)")
	username := fs.String("username", "", "username for a login or SSH credential")
	loginURL := fs.String("url", "", "login URL (requires --username)")
	fs.Var(&expectedCommands, "expect-command", "name an expected local consumer command for warnings (repeatable)")
	fs.Var(&allowHosts, "allow-host", "allow hosts of HTTP(S) URLs passed in argv (repeatable)")
	doc := commandHelp{
		args:    "<ref> [flags]",
		summary: "Store a credential from stdin or an SSH private key file.\nStore a username + password pair as ONE --type login item (do not split into two secrets).\nStore an SSH password or private key as ONE --type ssh item.",
		groups: []flagGroup{
			{"Entry type & fields", []string{"type secret|login|ssh", "username USER", "url URL", "auth password|key", "host HOST", "port PORT", "key-file PATH"}},
			{"Input", []string{"raw"}},
			{"Execution policy", []string{"description TEXT", "expect-command CMD", "allow-host HOST", "allow-argv"}},
			{"Vault", []string{"vault NAME"}},
			{"Output", []string{"json"}},
		},
		examples: []string{
			"keyref set openai-api-key < api-key-file",
			"keyref set acme --type login --username USER --url https://example.com < password-file",
			"keyref set acme --type login",
			"keyref set prod --type ssh --auth password --host prod.example.com --username deploy < password-file",
			"keyref set prod --type ssh --auth key --host prod.example.com --username deploy --key-file ~/.ssh/id_ed25519",
		},
	}
	if handleHelp(fs, doc, args) {
		return 0
	}
	rest, err := parseArgs(fs, args)
	if err != nil {
		return parseError("set", err)
	}
	if len(rest) == 0 {
		return usageError("set", "missing required argument <ref>")
	}
	if len(rest) > 1 {
		return usageError("set", "unexpected argument %q", rest[1])
	}
	ref := rest[0]
	if !local.ValidRef(ref) {
		return usageError("set", "invalid ref %q: a ref is one lowercase letter, or 2-64 lowercase letters, digits and hyphens starting with a letter and ending with a letter or digit", ref)
	}
	if *entryType == "passkey" {
		return usageError("set", "passkeys cannot be stored with keyref set; use the passkey API to register a WebAuthn credential")
	}
	if *entryType != "" && *entryType != "secret" && *entryType != "login" && *entryType != "ssh" {
		return usageError("set", "--type must be secret, login, or ssh")
	}
	opts := local.PutOptions{Description: *description, AllowedHosts: allowHosts, ExpectedCommands: expectedCommands, AllowArgv: *allowArgv, URL: *loginURL}
	visited := make(map[string]bool)
	fs.Visit(func(f *flag.Flag) { visited[f.Name] = true })
	isSSH := *entryType == "ssh"
	hasSSHFlags := visited["auth"] || visited["host"] || visited["port"] || visited["key-file"]
	if (isSSH || hasSSHFlags) && visited["url"] {
		return usageError("set", "--url cannot be combined with SSH credentials")
	}
	if hasSSHFlags && !isSSH {
		return usageError("set", "SSH flags require --type ssh")
	}
	if *port < 0 || *port > 65535 {
		return usageError("set", "--port must be between 0 and 65535")
	}
	if visited["auth"] && *auth != "password" && *auth != "key" {
		return usageError("set", "--auth must be password or key")
	}
	if *auth == "password" && *keyFile != "" {
		return usageError("set", "--key-file requires --auth key")
	}
	if isSSH && !visited["auth"] && *keyFile == "" && !term.IsTerminal(int(os.Stdin.Fd())) {
		return usageError("set", "--type ssh requires --auth password|key (or --key-file) when stdin is not a terminal")
	}
	if visited["username"] {
		opts.Username = username
	}
	if *entryType == "secret" && (opts.Username != nil || *loginURL != "") {
		return usageError("set", "--type secret cannot be combined with login flags")
	}
	if *entryType == "login" && opts.Username == nil {
		if !term.IsTerminal(int(os.Stdin.Fd())) {
			return usageError("set", "--type login requires --username when stdin is not a terminal (example: keyref set <ref> --type login --username USER < password-file)")
		}
		fmt.Fprint(os.Stderr, "username: ")
		name, err := readTerminalLine(os.Stdin)
		if err != nil {
			return usageError("set", "could not read username")
		}
		opts.Username = &name
	}
	if opts.Username == nil && *loginURL != "" {
		return usageError("set", "--url requires --username (example: keyref set <ref> --type login --username USER --url URL)")
	}
	p := mustPaths()
	if isSSH {
		sel, err := source.ResolveSelection(p, *sourceName)
		if err != nil {
			return usageError("set", "%v", err)
		}
		if (sel.Explicit || sel.SavedDefault) && sel.Spec.Kind != source.KindLocal {
			return usageError("set", "SSH credentials are supported on local vaults")
		}
	}
	spec, client, err := writableSource(p, *sourceName)
	if err != nil {
		return usageError("set", "%v", err)
	}
	if client != nil {
		defer clear(client.session.VaultKey)
		if isSSH {
			return usageError("set", "SSH credentials are supported on local vaults")
		}
		if len(allowHosts) > 0 || len(expectedCommands) > 0 || *allowArgv || opts.Username != nil || *loginURL != "" {
			return usageError("set", "local policy and login flags are available for local sources")
		}
		ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
		defer stop()
		if code := client.putFromStdin(ctx, ref, *raw, opts.Description); code != 0 {
			return code
		}
		return printReceipt(*jsonOut, writeReceipt{Action: "set", Vault: source.RemoteName, Ref: ref}, fmt.Sprintf("Set %s/%s", source.RemoteName, ref))
	}
	if spec.Kind != source.KindLocal {
		return usageError("set", "the paired vault is read-only for the CLI; create or edit items on iOS")
	}
	vault, err := openLocal(p, spec)
	if err != nil {
		return localOpenError(err)
	}
	defer vault.Close()
	var value []byte
	if isSSH {
		opts.Host, opts.Port, opts.SSHAuth = *host, *port, *auth
		value = readSSHCredential(&opts, visited, *keyFile, *raw)
		defer secret.Wipe(opts.Passphrase)
	} else {
		if *entryType == "login" && term.IsTerminal(int(os.Stdin.Fd())) {
			fmt.Fprint(os.Stderr, "password: ")
		}
		value, err = readLocalSecret(os.Stdin, *raw)
		if err != nil {
			return fatalf(1, "%v", err)
		}
	}
	defer secret.Wipe(value)
	if _, err := vault.Put(context.Background(), ref, value, opts); err != nil {
		return fatalf(1, "could not store %q: %v", ref, err)
	}
	if *entryType == "" && !visited["type"] && opts.Username == nil {
		if tip := plainSecretSetTip(ref); tip != "" {
			fmt.Fprintln(os.Stderr, "keyref: "+tip)
		}
	}
	if len(value) < 8 {
		fmt.Fprintf(os.Stderr, "keyref: warning: the secret is %d bytes long; values shorter than 8 bytes are redacted less reliably\n", len(value))
	}
	return printReceipt(*jsonOut, writeReceipt{Action: "set", Vault: spec.Name, Ref: ref}, fmt.Sprintf("Set %s/%s", spec.Name, ref))
}

func plainSecretSetTip(ref string) string {
	// More specific SSH suffixes must win over the generic password suffixes.
	sshTip := "tip: store SSH credentials as one ssh item: keyref set " + ref + " --type ssh --auth key|password --host HOST --username USER"
	if ref == "private-key" || ref == "ssh-key" {
		return sshTip
	}
	for _, suffix := range []string{"-ssh-key", "-ssh-pass", "-ssh-password", "-private-key", "-id-rsa", "-id-ed25519"} {
		if base, ok := strings.CutSuffix(ref, suffix); ok && base != "" {
			return sshTip
		}
	}
	for _, suffix := range []string{"-username", "-user", "-login", "-email", "-account", "-password", "-pass", "-passwd", "-pwd"} {
		if base, ok := strings.CutSuffix(ref, suffix); ok && base != "" {
			return "tip: store username+password pairs as one login item instead of splitting them: keyref set " + base + " --type login --username USER [--url URL]"
		}
	}
	return ""
}

func cmdRename(args []string) int {
	fs := flag.NewFlagSet("rename", flag.ContinueOnError)
	sourceName := fs.String("vault", "", "local vault to operate on")
	jsonOut := fs.Bool("json", false, "output compact JSON")
	doc := commandHelp{
		args:    "<old-ref> <new-ref> [--vault NAME] [--json]",
		summary: "Rename an entry in one local vault. The destination must be unused.",
		groups: []flagGroup{
			{"Vault", []string{"vault NAME"}},
			{"Output", []string{"json"}},
		},
		examples: []string{
			"keyref rename old-api-key new-api-key --vault local",
		},
	}
	if handleHelp(fs, doc, args) {
		return 0
	}
	rest, err := parseArgs(fs, args)
	if err != nil {
		return parseError("rename", err)
	}
	if len(rest) < 2 {
		return usageError("rename", "missing required argument <old-ref> <new-ref>")
	}
	if len(rest) > 2 {
		return usageError("rename", "unexpected argument %q", rest[2])
	}
	oldRef, newRef := rest[0], rest[1]
	if !local.ValidRef(newRef) {
		return usageError("rename", "invalid destination ref: use 1–64 lowercase letters, digits and hyphens, starting with a letter and ending with a letter or digit")
	}
	if oldRef == newRef {
		return usageError("rename", "the source and destination refs must differ")
	}
	p := mustPaths()
	spec, err := source.Resolve(p, *sourceName)
	if err != nil {
		return fatalf(1, "%v", err)
	}
	if err := spec.CheckOperation("rename"); err != nil {
		return usageError("rename", "%v", err)
	}
	vault, err := openLocal(p, spec)
	if err != nil {
		return localOpenError(err)
	}
	defer vault.Close()
	switch err := vault.Rename(context.Background(), oldRef, newRef); {
	case errors.Is(err, local.ErrNotFound):
		return fatalf(exitcode.UnknownRef, "unknown ref %q in source %q", oldRef, spec.Name)
	case errors.Is(err, local.ErrEntryExists):
		return fatalf(1, "destination ref %q already exists in source %q", newRef, spec.Name)
	case errors.Is(err, local.ErrInvalidRef):
		return usageError("rename", "invalid source ref")
	case err != nil:
		return fatalf(1, "%v", err)
	}
	return printReceipt(*jsonOut, writeReceipt{Action: "rename", Vault: spec.Name, Ref: oldRef, NewRef: newRef}, fmt.Sprintf("Renamed %s/%s to %s", spec.Name, oldRef, newRef))
}

func cmdDelete(args []string) int {
	fs := flag.NewFlagSet("delete", flag.ContinueOnError)
	sourceName := fs.String("vault", "", "vault to operate on")
	jsonOut := fs.Bool("json", false, "output compact JSON")
	doc := commandHelp{
		args:    "<ref> [--vault NAME] [--json]",
		summary: "Delete an entry from a local or remote vault.",
		groups: []flagGroup{
			{"Vault", []string{"vault NAME"}},
			{"Output", []string{"json"}},
		},
		examples: []string{
			"keyref delete old-api-key --vault local",
		},
	}
	if handleHelp(fs, doc, args) {
		return 0
	}
	rest, err := parseArgs(fs, args)
	if err != nil {
		return parseError("delete", err)
	}
	if len(rest) == 0 {
		return usageError("delete", "missing required argument <ref>")
	}
	if len(rest) > 1 {
		return usageError("delete", "unexpected argument %q", rest[1])
	}
	p := mustPaths()
	spec, err := source.Resolve(p, *sourceName)
	if err != nil {
		return fatalf(1, "%v", err)
	}
	if spec.Kind == source.KindRemote {
		ref := rest[0]
		if !local.ValidRef(ref) {
			return usageError("delete", "invalid remote ref")
		}
		c, err := loadRemoteSource(p)
		if err != nil {
			return remoteSessionError(err)
		}
		defer clear(c.session.VaultKey)
		id := remote.ItemID(c.session.VaultKey, ref)
		ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
		defer stop()
		if err := c.request(ctx, http.MethodDelete, "items/"+id, nil, nil); err != nil {
			return remoteFail(err)
		}
		return printReceipt(*jsonOut, writeReceipt{Action: "delete", Vault: spec.Name, Ref: ref}, fmt.Sprintf("Deleted %s/%s", spec.Name, ref))
	}
	if err := spec.CheckOperation("delete"); err != nil {
		return usageError("delete", "%v", err)
	}
	vault, err := openLocal(p, spec)
	if err != nil {
		return localOpenError(err)
	}
	defer vault.Close()
	if err := vault.Delete(context.Background(), rest[0]); err != nil {
		if errors.Is(err, local.ErrNotFound) {
			return fatalf(exitcode.UnknownRef, "unknown ref %q", rest[0])
		}
		return fatalf(1, "could not delete %q: %v", rest[0], err)
	}
	return printReceipt(*jsonOut, writeReceipt{Action: "delete", Vault: spec.Name, Ref: rest[0]}, fmt.Sprintf("Deleted %s/%s", spec.Name, rest[0]))
}

// confirmReveal asks for confirmation on the controlling terminal
// before printing a secret (design §17.4). It never reads stdin and
// never writes stdout, so `keyref get ref --reveal | pbcopy` keeps
// working; without a controlling terminal it refuses. There is no flag
// or environment variable that skips it.
func confirmReveal(ref string) error {
	tty, err := os.OpenFile("/dev/tty", os.O_RDWR, 0)
	if err != nil {
		return fmt.Errorf("--reveal needs a controlling terminal to confirm; for automation use keyref exec to inject the credential into the consuming command: %v", err)
	}
	defer tty.Close()
	if _, err := fmt.Fprintf(tty, "print the raw value of %q? [y/N] ", ref); err != nil {
		return fmt.Errorf("could not write the confirmation prompt: %v", err)
	}
	answer, err := readConfirmLine(tty)
	if err != nil {
		return fmt.Errorf("could not read the confirmation: %v", err)
	}
	if !confirmed(answer) {
		return errors.New("reveal cancelled: no confirmation on the controlling terminal")
	}
	return nil
}

// confirmed accepts only an explicit yes; everything else refuses.
func confirmed(answer string) bool {
	return answer == "y" || answer == "yes"
}

// readConfirmLine accepts a line ending in LF or CRLF and treats every
// other answer as refusal.
func readConfirmLine(r io.Reader) (string, error) {
	line, err := bufio.NewReader(r).ReadString('\n')
	if err != nil && !errors.Is(err, io.EOF) {
		return "", err
	}
	return strings.ToLower(strings.TrimSpace(line)), nil
}

// runLocalGet shows one local entry from its encrypted meta. Without
// --reveal it never decrypts the secret; --reveal writes the raw secret
// bytes to stdout and nothing else.
func runLocalGet(p config.Paths, spec source.Spec, ref string, jsonOut, reveal bool) int {
	vault, err := openLocalReadOnly(p, spec)
	if err != nil {
		return localOpenError(err)
	}
	defer vault.Close()
	if reveal {
		m, err := vault.Stat(context.Background(), ref)
		if err != nil {
			if errors.Is(err, local.ErrNotFound) {
				return fatalf(exitcode.UnknownRef, "unknown ref %q", ref)
			}
			return fatalf(1, "could not read %q: %v", ref, err)
		}
		if m.Type == "passkey" {
			return fatalf(exitcode.PolicyRejection, "passkey %q cannot be revealed; private keys never leave the local vault", ref)
		}
		// Confirm on the controlling terminal so stdout can stay piped
		// to the consumer (design.md §17.4).
		if err := confirmReveal(ref); err != nil {
			return fatalf(exitcode.PolicyRejection, "%v", err)
		}
		err = vault.Use(context.Background(), ref, func(value []byte) error {
			_, err := os.Stdout.Write(value)
			return err
		})
		if errors.Is(err, local.ErrNotFound) {
			return fatalf(exitcode.UnknownRef, "unknown ref %q", ref)
		}
		if errors.Is(err, local.ErrPasskeyRefused) {
			return fatalf(exitcode.PolicyRejection, "passkey %q cannot be revealed; private keys never leave the local vault", ref)
		}
		if err != nil {
			return fatalf(1, "could not read %q: %v", ref, err)
		}
		return 0
	}
	m, err := vault.Stat(context.Background(), ref)
	if errors.Is(err, local.ErrNotFound) {
		return fatalf(exitcode.UnknownRef, "unknown ref %q", ref)
	}
	if err != nil {
		return fatalf(1, "could not read %q: %v", ref, err)
	}
	e, err := localEntry(*m, spec.Name)
	if err != nil {
		return fatalf(1, "%v", err)
	}
	return printEntry(&e, jsonOut)
}

// localEntry renders a local row in the same shape as a synced entry,
// so an agent only has to understand one list/get format (design §17.4).
func localEntry(m local.Meta, vault string) (meta.Entry, error) {
	entryType, err := meta.NormalizeType(m.Type)
	if err != nil {
		return meta.Entry{}, err
	}
	var pk *meta.PasskeyEntry
	if m.Passkey != nil {
		pk = &meta.PasskeyEntry{
			CredentialID: m.Passkey.CredentialID,
			RPID:         m.Passkey.RPID,
			RPName:       m.Passkey.RPName,
			UserHandle:   m.Passkey.UserHandle,
			UserName:     m.Passkey.UserName,
			Algorithm:    m.Passkey.Algorithm,
			PublicKey:    m.Passkey.PublicKey,
			SignCount:    m.Passkey.SignCount,
			Confirm:      m.Passkey.Confirm,
			CreatedAt:    m.Passkey.CreatedAt,
		}
	}
	return meta.Entry{
		Vault: vault, Username: m.Username, URL: m.URL,
		Host: m.Host, Port: m.Port, SSHAuth: m.SSHAuth, Fingerprint: m.Fingerprint,
		Passkey:          pk,
		Ref:              m.Ref,
		Name:             m.Ref,
		Description:      m.Description,
		Type:             entryType,
		Masked:           m.Masked,
		Sensitivity:      "standard",
		Injectable:       entryType != "passkey",
		ExpectedCommands: m.Policy.ExpectedCommands,
	}, nil
}

// localList reads every local entry's meta. The secret column is
// never read: list decrypts the meta blob only.
func localList(p config.Paths, spec source.Spec) ([]meta.Entry, int) {
	vault, err := openLocalReadOnly(p, spec)
	if err != nil {
		return nil, localOpenError(err)
	}
	defer vault.Close()
	entries, err := readLocalEntries(vault, spec.Name)
	if err != nil {
		return nil, fatalf(1, "%v", err)
	}
	return entries, 0
}

func readLocalEntries(vault *local.Store, name string) ([]meta.Entry, error) {
	metas, err := vault.List(context.Background())
	if err != nil {
		return nil, fmt.Errorf("could not list vault %q: %w", name, err)
	}
	entries := make([]meta.Entry, len(metas))
	for i, m := range metas {
		entries[i], err = localEntry(m, name)
		if err != nil {
			return nil, err
		}
	}
	return entries, nil
}

// readLocalSecret reads one secret from stdin. On a terminal it reads one
// line without echo instead of waiting for EOF and never includes the line
// terminator. Piped input is read byte for byte up to 1 MiB, and unless raw
// is set exactly one trailing newline (\n or \r\n) is stripped: `echo
// "$TOKEN" | keyref set` then stores the token itself, so a consumer that
// trims its input still matches the redactor (design.md §7.4, §17.4).
func readLocalSecret(input *os.File, raw bool) ([]byte, error) {
	fd := int(input.Fd())
	if term.IsTerminal(fd) {
		value, err := readTerminalSecret(fd)
		_, _ = fmt.Fprintln(os.Stderr) // end the hidden line before any output
		if err != nil && !errors.Is(err, io.EOF) {
			secret.Wipe(value)
			return nil, errors.New("could not read the secret")
		}
		return checkSecretSize(value)
	}
	return readPipedSecret(input, raw)
}

// readTerminalSecret reads one line without echo. term.ReadPassword
// restores the terminal with defer, which does not run when a signal
// kills the process, so a signal handler restores the saved state and
// re-raises the signal: Ctrl-C must not leave the user's terminal with
// echo disabled.
func readTerminalSecret(fd int) ([]byte, error) {
	state, err := term.GetState(fd)
	if err != nil {
		return nil, err
	}
	sigCh := make(chan os.Signal, 1)
	done := make(chan struct{})
	signal.Notify(sigCh, os.Interrupt, syscall.SIGTERM, syscall.SIGHUP, syscall.SIGQUIT)
	go func() {
		select {
		case sig := <-sigCh:
			_ = term.Restore(fd, state)
			signal.Reset(sig)
			if s, ok := sig.(syscall.Signal); ok {
				_ = syscall.Kill(os.Getpid(), s)
			}
		case <-done:
		}
	}()
	value, err := term.ReadPassword(fd)
	signal.Stop(sigCh)
	close(done)
	return value, err
}

func readPipedSecret(input io.Reader, raw bool) ([]byte, error) {
	// Three extra bytes leave room for a trailing CRLF that will be
	// trimmed, plus one more to prove that nothing follows a legal 1 MiB
	// value ending in CRLF. Reading only two extra would silently cut a
	// larger stream at a CRLF boundary and store its first 1 MiB.
	value, err := io.ReadAll(io.LimitReader(input, maxLocalSecretBytes+3))
	if err != nil {
		secret.Wipe(value)
		return nil, errors.New("could not read the secret")
	}
	if !raw {
		value = trimOneLineEnding(value)
	}
	return checkSecretSize(value)
}

func trimOneLineEnding(value []byte) []byte {
	if len(value) >= 2 && value[len(value)-2] == '\r' && value[len(value)-1] == '\n' {
		return value[:len(value)-2]
	}
	if len(value) >= 1 && value[len(value)-1] == '\n' {
		return value[:len(value)-1]
	}
	return value
}

func checkSecretSize(value []byte) ([]byte, error) {
	if len(value) == 0 || len(value) > maxLocalSecretBytes {
		secret.Wipe(value)
		return nil, errors.New("the secret on stdin must be 1 to 1048576 bytes")
	}
	return value, nil
}

// ---- exec on a local source ----

// localExecRef applies local defaults and the entry's execution policy.
func localExecRef(m *local.Meta) *exec.ResolvedRef {
	return &exec.ResolvedRef{
		Ref:        m.Ref,
		Injectable: m.Type != "passkey",
		Policy: exec.Policy{
			Sensitivity:      "standard",
			AllowedHosts:     m.Policy.AllowedHosts,
			ExpectedCommands: m.Policy.ExpectedCommands,
			AllowArgv:        m.Policy.AllowArgv,
			CommandChecks:    exec.WarnOnCommandNames,
		},
	}
}

// runLocalExec drives the same exec.Run as the paired vault — same
// policy checks before spawn, same injection, same redactor — but with
// no server, no grants, no approval round and no remote audit. Values
// are decrypted only after the policy checks pass.
func runLocalExec(p config.Paths, opts execOptions, spec source.Spec) int {
	if len(opts.Replies) > 0 {
		return fatalfTo(opts.Stderr, exitcode.PolicyRejection, "--reply is not supported by local sources; use --stdin for a local secret, or an approval item from a synchronized source")
	}
	var vault *local.Store
	var err error
	if opts.DryRun {
		vault, err = openLocalReadOnly(p, spec)
	} else {
		vault, err = openLocal(p, spec)
	}
	if err != nil {
		// opts.Stderr is the caller's channel: the CLI passes the
		// process stderr, the MCP exec tool passes the buffer that
		// becomes the tool result (design §17.5, issue #3).
		return fatalfTo(opts.Stderr, localOpenCode(err), "%v", err)
	}
	defer vault.Close()

	req := &exec.Request{
		DryRun: opts.DryRun, SSHRef: opts.SSHRef,
		EnvRefs: opts.EnvRefs, PassNames: opts.PassNames, StdinRef: opts.StdinRef, LoginRef: opts.LoginRef,
		FdRefs: opts.FdRefs, FdTemplate: opts.FdTemplate, FdRaw: opts.FdRaw,
		AllowArgv: opts.AllowArgv, Argv: opts.Argv,
		Pty: opts.Pty, Stdin: opts.Stdin, Replies: opts.Replies,
		Refs:      map[string]*exec.ResolvedRef{},
		ParentEnv: os.Environ(), Stdout: opts.Stdout, Stderr: opts.Stderr,
	}
	for _, ref := range exec.CollectRefs(req) {
		base, _, _ := exec.SplitRefField(ref)
		m, err := vault.Stat(context.Background(), base)
		switch {
		case err == nil:
			if m.Type == "passkey" {
				return fatalfTo(opts.Stderr, exitcode.PolicyRejection, "passkey %q cannot be injected via exec; private keys never leave the local vault", base)
			}
			if ref == opts.LoginRef && m.Type != "login" {
				return fatalfTo(opts.Stderr, exitcode.InjectionInvalid, "--stdin-login requires a login item")
			}
			rr := localExecRef(m)
			if ref == opts.SSHRef {
				if m.Type != "ssh" {
					return fatalfTo(opts.Stderr, exitcode.InjectionInvalid, "--ssh requires an ssh item")
				}
				rr.SSHAuth = m.SSHAuth
				self, err := os.Executable()
				if err == nil {
					req.SSHAskpassCommand = []string{self, "__ssh-askpass"}
				} else if m.SSHAuth == "password" {
					return fatalfTo(opts.Stderr, exitcode.CannotStart, "could not locate keyref for SSH askpass")
				}
			}
			req.Refs[ref] = rr
		case errors.Is(err, local.ErrNotFound):
			if opts.DryRun || ref == opts.LoginRef || ref == opts.SSHRef {
				return fatalfTo(opts.Stderr, exitcode.UnknownRef, "unknown ref %q in source %q", ref, spec.Name)
			}
			// An unknown ref still needs a policy for the pass; it
			// resolves to exit 11 before any value is read.
			req.Refs[ref] = localExecRef(&local.Meta{Ref: ref})
		default:
			fmt.Fprintf(opts.Stderr, "keyref: could not read %q: %v\n", ref, err)
			return 1
		}
	}
	req.ResolveValue = func(ref string) (*secret.Plaintext, int, string) {
		var out *secret.Plaintext
		resolve := func(value []byte) error {
			pt, err := secret.NewPlaintextFromBytes(value)
			if err != nil {
				return err
			}
			out = pt
			return nil
		}
		var err error
		base, field, isField := exec.SplitRefField(ref)
		if ref == opts.SSHRef {
			err = vault.UseSSH(context.Background(), ref, func(cred local.SSHCredential) error {
				rr := req.Refs[ref]
				rr.SSHAuth = cred.Auth
				if len(cred.Passphrase) > 0 {
					rr.SSHPassphrase, err = secret.NewPlaintextFromBytes(cred.Passphrase)
					if err != nil {
						return err
					}
				}
				if cred.Username != "" {
					username := []byte(cred.Username)
					defer secret.Wipe(username)
					rr.Username, err = secret.NewPlaintextFromBytes(username)
					if err != nil {
						return err
					}
				}
				return resolve(cred.Secret)
			})
		} else if ref == opts.LoginRef || isField {
			err = vault.UseLogin(context.Background(), base, func(username, value []byte) error {
				selected, other := value, username
				if field == "username" {
					selected, other = username, value
				}
				user, err := secret.NewPlaintextFromBytes(other)
				if err != nil {
					return err
				}
				req.Refs[ref].Username = user
				return resolve(selected)
			})
		} else {
			err = vault.Use(context.Background(), ref, resolve)
		}
		switch {
		case errors.Is(err, local.ErrNotFound):
			fmt.Fprintf(opts.Stderr, "keyref: unknown ref %q in source %q\n", ref, spec.Name)
			return nil, exitcode.UnknownRef, "unknown-ref"
		case errors.Is(err, local.ErrPasskeyRefused):
			fmt.Fprintf(opts.Stderr, "keyref: passkey %q cannot be injected via exec; private keys never leave the local vault\n", ref)
			return nil, exitcode.PolicyRejection, "passkey"
		case errors.Is(err, local.ErrNotSSH):
			fmt.Fprintln(opts.Stderr, "keyref: --ssh requires an ssh item")
			return nil, exitcode.InjectionInvalid, "ssh-fields"
		case errors.Is(err, local.ErrNotLogin):
			if ref == opts.LoginRef {
				fmt.Fprintln(opts.Stderr, "keyref: --stdin-login requires a login item")
			} else {
				fmt.Fprintln(opts.Stderr, "keyref: login field injection requires a login item")
			}
			return nil, exitcode.InjectionInvalid, "login-fields"
		case err != nil || out == nil:
			fmt.Fprintf(opts.Stderr, "keyref: could not decrypt %q: %v\n", ref, err)
			return nil, exitcode.UnwrapFailed, "unwrap"
		}
		return out, 0, ""
	}
	return exec.Run(req)
}
