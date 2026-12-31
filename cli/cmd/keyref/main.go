// Command keyref is the CLI entry point (design.md §12.2): pair,
// status, lock, unlock, sync, list, get, exec, server. Machine-readable
// output is English; stdout never carries secret plaintext.
package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/lidessen/keyref/cli/internal/approval"
	"github.com/lidessen/keyref/cli/internal/atomicfile"
	"github.com/lidessen/keyref/cli/internal/audit"
	"github.com/lidessen/keyref/cli/internal/cache"
	"github.com/lidessen/keyref/cli/internal/client"
	"github.com/lidessen/keyref/cli/internal/config"
	"github.com/lidessen/keyref/cli/internal/decider"
	"github.com/lidessen/keyref/cli/internal/device"
	"github.com/lidessen/keyref/cli/internal/itemcrypt"
	"github.com/lidessen/keyref/cli/internal/meta"
	"github.com/lidessen/keyref/cli/internal/pair"
	"github.com/lidessen/keyref/cli/internal/session"
	"github.com/lidessen/keyref/cli/internal/source"
	"github.com/lidessen/keyref/cli/internal/syncing"
	"github.com/lidessen/keyref/lib/exec"
	"github.com/lidessen/keyref/lib/exitcode"
	"github.com/lidessen/keyref/lib/localvault"
	"github.com/lidessen/keyref/lib/secret"
)

// version is the CLI version printed by `keyref --version` and reported
// as the MCP serverInfo version. Release builds override it with
// -ldflags "-X main.version=..."; an unversioned build reports "dev".
var version = "dev"

func main() {
	// Rows skipped by the v2 F verification surface on stderr without
	// failing the sync (protocol.md §8.3).
	syncing.Warn = os.Stderr
	// Purge runs on every path out of protectedMain — normal returns
	// AND panic unwinding — and always BEFORE os.Exit, which would
	// otherwise skip deferred cleanup (design.md §12.2: guarded
	// buffers are explicitly zeroed at exit). Core dumps are disabled
	// up front for this process and all children (design.md §7.5).
	exec.DisableCoreDumps()
	os.Exit(protectedMain())
}

// fatalExit aborts a command through panic unwinding instead of
// os.Exit: unwinding still runs every deferred function in
// protectedMain — above all secret.Purge — while a bare os.Exit would
// skip them (design.md §12.2: guarded buffers are explicitly zeroed on
// every exit path).
type fatalExit struct{ code int }

func protectedMain() (code int) {
	defer secret.Purge()
	defer recoverFatal(&code)

	if len(os.Args) > 0 && filepath.Base(os.Args[0]) == passkeyHostBinaryName {
		return runPasskeyNativeHost(os.Args[1:], os.Stdin, os.Stdout)
	}
	if len(os.Args) < 2 {
		return usageError("", "missing command")
	}
	return dispatch(os.Args[1], os.Args[2:])
}

// recoverFatal converts a fatalExit panic into the process exit code.
// Running inside deferred unwinding, it lets the secret.Purge defer
// registered above execute before control returns to os.Exit; a panic
// that is not a fatalExit is a genuine bug and is re-raised after the
// purge (crash, never silence).
func recoverFatal(code *int) {
	if r := recover(); r != nil {
		if fe, ok := r.(fatalExit); ok {
			*code = fe.code
			return
		}
		panic(r)
	}
}

func dispatch(cmd string, args []string) int {

	switch cmd {
	case "remote":
		return cmdRemote(args)
	case "push", "pull":
		return cmdTransfer(cmd, args)
	case "server":
		return cmdServer(args)
	case "vault":
		return cmdVault(args)
	case "decider":
		return cmdDecider(args)
	case "pair":
		return cmdPair(args)
	case "session":
		return cmdSession(args)
	case "sync":
		return cmdSync(args)
	case "init":
		return cmdInit(args)
	case "set":
		return cmdSet(args)
	case "generate":
		return cmdGenerate(args)
	case "import-env":
		return cmdImportEnv(args)
	case "rename":
		return cmdRename(args)
	case "delete":
		return cmdDelete(args)
	case "list":
		return cmdList(args)
	case "get":
		return cmdGet(args)
	case "status":
		return cmdStatus(args)
	case "lock":
		return cmdLock(args)
	case "unlock":
		return cmdUnlock(args)
	case "__ssh-askpass":
		var prompt string
		if len(args) > 0 {
			prompt = args[0]
		}
		if err := exec.RunSSHAskpassClient(os.Stdout, os.LookupEnv, prompt); err != nil {
			return 1
		}
		return 0
	case "ssh":
		return cmdSSH(args)
	case "passkey":
		return cmdPasskey(args)
	case "exec":
		return cmdExec(args)
	case "doctor":
		return cmdDoctor(args)
	case "mcp":
		return cmdMCP(args)
	case "update":
		return cmdUpdate(args)
	case "version", "-v", "--version":
		return cmdVersion(args)
	case "help":
		return cmdHelp(args)
	case "-h", "--help":
		usage(os.Stdout)
		return 0
	default:
		return usageError("", "unknown command %q", cmd)
	}
}

func cmdVersion(args []string) int {
	fs := flag.NewFlagSet("version", flag.ContinueOnError)
	doc := commandHelp{
		summary: "Print the installed Keyref version.", examples: []string{"keyref version", "keyref --version"},
	}
	if handleHelp(fs, doc, args) {
		return 0
	}
	rest, err := parseArgs(fs, args)
	if err != nil {
		return parseError("version", err)
	}
	if len(rest) != 0 {
		return usageError("version", "unexpected argument %q", rest[0])
	}
	fmt.Println("keyref", version)
	return 0
}

func usage(w *os.File) {
	fmt.Fprint(w, `usage: keyref <command> [args]

credential types:
  secret (default)      single API key, token, or secret value
  login                 username + password pair stored as ONE item (never split into two)
  ssh                   SSH password or private key (+ host, username, port) stored as ONE item
  passkey               local-only WebAuthn passkey (metadata inspection, policy, rename, delete; never revealed/injected/pushed)

core commands:
  set, generate, get, list, ssh, passkey, exec, import-env, rename, delete

vaults & tools:
  init, status, doctor, lock, unlock, vault, remote, push, pull, server, mcp, update, version

paired vault (iOS):
  pair, session, sync, decider

vaults:
  local                 offline vault (default; supports all credential types)
  remote                signed-in GitHub account vault
  sync                  paired iOS vault (read-only for the CLI)
  Select with --vault NAME or KEYREF_VAULT. List queries the effective default
  vault unless --all is passed. Set requires a selection when several writable
  vaults are available. Use keyref vault default NAME to save a default.

examples:
  keyref set github-token < token-file
  keyref set acme --type login --username USER < password-file
  keyref set prod --type ssh --auth key --host prod.example.com --username deploy --key-file ~/.ssh/id_ed25519
  keyref exec --env ACME_USER=acme.username --env ACME_PASSWORD=acme.password -- acme-cli sync
  keyref ssh prod

Run "keyref <command> --help" for flags and examples.
`)
}

// ---- shared wiring ----

// fatalf writes a keyref error line to stderr and returns the exit
// code of a CLI command.
func fatalf(code int, format string, args ...any) int {
	return fatalfTo(os.Stderr, code, format, args...)
}

// fatalfTo writes a keyref error line to w and returns the exit code.
// The exec core uses it with the writer of the caller's choice: the CLI
// passes os.Stderr, the MCP exec tool passes the buffer that becomes the
// tool result — the client never sees the server's stderr (design v0.10
// §17.5, issue #3).
func fatalfTo(w io.Writer, code int, format string, args ...any) int {
	fmt.Fprintf(w, "keyref: "+format+"\n", args...)
	return code
}

func mustPaths() config.Paths {
	p, err := config.Resolve()
	if err != nil {
		fmt.Fprintln(os.Stderr, "keyref:", err)
		panic(fatalExit{1})
	}
	return p
}

func mustStore() *cache.Store {
	p := mustPaths()
	st, err := cache.Open(p.Dir)
	if err != nil {
		fmt.Fprintln(os.Stderr, "keyref:", err)
		panic(fatalExit{1})
	}
	return st
}

// mustIdentity loads (or creates) the device identity from the localvault.
func mustIdentity() *device.Identity {
	id, err := device.LoadOrCreate(secretStore())
	if err != nil {
		fmt.Fprintln(os.Stderr, "keyref:", err)
		panic(fatalExit{1})
	}
	return id
}

func loadIdentityReadOnly() (*device.Identity, error) {
	ks, err := secretStoreReadOnlyOrError()
	if err != nil {
		return nil, err
	}
	return device.Load(ks)
}

// newClient builds the API client with a lazily refreshing token.
func newClient(p config.Paths, st *cache.Store, id *device.Identity) *client.Client {
	cl := client.New(config.Origin(p), nil)
	mgr := session.New(st, cl, id)
	cl.SetTokenSource(mgr.TokenSource())
	return cl
}

func locked(p config.Paths) bool {
	home := p.Dir
	if home == "" && p.LockFile != "" {
		home = filepath.Dir(p.LockFile)
	}
	return localvault.IsLocked(home)
}

// existingStore opens the paired vault's cache without creating it.
// Read-only commands (list, get, status) must not grow a cache.sqlite
// (design v0.10 §17.8, issue #7); a data directory without one is not
// paired.
func existingStore(p config.Paths) (*cache.Store, error) {
	if _, err := os.Stat(p.CacheFile); errors.Is(err, os.ErrNotExist) {
		return nil, errNotPaired
	} else if err != nil {
		return nil, err
	}
	return cache.Open(p.Dir)
}

func existingStoreReadOnly(p config.Paths) (*cache.Store, error) {
	st, err := cache.OpenReadOnly(p.Dir)
	if errors.Is(err, os.ErrNotExist) {
		return nil, errNotPaired
	}
	return st, err
}

// ---- server ----

func cmdServer(args []string) int {
	fs := flag.NewFlagSet("server", flag.ContinueOnError)
	doc := commandHelp{
		args: "[set <origin>]", summary: "Show or set the server origin.", examples: []string{"keyref server", "keyref server set https://sync.example.com"},
	}
	if handleHelp(fs, doc, args) {
		return 0
	}
	rest, err := parseArgs(fs, args)
	if err != nil {
		return parseError("server", err)
	}
	if len(rest) == 0 {
		p, err := config.Locate()
		if err != nil {
			return fatalf(1, "%v", err)
		}
		fmt.Println(config.Origin(p))
		return 0
	}
	if rest[0] != "set" {
		return usageError("server", "unknown command %q", rest[0])
	}
	if len(rest) < 2 {
		return usageError("server", "missing required argument <origin>")
	}
	if len(rest) > 2 {
		return usageError("server", "unexpected argument %q", rest[2])
	}
	p := mustPaths()
	if err := config.SetOrigin(p, rest[1]); err != nil {
		return fatalf(1, "%v", err)
	}
	fmt.Println(config.Origin(p))
	return 0
}

// ---- pair ----

func cmdPair(args []string) int {
	fs := flag.NewFlagSet("pair", flag.ContinueOnError)
	name := fs.String("name", defaultDeviceName(), "device label shown on iOS")
	printPayload := fs.Bool("print-payload", false, "also print the raw QR payload (debug/e2e)")
	kind := fs.String("kind", "cli", "device kind announced in the QR: cli | decider")
	doc := commandHelp{
		args: "[flags]", summary: "Display the pairing QR code for an iOS owner vault.",
		groups:   []flagGroup{{"Device", []string{"name LABEL", "kind cli|decider", "print-payload"}}},
		examples: []string{"keyref pair --name workstation"},
	}
	if handleHelp(fs, doc, args) {
		return 0
	}
	rest, err := parseArgs(fs, args)
	if err != nil {
		return parseError("pair", err)
	}
	if len(rest) != 0 {
		return usageError("pair", "unexpected argument %q", rest[0])
	}
	if *kind != "cli" && *kind != "decider" {
		return usageError("pair", "--kind must be cli or decider")
	}
	st := mustStore()
	id := mustIdentity()
	p := mustPaths()
	cl := client.New(config.Origin(p), nil)
	err = pair.Run(st, cl, id, pair.Options{
		Name:         *name,
		Kind:         *kind,
		PrintPayload: *printPayload,
		Stdout:       os.Stdout,
	})
	if err != nil {
		return fatalf(1, "%v", err)
	}
	// Pairing means this CLI is now backed by the iOS vault: make it
	// the default vault, which is also what the commands did before
	// vaults existed. `keyref vault default local` switches back.
	if err := source.SetDefault(p, source.SyncName); err != nil {
		fmt.Fprintf(os.Stderr, "keyref: paired, but could not set the default vault: %v\n", err)
	}
	return 0
}

func defaultDeviceName() string {
	host, err := os.Hostname()
	if err != nil || host == "" {
		host = "cli"
	}
	if len(host) > 32 {
		host = host[:32]
	}
	return host
}

// ---- session ----

// cmdSession runs the challenge→token flow once and reports the
// outcome (design.md §8.2); other commands do this lazily.
func cmdSession(args []string) int {
	fs := flag.NewFlagSet("session", flag.ContinueOnError)
	doc := commandHelp{args: "", summary: "Establish or refresh a paired vault session.", examples: []string{"keyref session"}}
	if handleHelp(fs, doc, args) {
		return 0
	}
	rest, err := parseArgs(fs, args)
	if err != nil {
		return parseError("session", err)
	}
	if len(rest) != 0 {
		return usageError("session", "unexpected argument %q", rest[0])
	}
	st := mustStore()
	id := mustIdentity()
	p := mustPaths()
	cl := client.New(config.Origin(p), nil)
	mgr := session.New(st, cl, id)
	cl.SetTokenSource(mgr.TokenSource())
	if _, err := mgr.DeviceID(); err != nil {
		return fatalf(1, "not paired; run keyref pair first")
	}
	tok, err := mgr.Token()
	if err != nil {
		return fatalf(1, "%v", err)
	}
	if raw, ok, _ := st.GetKV(session.KVExpiresAt); ok {
		if ms, err := strconv.ParseInt(string(raw), 10, 64); err == nil {
			fmt.Printf("session: ok, expires %s (token %s…)\n",
				time.UnixMilli(ms).Format(time.RFC3339), tok[:4])
			return 0
		}
	}
	fmt.Println("session: ok")
	return 0
}

// ---- sync ----

func cmdSync(args []string) int {
	fs := flag.NewFlagSet("sync", flag.ContinueOnError)
	doc := commandHelp{args: "", summary: "Pull authorized ciphertext changes from the paired vault.", examples: []string{"keyref sync"}}
	if handleHelp(fs, doc, args) {
		return 0
	}
	rest, err := parseArgs(fs, args)
	if err != nil {
		return parseError("sync", err)
	}
	if len(rest) != 0 {
		return usageError("sync", "unexpected argument %q", rest[0])
	}
	st := mustStore()
	id := mustIdentity()
	p := mustPaths()
	cl := newClient(p, st, id)
	mgr := session.New(st, cl, id)
	deviceID, err := mgr.DeviceID()
	if err != nil {
		return fatalf(1, "not paired; run keyref pair first")
	}
	res, err := syncing.Run(st, cl, deviceID)
	if err != nil {
		if errors.Is(err, syncing.ErrRevoked) {
			fmt.Fprintln(os.Stderr, "keyref: this device is revoked; local cache cleared")
			return exitcode.DeviceRevoked
		}
		if errors.Is(err, syncing.ErrTampered) {
			return fatalf(1, "%v (keeping previous local state)", err)
		}
		return fatalf(1, "%v", err)
	}
	fmt.Printf("synced: %d applied, %d removed\n", res.Applied, res.Deleted)
	return 0
}

// ---- list / get ----

func cmdList(args []string) int {
	fs := flag.NewFlagSet("list", flag.ContinueOnError)
	jsonOut := fs.Bool("json", false, "output compact JSON")
	sourceName := fs.String("vault", "", "vault to operate on")
	all := fs.Bool("all", false, "list every available vault")
	entryType := fs.String("type", "", "filter by entry type")
	entryURL := fs.String("url", "", "filter by URL or hostname")
	doc := commandHelp{
		args:    "[flags] [--vault NAME | --all]",
		summary: "List masked metadata in the current vault. Filter by credential type (secret, login, ssh, passkey) or hostname. --all lists every available vault and cannot be combined with --vault.",
		groups: []flagGroup{
			{"Filters", []string{"type TYPE", "url HOST"}},
			{"Output", []string{"json"}},
			{"Vault", []string{"vault NAME", "all"}},
		},
		examples: []string{
			"keyref list --type login --url example.com",
			"keyref list --type ssh --vault local --json",
			"keyref list --all",
			"keyref list --all --json",
		},
	}
	if handleHelp(fs, doc, args) {
		return 0
	}
	rest, err := parseArgs(fs, args)
	if err != nil {
		return parseError("list", err)
	}
	if len(rest) != 0 {
		return usageError("list", "unexpected argument %q", rest[0])
	}
	var hasVault bool
	var filter listFilter
	fs.Visit(func(f *flag.Flag) {
		switch f.Name {
		case "type":
			filter.Type = entryType
		case "url":
			filter.URL = entryURL
		case "vault":
			hasVault = true
		}
	})
	if *all && hasVault {
		return usageError("list", "--all cannot be combined with --vault")
	}
	if err := filter.validate(); err != nil {
		return fatalf(2, "%v", err)
	}
	p, err := config.Locate()
	if err != nil {
		return fatalf(1, "%v", err)
	}
	return listSources(p, *sourceName, *all, *jsonOut, filter)
}

func syncList(p config.Paths, vault string) ([]meta.Entry, int) {
	st, err := existingStoreReadOnly(p)
	if errors.Is(err, errNotPaired) {
		return nil, fatalf(1, "not paired; run keyref pair first")
	}
	if err != nil {
		return nil, fatalf(1, "%v", err)
	}
	defer st.Close()
	if locked(p) {
		return nil, fatalf(exitcode.SessionLocked, "session is locked; run keyref unlock")
	}
	id, err := loadIdentityReadOnly()
	if err != nil {
		return nil, fatalf(1, "%v", err)
	}
	entries, err := meta.Items(st, id, vault)
	if err != nil {
		return nil, unwrapOrGeneric(os.Stderr, err)
	}
	return entries, 0
}

func cmdGet(args []string) int {
	fs := flag.NewFlagSet("get", flag.ContinueOnError)
	jsonOut := fs.Bool("json", false, "output masked metadata as compact JSON")
	reveal := fs.Bool("reveal", false, "write raw bytes after terminal confirmation (local only; incompatible with --json)")
	sourceName := fs.String("vault", "", "vault to operate on")
	doc := commandHelp{
		args:    "<ref> [flags]",
		summary: "Show an item’s masked metadata. Use its ref with keyref exec to inject credentials.",
		groups: []flagGroup{
			{"Output", []string{"json", "reveal"}},
			{"Vault", []string{"vault NAME"}},
		},
		examples: []string{
			"keyref get acme --json",
			"keyref get prod --vault local",
		},
	}
	if handleHelp(fs, doc, args) {
		return 0
	}
	rest, err := parseArgs(fs, args)
	if err != nil {
		return parseError("get", err)
	}
	if len(rest) == 0 {
		return usageError("get", "missing required argument <ref>")
	}
	if len(rest) > 1 {
		return usageError("get", "unexpected argument %q", rest[1])
	}
	if *reveal && *jsonOut {
		return usageError("get", "--reveal writes raw bytes and cannot be combined with --json")
	}
	ref := rest[0]
	p, err := config.Locate()
	if err != nil {
		return fatalf(1, "%v", err)
	}
	spec, err := source.Resolve(p, *sourceName)
	if err != nil {
		return fatalf(1, "%v", err)
	}
	if err := spec.CheckOperation("get"); err != nil {
		return fatalf(2, "%v", err)
	}
	if *reveal {
		if err := spec.CheckOperation("get --reveal"); err != nil {
			return usageError("get", "%v", err)
		}
	}
	if spec.Kind == source.KindLocal {
		return runLocalGet(p, spec, ref, *jsonOut, *reveal)
	}
	if spec.Kind == source.KindRemote {
		return runRemoteGet(p, ref, *jsonOut)
	}
	st, err := existingStoreReadOnly(p)
	if errors.Is(err, errNotPaired) {
		return fatalf(1, "not paired; run keyref pair first")
	}
	if err != nil {
		return fatalf(1, "%v", err)
	}
	defer st.Close()
	if locked(p) {
		return fatalf(exitcode.SessionLocked, "session is locked; run keyref unlock")
	}
	id, err := loadIdentityReadOnly()
	if err != nil {
		return fatalf(1, "%v", err)
	}
	e, err := meta.Lookup(st, id, spec.Name, ref)
	if err != nil {
		if errors.Is(err, meta.ErrUnknownRef) || errors.Is(err, meta.ErrNoViewGrant) {
			// Unknown ref and no-view share one code, and the error
			// never enumerates other refs (design.md §12.2).
			return fatalf(exitcode.UnknownRef, "unknown ref %q", ref)
		}
		return unwrapOrGeneric(os.Stderr, err)
	}
	return printEntry(e, *jsonOut)
}

// unwrapOrGeneric maps an unwrap failure to its exit code, writing the
// message to w (the caller's writer, not the process stderr: issue #3).
func unwrapOrGeneric(w io.Writer, err error) int {
	if errors.Is(err, itemcrypt.ErrBadGrantSignature) {
		return fatalfTo(w, exitcode.UnwrapFailed, "%v", err)
	}
	return fatalfTo(w, 1, "%v", err)
}

// ---- status ----

func cmdStatus(args []string) int {
	fs := flag.NewFlagSet("status", flag.ContinueOnError)
	vault := fs.String("vault", "", "vault to inspect")
	all := fs.Bool("all", false, "report every configured vault")
	jsonOut := fs.Bool("json", false, "output compact JSON")
	doc := commandHelp{
		args:    "[--vault NAME | --all] [--json]",
		summary: "Report vault and session status.",
		groups: []flagGroup{
			{"Vault", []string{"vault NAME", "all"}},
			{"Output", []string{"json"}},
		},
		examples: []string{
			"keyref status --vault local",
			"keyref status --all --json",
		},
	}
	if handleHelp(fs, doc, args) {
		return 0
	}
	rest, err := parseArgs(fs, args)
	if err != nil {
		return parseError("status", err)
	}
	if len(rest) != 0 {
		return usageError("status", "unexpected argument %q", rest[0])
	}
	var hasVault bool
	fs.Visit(func(f *flag.Flag) {
		if f.Name == "vault" {
			hasVault = true
		}
	})
	if *all && hasVault {
		return usageError("status", "--all cannot be combined with --vault")
	}
	p, err := config.Locate()
	if err != nil {
		return fatalf(1, "%v", err)
	}
	var specs []source.Spec
	if *all {
		cfg, err := source.Load(p)
		if err != nil {
			return fatalf(1, "%v", err)
		}
		specs = cfg.Specs()
	} else {
		spec, err := source.Resolve(p, *vault)
		if err != nil {
			return fatalf(1, "%v", err)
		}
		specs = []source.Spec{spec}
	}
	if *jsonOut {
		statuses := make([]vaultStatus, 0, len(specs))
		for _, spec := range specs {
			st, code := collectStatus(p, spec)
			if code != 0 {
				return code
			}
			statuses = append(statuses, st)
		}
		return printJSON(statuses)
	}
	code := 0
	for i, spec := range specs {
		if i > 0 {
			fmt.Println()
		}
		if c := statusSource(p, spec); c != 0 {
			code = c
		}
	}
	return code
}

func collectStatus(p config.Paths, spec source.Spec) (vaultStatus, int) {
	switch spec.Kind {
	case source.KindLocal:
		return collectLocalStatus(p, spec)
	case source.KindRemote:
		return collectRemoteStatus(p)
	default:
		return collectSyncStatus(p, spec)
	}
}

// statusSource reports one source (design v0.10 §17.8). Status is
// read-only: it never creates a file it does not find — in particular no
// cache.sqlite on a local-only installation.
func statusSource(p config.Paths, spec source.Spec) int {
	fmt.Printf("vault: %s\n", formatStatusName(spec.Name, string(spec.Kind)))
	switch spec.Kind {
	case source.KindLocal:
		return statusLocal(p, spec)
	case source.KindRemote:
		return statusRemote(p)
	default:
		return statusSync(p)
	}
}

func collectLocalStatus(p config.Paths, spec source.Spec) (vaultStatus, int) {
	isLocked := locked(p)
	st := vaultStatus{
		Vault:  spec.Name,
		Kind:   string(spec.Kind),
		Path:   spec.Path,
		Locked: &isLocked,
	}
	opts := localvault.Options{Home: p.Dir, LookupEnv: os.LookupEnv, AllowLocked: true}
	var envErr error
	if _, present := os.LookupEnv(localvault.EnvMaster); present {
		_, envErr = localvault.KeySource(opts, spec.Path)
	}
	switch _, err := os.Stat(spec.Path); {
	case errors.Is(err, os.ErrNotExist):
		exists := false
		st.Exists = &exists
		if envErr != nil {
			st.Key = "invalid"
			st.KeyError = envErr.Error()
		} else {
			st.Key = "none"
		}
	case err != nil:
		return st, fatalf(1, "%v", err)
	default:
		exists := true
		st.Exists = &exists
		src, err := localvault.KeySource(opts, spec.Path)
		switch {
		case err == nil:
			st.Key = src
		case errors.Is(err, localvault.ErrInvalidEnvKey):
			st.Key = "invalid"
			st.KeyError = err.Error()
		case errors.Is(err, localvault.ErrKeyringUnavailable):
			st.Key = "unavailable"
			st.KeyError = err.Error()
		case errors.Is(err, localvault.ErrKey):
			st.Key = "missing"
			st.KeyError = fmt.Sprintf("no keyring entry for this vault; set %s", localvault.EnvMaster)
		default:
			st.Key = "unavailable"
			st.KeyError = err.Error()
		}
	}
	return st, 0
}

// statusLocal reports the vault file, where the master key comes from,
// and the lock flag. A missing key is a state to report, not a command
// failure.
func statusLocal(p config.Paths, spec source.Spec) int {
	st, code := collectLocalStatus(p, spec)
	if code != 0 {
		return code
	}
	if st.Exists != nil && !*st.Exists {
		fmt.Printf("path: %s (not created yet; run keyref init --vault %s)\n", st.Path, st.Vault)
	} else {
		fmt.Printf("path: %s (exists)\n", st.Path)
	}
	if st.KeyError != "" {
		fmt.Printf("key: %s (%s)\n", st.Key, st.KeyError)
	} else {
		fmt.Printf("key: %s\n", st.Key)
	}
	fmt.Printf("locked: %s\n", yesNo(st.Locked != nil && *st.Locked))
	return 0
}

func collectSyncStatus(p config.Paths, spec source.Spec) (vaultStatus, int) {
	isLocked := locked(p)
	paired := false
	res := vaultStatus{
		Vault:   spec.Name,
		Kind:    string(source.KindSync),
		Origin:  config.Origin(p),
		Paired:  &paired,
		Session: lockWord(isLocked),
		Locked:  &isLocked,
	}
	st, err := existingStoreReadOnly(p)
	if errors.Is(err, errNotPaired) {
		return res, 0
	}
	if err != nil {
		return res, fatalf(1, "%v", err)
	}
	defer st.Close()
	if vault, ok, _ := st.GetKV(session.KVVaultID); ok && len(vault) > 0 {
		paired = true
		res.VaultID = string(vault)
	}
	if last, ok, _ := st.GetKV(pair.KVLastSync); ok {
		if ms, err := strconv.ParseInt(string(last), 10, 64); err == nil {
			res.LastSync = time.UnixMilli(ms).Format(time.RFC3339)
		}
	}
	grants, err := st.Grants()
	if err != nil {
		return res, fatalf(1, "%v", err)
	}
	for _, g := range grants {
		if g.Kind != "use" {
			continue
		}
		gs := grantStatus{ItemID: g.ItemID, Kind: g.Kind}
		if g.ExpiresAt > 0 {
			gs.ExpiresAt = time.UnixMilli(g.ExpiresAt).Format(time.RFC3339)
		}
		res.Grants = append(res.Grants, gs)
	}
	return res, 0
}

// statusSync reports the server, pairing, session and grant expiry of
// the paired vault. Without a cache it reports "not paired" instead of
// creating one.
func statusSync(p config.Paths) int {
	res, code := collectSyncStatus(p, source.Spec{Name: source.SyncName, Kind: source.KindSync})
	if code != 0 {
		return code
	}
	fmt.Printf("origin: %s\n", res.Origin)
	if res.Paired != nil && *res.Paired {
		fmt.Printf("pairing: vault %s\n", res.VaultID)
	} else {
		fmt.Println("pairing: not paired")
	}
	if res.LastSync != "" {
		fmt.Printf("last sync: %s\n", res.LastSync)
	}
	fmt.Printf("session: %s\n", res.Session)
	for _, g := range res.Grants {
		if g.ExpiresAt == "" {
			fmt.Printf("grant: item %s use (no expiry)\n", shortID(g.ItemID))
			continue
		}
		exp, err := time.Parse(time.RFC3339, g.ExpiresAt)
		if err != nil {
			continue
		}
		remaining := time.Until(exp)
		fmt.Printf("grant: item %s use expires in %s\n", shortID(g.ItemID), remaining.Round(time.Second))
		// Expiry warnings on stderr within 7 days (design.md §8.4).
		if remaining <= 0 {
			fmt.Fprintf(os.Stderr, "keyref: grant for item %s has expired\n", shortID(g.ItemID))
		} else if remaining < 7*24*time.Hour {
			fmt.Fprintf(os.Stderr, "keyref: grant for item %s expires in less than 7 days\n", shortID(g.ItemID))
		}
	}
	return 0
}

func lockWord(locked bool) string {
	if locked {
		return "locked"
	}
	return "unlocked"
}

func yesNo(b bool) string {
	if b {
		return "yes"
	}
	return "no"
}

func shortID(id string) string {
	if len(id) <= 10 {
		return id
	}
	return id[:8] + "…"
}

// ---- lock / unlock ----

func cmdLock(args []string) int {
	fs := flag.NewFlagSet("lock", flag.ContinueOnError)
	jsonOut := fs.Bool("json", false, "output compact JSON")
	if handleHelp(fs, commandHelp{
		args:     "[--json]",
		summary:  "Block credential unwrapping until Keyref is unlocked.",
		groups:   []flagGroup{{"Output", []string{"json"}}},
		examples: []string{"keyref lock", "keyref lock --json"},
	}, args) {
		return 0
	}
	rest, err := parseArgs(fs, args)
	if err != nil {
		return parseError("lock", err)
	}
	if len(rest) != 0 {
		return usageError("lock", "unexpected argument %q", rest[0])
	}
	// The flag is a plain file in the data directory, not a row in the
	// sync cache: a local source must not depend on sync state (design
	// v0.10 §17.8, issue #7).
	if err := atomicfile.Write(mustPaths().LockFile, []byte("1\n")); err != nil {
		return fatalf(1, "%v", err)
	}
	return printReceipt(*jsonOut, writeReceipt{Action: "lock"}, "Locked")
}

func cmdUnlock(args []string) int {
	fs := flag.NewFlagSet("unlock", flag.ContinueOnError)
	jsonOut := fs.Bool("json", false, "output compact JSON")
	if handleHelp(fs, commandHelp{
		args:     "[--json]",
		summary:  "Restore credential unwrapping.",
		groups:   []flagGroup{{"Output", []string{"json"}}},
		examples: []string{"keyref unlock", "keyref unlock --json"},
	}, args) {
		return 0
	}
	rest, err := parseArgs(fs, args)
	if err != nil {
		return parseError("unlock", err)
	}
	if len(rest) != 0 {
		return usageError("unlock", "unexpected argument %q", rest[0])
	}
	if err := os.Remove(mustPaths().LockFile); err != nil && !errors.Is(err, os.ErrNotExist) {
		return fatalf(1, "%v", err)
	}
	return printReceipt(*jsonOut, writeReceipt{Action: "unlock"}, "Unlocked")
}

// ---- exec ----

func cmdExec(args []string) int {
	fs := flag.NewFlagSet("exec", flag.ContinueOnError)
	envs := multiFlag{}
	fs.Var(&envs, "env", "NAME=REF inject the secret as an environment variable (repeatable)")
	passes := multiFlag{}
	fs.Var(&passes, "pass", "NAME forward a caller environment variable (repeatable)")
	stdinRef := fs.String("stdin", "", "REF written to the child's stdin")
	sshRef := fs.String("ssh", "", "use a local SSH credential via an ephemeral agent or askpass")
	loginRefs := multiFlag{}
	fs.Var(&loginRefs, "stdin-login", "write the login username and password as two stdin lines to an absolute command path")
	fds := multiFlag{}
	fs.Var(&fds, "fd", "N=REF write the (rendered) secret to fd N (repeatable)")
	fdTemplate := fs.String("fd-template", "", "template with one {{keyref}} token (RFC 7230 header-value charset)")
	fdRaw := fs.Bool("fd-raw", false, "write the fd payload raw, without a template")
	allowArgv := fs.Bool("allow-argv", false, "allow {{keyref:REF}} placeholders in argv (needs item policy; args visible to ps / Activity Monitor)")
	dryRun := fs.Bool("dry-run", false, "check policy without resolving secret values or starting a child")
	pty := fs.Bool("pty", false, "run the child on a pty owned by keyref (output still redacted)")
	replies := multiFlag{}
	fs.Var(&replies, "reply", "REGEX=REF type REF into the pty input when REGEX matches the pre-redaction output (needs --pty and an approval item)")
	timeoutSecs := fs.Int64("timeout", 120, "approval wait timeout in seconds (approval items)")
	sourceName := fs.String("vault", "", "vault to operate on")
	doc := commandHelp{
		args:    "[flags] -- <argv>",
		summary: "Inject credentials into a trusted child via environment, stdin, file descriptors, a PTY, or approved argv placeholders.\nSelect login fields as REF.username / REF.password, or use --stdin-login REF for two stdin lines.\nUse --ssh REF for a local SSH credential via an ephemeral agent or askpass.",
		groups: []flagGroup{
			{"Injection", []string{"env NAME=REF", "stdin REF", "stdin-login REF", "ssh REF", "fd N=REF", "fd-raw", "fd-template TEMPLATE", "allow-argv"}},
			{"Environment", []string{"pass NAME"}},
			{"Interactive / PTY", []string{"pty", "reply REGEX=REF"}},
			{"Policy & execution", []string{"dry-run", "timeout SECONDS", "vault NAME"}},
		},
		examples: []string{
			"keyref exec --env GH_TOKEN=github-token -- gh api user --jq .login",
			"keyref exec --env ACME_USER=acme.username --env ACME_PASSWORD=acme.password -- acme-cli sync",
			"keyref exec --ssh prod -- ssh deploy@prod.example.com uptime",
			"keyref exec --stdin-login acme -- /opt/acme/bin/login",
		},
	}
	if handleHelp(fs, doc, args) {
		return 0
	}
	if err := fs.Parse(args); err != nil {
		return parseError("exec", err)
	}
	argv := fs.Args()
	if len(argv) == 0 {
		return usageError("exec", "missing command after --")
	}
	var loginRef string
	if len(loginRefs) > 0 {
		if len(loginRefs) != 1 || loginRefs[0] == "" || *stdinRef != "" || *pty {
			return fatalf(exitcode.PolicyRejection, "--stdin-login requires one ref and cannot be combined with --stdin or --pty")
		}
		if *timeoutSecs < 1 || *timeoutSecs > 120 {
			return fatalf(exitcode.PolicyRejection, "--stdin-login requires an approval timeout of 1 to 120 seconds")
		}
		loginRef = loginRefs[0]
	}
	var parsedReplies []exec.Reply
	for _, spec := range replies {
		rp, err := exec.ParseReply(spec)
		if err != nil {
			return fatalf(exitcode.PolicyRejection, "%v", err)
		}
		parsedReplies = append(parsedReplies, rp)
	}
	return runExecCore(execOptions{
		EnvRefs: envs, PassNames: passes, StdinRef: *stdinRef, LoginRef: loginRef, SSHRef: *sshRef,
		FdRefs: fds, FdTemplate: *fdTemplate, FdRaw: *fdRaw,
		AllowArgv: *allowArgv, Pty: *pty, Replies: parsedReplies,
		DryRun:  *dryRun,
		Timeout: time.Duration(*timeoutSecs) * time.Second,
		Argv:    argv,
		Source:  *sourceName,
		Stdout:  os.Stdout, Stderr: os.Stderr, Stdin: os.Stdin,
	})
}

// execOptions is one exec invocation, shared by the CLI command and the
// MCP exec tool (design.md §7.8: `keyref mcp` is semantically identical
// to the CLI and reuses the same implementation layer — one policy, one
// spawn path, one redactor).
type execOptions struct {
	DryRun     bool
	EnvRefs    []string
	PassNames  []string
	StdinRef   string
	LoginRef   string
	SSHRef     string
	FdRefs     []string
	FdTemplate string
	FdRaw      bool
	AllowArgv  bool
	Pty        bool
	Replies    []exec.Reply
	Timeout    time.Duration
	Argv       []string
	// Source selects the credential source; empty means the configured
	// default (local, unless a paired vault predates sources).
	Source string
	// Paths and Spec pin the data directory and the resolved source of
	// a session that selected them once at startup (design §17.5: the
	// MCP server). Both are nil for the CLI, which resolves per
	// invocation; when Spec is set it wins over Source, so a session can
	// never be moved to another vault by a later change to
	// sources.json.
	Paths  *config.Paths
	Spec   *source.Spec
	Stdout io.Writer
	Stderr io.Writer
	Stdin  io.Reader
}

// runExecCore executes one exec end to end: audit wiring, meta
// resolution, policy checks (inside exec.Run), lazy secret resolution —
// standard grants or, for approval items, the per-exec approval flow —
// and the redacted run. Every message goes to opts.Stderr: the CLI
// passes os.Stderr, the MCP exec tool passes the result buffer (issue
// #3), so nothing here writes to the process stderr directly.
func runExecCore(opts execOptions) int {
	p := config.Paths{}
	if opts.Paths != nil {
		p = *opts.Paths
	} else {
		var err error
		if opts.DryRun {
			p, err = config.Locate()
		} else {
			p, err = config.Resolve()
		}
		if err != nil {
			return fatalfTo(opts.Stderr, 1, "%v", err)
		}
	}
	spec := source.Spec{}
	if opts.Spec != nil {
		spec = *opts.Spec
	} else {
		var err error
		spec, err = source.Resolve(p, opts.Source)
		if err != nil {
			return fatalfTo(opts.Stderr, 1, "%v", err)
		}
	}
	if err := spec.CheckOperation("exec"); err != nil {
		return fatalfTo(opts.Stderr, 2, "%v", err)
	}
	if opts.SSHRef != "" {
		if err := spec.CheckOperation("exec --ssh"); err != nil {
			return fatalfTo(opts.Stderr, 2, "%v", err)
		}
	}
	if opts.LoginRef != "" {
		if err := spec.CheckOperation("exec --stdin-login"); err != nil {
			return fatalfTo(opts.Stderr, exitcode.PolicyRejection, "%v", err)
		}
	}
	if len(opts.Replies) > 0 {
		if err := spec.CheckOperation("exec --reply"); err != nil {
			return fatalfTo(opts.Stderr, exitcode.PolicyRejection, "%v", err)
		}
	}
	if opts.AllowArgv {
		if err := spec.CheckOperation("exec --allow-argv"); err != nil {
			return fatalfTo(opts.Stderr, exitcode.PolicyRejection, "%v", err)
		}
	}
	if spec.Kind == source.KindLocal {
		return runLocalExec(p, opts, spec)
	}
	if spec.Kind == source.KindRemote {
		return runRemoteExec(p, opts)
	}
	// The paired vault needs its cache; an unpaired installation gets
	// "not paired", and exec never creates the file on its own (issue
	// #7: only pair and the sync commands write the cache).
	var st *cache.Store
	var err error
	if opts.DryRun {
		st, err = existingStoreReadOnly(p)
	} else {
		st, err = existingStore(p)
	}
	if errors.Is(err, errNotPaired) {
		return fatalfTo(opts.Stderr, 1, "not paired; run keyref pair first")
	}
	if err != nil {
		return fatalfTo(opts.Stderr, 1, "%v", err)
	}
	defer st.Close()
	var id *device.Identity
	if opts.DryRun {
		id, err = loadIdentityReadOnly()
	} else {
		var ks localvault.SecretStore
		ks, err = secretStoreOrError()
		if err == nil {
			id, err = device.LoadOrCreate(ks)
		}
	}
	if err != nil {
		return fatalfTo(opts.Stderr, 1, "%v", err)
	}

	// Audit wiring FIRST so that every rejection below produces an
	// encrypted audit event (design.md §7.7: every attempt is
	// recorded, including rejected ones). The stored directory was
	// signature-verified on ingest; re-verify before extracting owner
	// recipients (defense in depth, design.md §9.1).
	cl := newClient(p, st, id)
	var auditRecips []audit.OwnerRecipient
	var dirDevices []audit.DeviceRecord
	var reporterRaw []byte
	var vaultID string
	var ownerPub []byte
	paired := false
	if vaultRaw, ok, _ := st.GetKV(session.KVVaultID); ok && len(vaultRaw) > 0 {
		if pub, err := syncing.OwnerSignPub(st); err == nil {
			vaultID = string(vaultRaw)
			ownerPub = pub
			reporterRaw, _, _ = st.GetKV(session.KVDeviceID)
			if dirSigned, ok, _ := st.GetKV(pair.KVDirectorySigned); ok && len(dirSigned) > 0 {
				if dirSig, ok2, _ := st.GetKV(pair.KVDirectorySig); ok2 && len(dirSig) > 0 {
					if syncing.VerifyStoredDirectory(st, dirSigned, dirSig) == nil {
						if recips, err := audit.OwnersFromDirectory(dirSigned); err == nil {
							auditRecips = recips
						}
						// The same directory is the only authority for the
						// deciding device's key (protocol v2 B).
						if devices, err := audit.ParseDirectory(dirSigned); err == nil {
							dirDevices = devices
						}
					}
				}
			}
			paired = true
		}
	}
	// refreshDevices re-syncs once and re-reads the owner-signed directory;
	// the approval flow calls it when a decision names a device it has not
	// seen yet (protocol v2 B).
	refreshDevices := func() ([]audit.DeviceRecord, error) {
		if len(vaultID) == 0 || len(ownerPub) == 0 || len(reporterRaw) == 0 {
			return nil, errNotPaired
		}
		if _, err := syncing.Run(st, cl, string(reporterRaw)); err != nil {
			return nil, err
		}
		dirSigned, ok, _ := st.GetKV(pair.KVDirectorySigned)
		if !ok || len(dirSigned) == 0 {
			return nil, errNoDirectory
		}
		dirSig, ok, _ := st.GetKV(pair.KVDirectorySig)
		if !ok || len(dirSig) == 0 {
			return nil, errNoDirectory
		}
		if err := syncing.VerifyStoredDirectory(st, dirSigned, dirSig); err != nil {
			return nil, err
		}
		return audit.ParseDirectory(dirSigned)
	}
	injection := injectionModes(opts)
	appr := &approvalAudit{}
	auditAttempt := func(code int, state string, refs []string) int {
		if !opts.DryRun && paired && len(auditRecips) > 0 {
			o := &exec.Outcome{
				ChildExit:   -1,
				PolicyState: "deny:" + state,
				Refs:        refs,
				Injection:   injection,
				Argv:        opts.Argv,
				AllowArgv:   opts.AllowArgv,
			}
			if envelope := buildAuditEnvelope(o, vaultID, string(reporterRaw), auditRecips); envelope != nil {
				audit.UploadBestEffort(cl, envelope)
			}
		}
		return code
	}

	if !paired {
		return fatalfTo(opts.Stderr, 1, "not paired; run keyref pair first")
	}
	if locked(p) {
		fmt.Fprintln(opts.Stderr, "keyref: session is locked; run keyref unlock")
		return auditAttempt(exitcode.SessionLocked, "locked", nil)
	}

	// Collect every referenced ref.
	var wanted []string
	see := map[string]bool{}
	addRef := func(ref string) {
		if ref != "" && !see[ref] {
			see[ref] = true
			wanted = append(wanted, ref)
		}
	}
	for _, spec := range opts.EnvRefs {
		_, ref, err := splitSpec(spec)
		if err != nil {
			return auditAttempt(fatalfTo(opts.Stderr, exitcode.PolicyRejection, "--env expects NAME=REF"), "env-spec", nil)
		}
		addRef(ref)
	}
	for _, spec := range opts.FdRefs {
		_, ref, err := splitSpec(spec)
		if err != nil {
			return auditAttempt(fatalfTo(opts.Stderr, exitcode.PolicyRejection, "--fd expects N=REF"), "fd-spec", nil)
		}
		addRef(ref)
	}
	addRef(opts.StdinRef)
	addRef(opts.LoginRef)
	for _, rp := range opts.Replies {
		addRef(rp.Ref)
	}
	for _, ref := range placeholdersInArgv(opts.Argv) {
		addRef(ref)
	}

	// Stage 1 — resolve metas only (view grants). Secrets are NOT
	// decrypted yet: exec.Run resolves values lazily after its policy
	// checks pass, so a rejected attempt never touches secret
	// plaintext (design.md §7.3 checks-before-spawn, §12.2).
	// sms:<message_id> refs carry no item meta: they are recorded as
	// message refs and resolved through their own approval round
	// (design v0.8 §14.5).
	refs := map[string]*exec.ResolvedRef{}
	itemIDs := map[string]string{}
	messageIDs := map[string]string{}
	for _, ref := range wanted {
		if strings.HasPrefix(ref, exec.MessageRefPrefix) {
			messageID, ok := exec.ParseMessageRef(ref)
			if !ok {
				return auditAttempt(fatalfTo(opts.Stderr, exitcode.PolicyRejection,
					"malformed sms ref %q (want sms:<32 hex message id>)", ref), "sms-ref", []string{ref})
			}
			refs[ref] = &exec.ResolvedRef{Ref: ref, Message: true}
			messageIDs[ref] = messageID
			continue
		}
		base, _, isField := exec.SplitRefField(ref)
		itemID, m, err := metaByRef(st, id, vaultID, ownerPub, base)
		if err != nil {
			if errors.Is(err, meta.ErrUnknownRef) || errors.Is(err, meta.ErrNoViewGrant) {
				fmt.Fprintf(opts.Stderr, "keyref: unknown ref %q\n", ref)
				return auditAttempt(exitcode.UnknownRef, "unknown-ref", []string{ref})
			}
			return auditAttempt(unwrapOrGeneric(opts.Stderr, err), "unwrap-meta", []string{ref})
		}
		if isField && m.Type != "login" {
			return auditAttempt(fatalfTo(opts.Stderr, exitcode.InjectionInvalid, "login field injection requires a login item"), "login-fields", []string{ref})
		}
		refs[ref] = &exec.ResolvedRef{Ref: ref, Policy: syncExecPolicy(m.Policy), Injectable: m.Injectable}
		itemIDs[ref] = itemID
	}

	// Stage 2 — lazy value resolution used by exec.Run after policy.
	// The CLI needs the approval round when the item's meta says
	// sensitivity = approval OR this device holds no usable use grant
	// (protocol v2 §I): the meta can only tighten that rule, never
	// loosen it. What the approval delivers follows the row — an item
	// with no secret_ciphertext receives the secret value itself, any
	// other item a one-time item key.
	deviceID, _, _ := st.GetKV(session.KVDeviceID)
	cwd, _ := os.Getwd()
	var resolvedCmd *exec.ResolvedCommand
	resolveValue := func(ref string) (*secret.Plaintext, int, string) {
		if rr, ok := refs[ref]; ok && rr.Message {
			return resolveMessageViaApproval(vaultID, string(deviceID), id, cl, auditRecips, dirDevices, refreshDevices,
				opts, cwd, resolvedCmd, rr, messageIDs[ref], appr)
		}
		granted, err := hasUsableUseGrant(st, itemIDs[ref])
		if err != nil {
			fmt.Fprintln(opts.Stderr, "keyref:", err)
			return nil, 1, "internal"
		}
		if refs[ref].Policy.Sensitivity == "approval" || !granted {
			return resolveViaApproval(st, vaultID, string(deviceID), id, cl, auditRecips, dirDevices, refreshDevices,
				opts, cwd, resolvedCmd, refs[ref], itemIDs[ref], appr)
		}
		_, _, isField := exec.SplitRefField(ref)
		return resolveValueFor(opts.Stderr, st, id, vaultID, ownerPub, refs[ref], itemIDs[ref], ref == opts.LoginRef || isField)
	}

	req := &exec.Request{
		DryRun:       opts.DryRun,
		EnvRefs:      opts.EnvRefs,
		PassNames:    opts.PassNames,
		StdinRef:     opts.StdinRef,
		LoginRef:     opts.LoginRef,
		FdRefs:       opts.FdRefs,
		FdTemplate:   opts.FdTemplate,
		FdRaw:        opts.FdRaw,
		AllowArgv:    opts.AllowArgv,
		Pty:          opts.Pty,
		Stdin:        opts.Stdin,
		Replies:      opts.Replies,
		Argv:         opts.Argv,
		Refs:         refs,
		ResolveValue: resolveValue,
		OnPolicyPassed: func(rc *exec.ResolvedCommand) {
			resolvedCmd = rc
		},
		ParentEnv: os.Environ(),
		Stdout:    opts.Stdout,
		Stderr:    opts.Stderr,
		OnOutcome: func(o *exec.Outcome) {
			if opts.DryRun || !paired || len(auditRecips) == 0 {
				return
			}
			o.ApprovalResult = approvalResultOf(o.PolicyState, appr.used)
			o.DecisionDeviceID = appr.decisionDeviceID
			if envelope := buildAuditEnvelope(o, vaultID, string(reporterRaw), auditRecips); envelope != nil {
				audit.UploadBestEffort(cl, envelope)
			}
		},
	}
	return exec.Run(req)
}

// approvalAudit collects the two approval facts one exec's audit event
// needs (design §7.7, v0.8 §14.5): whether an approval round ran, and
// which device signed the decision — the owner or the delegated decider
// (protocol §6.22 decision_device_id). Both stay empty/true-independent
// for runs that never reached the approval flow.
type approvalAudit struct {
	used             bool
	decisionDeviceID string
}

// approvalResultOf maps the outcome into the audit event's approval
// field (design.md §7.7). A redaction failure happens after the child
// started, so any approval needed to reach it was already granted.
func approvalResultOf(policyState string, approvalUsed bool) string {
	switch {
	case strings.HasPrefix(policyState, "deny:approval-"):
		return strings.TrimPrefix(policyState, "deny:approval-")
	case approvalUsed && (policyState == "allow" || policyState == "deny:redaction"):
		return "approved"
	default:
		return ""
	}
}

// approvalBaseOptions assembles the fields every approval round shares —
// identity, transport and the execution context the approver judges
// (review 2026-11): the working directory, the resolved executable and
// its program chain, the ambient variables forwarded with --pass, the
// --env names and the fd targets. The caller adds the subject-specific
// ItemID / MessageID / Hosts. Names and paths only, never a secret.
func approvalBaseOptions(vaultID, deviceID string, id *device.Identity, cl *client.Client,
	auditRecips []audit.OwnerRecipient, dirDevices []audit.DeviceRecord,
	refreshDevices func() ([]audit.DeviceRecord, error),
	opts execOptions, cwd string, resolved *exec.ResolvedCommand,
	ref string, replySpecs []string) *approval.Options {
	o := &approval.Options{
		VaultID: vaultID, DeviceID: deviceID, Identity: id, Owners: auditRecips,
		Ref: ref, Argv: opts.Argv, Refs: refsOf(opts),
		Injection: injectionModes(opts), Reply: replySpecs,
		Timeout: opts.Timeout, Client: cl, Stderr: opts.Stderr,
		Devices: dirDevices, RefreshDevices: refreshDevices,
		CWD:        cwd,
		PassNames:  append([]string(nil), opts.PassNames...),
		FDTemplate: opts.FdTemplate,
	}
	if resolved != nil {
		o.Executable = resolved.First
		o.ExecutableReal = resolved.Path
		o.ExecutableLayers = append([]string(nil), resolved.Layers...)
	}
	for _, spec := range opts.EnvRefs {
		if name, _, err := splitSpec(spec); err == nil {
			o.EnvNames = append(o.EnvNames, name)
		}
	}
	for _, spec := range opts.FdRefs {
		if name, _, err := splitSpec(spec); err == nil {
			if n, convErr := strconv.Atoi(name); convErr == nil {
				o.FDTargets = append(o.FDTargets, n)
			}
		}
	}
	return o
}

// resolveViaApproval runs the §8.3 approval round for one ref and
// produces the guarded secret value. It runs when the item's meta says
// sensitivity = approval, or when this device holds no usable use grant
// (protocol v2 §I). The decision payload follows the row, not the meta:
// an item with no cached secret_ciphertext (local-only) receives the
// secret VALUE itself, which goes straight to the injection path; any
// other item receives a one-time item key that decrypts its cached
// secret ciphertext (protocol §6.21). Key and value are destroyed after
// the single exec — neither reaches the keyring or the cache
// (design.md §15).
func resolveViaApproval(st *cache.Store, vaultID, deviceID string, id *device.Identity, cl *client.Client,
	auditRecips []audit.OwnerRecipient, dirDevices []audit.DeviceRecord,
	refreshDevices func() ([]audit.DeviceRecord, error),
	opts execOptions, cwd string, resolved *exec.ResolvedCommand,
	rr *exec.ResolvedRef, itemID string, appr *approvalAudit) (*secret.Plaintext, int, string) {
	appr.used = true
	it, ok, err := st.GetItem(itemID)
	if err != nil || !ok {
		fmt.Fprintln(opts.Stderr, "keyref: item missing from cache; run keyref sync")
		return nil, 1, "internal"
	}
	var replySpecs []string
	for _, rp := range opts.Replies {
		replySpecs = append(replySpecs, rp.Pattern+"="+rp.Ref)
	}
	// Local item: the unwrap result IS the secret value (guarded); it is
	// used once and wiped by exec.Run (design §6.6: 解开即用、即清).
	_, _, isField := exec.SplitRefField(rr.Ref)
	if len(it.SecretCiphertext) == 0 {
		if rr.Ref == opts.LoginRef || isField {
			if isField {
				fmt.Fprintln(opts.Stderr, "keyref: login field injection requires a synchronized item")
			} else {
				fmt.Fprintln(opts.Stderr, "keyref: --stdin-login requires a synchronized item")
			}
			return nil, exitcode.InjectionInvalid, "login-not-synced"
		}
		base := approvalBaseOptions(vaultID, deviceID, id, cl, auditRecips, dirDevices, refreshDevices,
			opts, cwd, resolved, rr.Ref, replySpecs)
		base.ItemID = itemID
		base.Hosts = rr.Policy.AllowedHosts
		value, code, state := approval.RequestSecret(base, &appr.decisionDeviceID)
		if value == nil {
			return nil, code, state
		}
		return value, 0, ""
	}
	displayRef := rr.Ref
	if rr.Ref == opts.LoginRef {
		displayRef = "the login item"
	}
	base := approvalBaseOptions(vaultID, deviceID, id, cl, auditRecips, dirDevices, refreshDevices,
		opts, cwd, resolved, displayRef, replySpecs)
	base.ItemID = itemID
	base.Hosts = rr.Policy.AllowedHosts
	key, code, state := approval.RequestItemKey(base, &appr.decisionDeviceID)
	if key == nil {
		return nil, code, state
	}
	defer key.Destroy()
	return decryptExecValue(opts.Stderr, key, it.SecretCiphertext, vaultID, itemID, rr, rr.Ref == opts.LoginRef || isField)
}

// resolveMessageViaApproval runs the §14.5 consumption round for one
// sms:<message_id> ref. The decision delivers the message PLAINTEXT JSON
// (the message key never leaves the owner/decider domain), so the only
// thing this function keeps is its `body`: the code the agent needs, and
// the only value that enters the injection and redaction set. The JSON
// buffer is destroyed immediately; nothing reaches the keyring or the
// cache (design §16).
func resolveMessageViaApproval(vaultID, deviceID string, id *device.Identity, cl *client.Client,
	auditRecips []audit.OwnerRecipient, dirDevices []audit.DeviceRecord,
	refreshDevices func() ([]audit.DeviceRecord, error),
	opts execOptions, cwd string, resolved *exec.ResolvedCommand, rr *exec.ResolvedRef,
	messageID string, appr *approvalAudit) (*secret.Plaintext, int, string) {
	appr.used = true
	base := approvalBaseOptions(vaultID, deviceID, id, cl, auditRecips, dirDevices, refreshDevices,
		opts, cwd, resolved, rr.Ref, nil)
	base.MessageID = messageID
	value, code, state := approval.RequestMessage(base, &appr.decisionDeviceID)
	if value == nil {
		return nil, code, state
	}
	defer value.Destroy()
	body, err := messageBody(value.Bytes())
	if err != nil {
		fmt.Fprintln(opts.Stderr, "keyref: message payload is malformed")
		return nil, exitcode.UnwrapFailed, "sms-payload"
	}
	return body, 0, ""
}

// messageBody pulls the `body` field out of the §3.9 message plaintext
// JSON ({"v","sender","body","sim","received_at"}).
func messageBody(raw []byte) (*secret.Plaintext, error) {
	var m struct {
		V    int    `json:"v"`
		Body string `json:"body"`
	}
	if err := json.Unmarshal(raw, &m); err != nil {
		return nil, err
	}
	if m.V != 1 || m.Body == "" {
		return nil, errors.New("message payload has no usable body")
	}
	return secret.NewPlaintextFromBytes([]byte(m.Body))
}

// refsOf lists every ref of an exec for the approval request transcript.
func refsOf(opts execOptions) []string {
	var out []string
	see := map[string]bool{}
	add := func(ref string) {
		if ref != "" && !see[ref] {
			see[ref] = true
			out = append(out, ref)
		}
	}
	for _, spec := range opts.EnvRefs {
		if _, ref, err := splitSpec(spec); err == nil {
			add(ref)
		}
	}
	for _, spec := range opts.FdRefs {
		if _, ref, err := splitSpec(spec); err == nil {
			add(ref)
		}
	}
	add(opts.StdinRef)
	add(opts.LoginRef)
	for _, rp := range opts.Replies {
		add(rp.Ref)
	}
	for _, ref := range placeholdersInArgv(opts.Argv) {
		add(ref)
	}
	sort.Strings(out)
	return out
}

// injectionModes lists the injection modes requested by the options
// (audit plaintext field and approval transcript field, design.md §7.7).
func injectionModes(opts execOptions) []string {
	modes := map[string]bool{}
	if len(opts.EnvRefs) > 0 {
		modes["env"] = true
	}
	if len(opts.FdRefs) > 0 {
		modes["fd"] = true
	}
	if opts.StdinRef != "" {
		modes["stdin"] = true
	}
	if opts.LoginRef != "" {
		modes["stdin-login"] = true
	}
	if opts.Pty {
		modes["pty"] = true
	}
	if len(opts.Replies) > 0 {
		modes["reply"] = true
	}
	if exec.HasArgvPlaceholder(opts.Argv) {
		modes["argv"] = true
	}
	out := make([]string, 0, len(modes))
	for m := range modes {
		out = append(out, m)
	}
	sort.Strings(out)
	return out
}

// decryptExecValue projects the authorized item into its requested fields.
func decryptExecValue(stderr io.Writer, key *secret.Key, blob []byte, vaultID, itemID string, rr *exec.ResolvedRef, login bool) (*secret.Plaintext, int, string) {
	var value *secret.Plaintext
	var err error
	if login {
		rr.Username, value, err = itemcrypt.DecryptLoginFields(key, blob, vaultID, itemID)
		if errors.Is(err, secret.ErrFieldNotFound) || errors.Is(err, secret.ErrNotAString) {
			if _, _, isField := exec.SplitRefField(rr.Ref); isField {
				fmt.Fprintln(stderr, "keyref: login field injection requires string username and value fields")
			} else {
				fmt.Fprintln(stderr, "keyref: --stdin-login requires string username and value fields")
			}
			return nil, exitcode.InjectionInvalid, "login-fields"
		}
	} else {
		value, err = itemcrypt.DecryptSecretValue(key, blob, vaultID, itemID)
	}
	if err == nil && login {
		_, field, _ := exec.SplitRefField(rr.Ref)
		if field == "username" {
			rr.Username, value = value, rr.Username
		}
	}
	if err != nil {
		fmt.Fprintf(stderr, "keyref: cannot decrypt secret for %s\n", rr.Ref)
		return nil, exitcode.UnwrapFailed, "unwrap-failed"
	}
	return value, 0, ""
}

// hasUsableUseGrant reports whether a long-lived use grant can serve the
// item right now (protocol v2 §I): without one the CLI takes the
// approval round even for a sensitivity = standard item. Presence and
// expiry decide the route; a grant that fails to unwrap stays an unwrap
// error (exit 16), never a silent fallback.
func hasUsableUseGrant(st *cache.Store, itemID string) (bool, error) {
	grants, err := st.Grants()
	if err != nil {
		return false, err
	}
	now := time.Now().UnixMilli()
	for _, g := range grants {
		if g.ItemID != itemID || g.Kind != "use" || len(g.WrappedKey) == 0 {
			continue
		}
		if g.ExpiresAt > 0 && now > g.ExpiresAt {
			continue
		}
		return true, nil
	}
	return false, nil
}

// resolveValueFor decrypts the guarded secret value of one ref using
// its live use grant. It runs only when the item is not an approval item
// and a usable grant exists (v2 I). Exit codes follow §7.6: 16 unwrap
// failure. Messages go to stderr, the exec caller's writer (issue #3).
func resolveValueFor(stderr io.Writer, st *cache.Store, id *device.Identity, vaultID string, ownerPub []byte, rr *exec.ResolvedRef, itemID string, login bool) (*secret.Plaintext, int, string) {
	ref := rr.Ref
	grants, err := st.Grants()
	if err != nil {
		fmt.Fprintln(stderr, "keyref:", err)
		return nil, 1, "internal"
	}
	for _, g := range grants {
		if g.ItemID != itemID || g.Kind != "use" || len(g.WrappedKey) == 0 {
			continue
		}
		if g.ExpiresAt > 0 && time.Now().UnixMilli() > g.ExpiresAt {
			continue // honest CLI stops using expired grants (design §8.4)
		}
		key, err := itemcrypt.UnwrapGrantKey(vaultID, &g, id.HPKEPrivate, ownerPub)
		if err != nil {
			if errors.Is(err, itemcrypt.ErrBadGrantSignature) {
				fmt.Fprintln(stderr, "keyref:", err)
				return nil, exitcode.UnwrapFailed, "unwrap-failed"
			}
			fmt.Fprintf(stderr, "keyref: cannot unwrap item key for %s (grant stale or ciphertext damaged)\n", ref)
			return nil, exitcode.UnwrapFailed, "unwrap-failed"
		}
		it, ok, err := st.GetItem(itemID)
		if err != nil || !ok {
			key.Destroy()
			fmt.Fprintln(stderr, "keyref: item missing from cache; run keyref sync")
			return nil, 1, "internal"
		}
		defer key.Destroy()
		return decryptExecValue(stderr, key, it.SecretCiphertext, vaultID, itemID, rr, login)
	}
	fmt.Fprintf(stderr, "keyref: no usable item key for %s (the use grant expired or was revoked)\n", ref)
	return nil, exitcode.UnwrapFailed, "no-item-key"
}

// syncExecPolicy maps the paired vault's metadata and leaves access to
// the device grant and approval flow before decryption.
func syncExecPolicy(p itemcrypt.MetaPolicy) exec.Policy {
	return exec.Policy{
		Sensitivity:   p.Sensitivity,
		AllowedHosts:  p.AllowedHosts,
		AllowArgv:     p.AllowArgv,
		CommandChecks: exec.SkipCommandNameChecks,
	}
}

// metaByRef finds the cached item whose decrypted meta carries ref. One
// undecryptable item must not hide every other ref (review 2026-11): its
// error is remembered and only surfaces when no item matches.
func metaByRef(st *cache.Store, id *device.Identity, vaultID string, ownerPub []byte, ref string) (string, *itemcrypt.Meta, error) {
	ids, err := st.ItemIDs()
	if err != nil {
		return "", nil, err
	}
	var firstErr error
	for _, itemID := range ids {
		m, err := decryptMetaFor(st, id, vaultID, ownerPub, itemID)
		if err != nil {
			if errors.Is(err, meta.ErrNoViewGrant) {
				continue
			}
			if firstErr == nil {
				firstErr = err
			}
			continue
		}
		if m.Ref == ref {
			return itemID, m, nil
		}
	}
	if firstErr != nil {
		return "", nil, firstErr
	}
	return "", nil, meta.ErrUnknownRef
}

// decryptMetaFor decrypts one item's meta (guarded key, wiped after). A
// failed grant is tried-no-more but does not stop the item: another view
// grant may still unwrap.
func decryptMetaFor(st *cache.Store, id *device.Identity, vaultID string, ownerPub []byte, itemID string) (*itemcrypt.Meta, error) {
	grants, err := st.Grants()
	if err != nil {
		return nil, err
	}
	var firstErr error
	for _, g := range grants {
		if g.ItemID != itemID || g.Kind != "view" || len(g.WrappedKey) == 0 {
			continue
		}
		key, err := itemcrypt.UnwrapGrantKey(vaultID, &g, id.HPKEPrivate, ownerPub)
		if err != nil {
			if firstErr == nil {
				firstErr = err
			}
			continue
		}
		it, ok, err := st.GetItem(itemID)
		if err != nil || !ok {
			key.Destroy()
			if err != nil && firstErr == nil {
				firstErr = err
			}
			continue
		}
		m, err := itemcrypt.DecryptMeta(key, it.MetaCiphertext, vaultID, itemID)
		key.Destroy()
		if err != nil {
			if firstErr == nil {
				firstErr = err
			}
			continue
		}
		return m, nil
	}
	if firstErr != nil {
		return nil, firstErr
	}
	return nil, meta.ErrNoViewGrant
}

func placeholdersInArgv(argv []string) []string {
	var out []string
	seen := map[string]bool{}
	_, _ = exec.ReplaceArgvPlaceholders(argv, func(ref string) ([]byte, error) {
		if !seen[ref] {
			seen[ref] = true
			out = append(out, ref)
		}
		return nil, nil
	})
	sort.Strings(out)
	return out
}

func buildAuditEnvelope(o *exec.Outcome, vaultID, reporterDeviceID string, recips []audit.OwnerRecipient) []byte {
	if len(recips) == 0 {
		return nil
	}
	evt := audit.Event{
		Time:             time.Now().UnixMilli(),
		DeviceID:         reporterDeviceID,
		Refs:             o.Refs,
		Injection:        o.Injection,
		Argv:             o.Argv,
		AllowArgv:        o.AllowArgv,
		PolicyResult:     o.PolicyState,
		ApprovalResult:   o.ApprovalResult,
		DecisionDeviceID: o.DecisionDeviceID,
		ChildExit:        o.ChildExit,
		Redactions:       o.Redactions,
	}
	evtJSON, err := json.Marshal(evt)
	if err != nil {
		return nil
	}
	envelope, err := audit.SealEnvelope(evtJSON, vaultID, reporterDeviceID, recips)
	if err != nil {
		return nil
	}
	return envelope
}

func splitSpec(spec string) (string, string, error) {
	i := strings.IndexByte(spec, '=')
	if i <= 0 {
		return "", "", errors.New("spec expects NAME=REF")
	}
	return spec[:i], spec[i+1:], nil
}

// multiFlag collects repeatable string flags.
type multiFlag []string

func (m *multiFlag) String() string { return strings.Join(*m, ",") }
func (m *multiFlag) Set(v string) error {
	*m = append(*m, v)
	return nil
}

// ---- decider (design v0.8 §14.8) ----

// cmdDecider runs the auto-approval delegate. It deliberately refuses to
// start without a review API: the design makes the review mandatory and
// forbids a "nothing could check, so approve" branch.
func cmdDecider(args []string) int {
	doc := commandHelp{
		args:     "run --review-api <url> [--once] [--interval 3s]",
		summary:  "Review SMS approval requests within the owner's delegation policy. A review API is required.",
		groups:   []flagGroup{{"Review", []string{"review-api URL", "once", "interval DURATION"}}},
		examples: []string{"keyref decider run --review-api https://review.example.com --once"},
	}
	if len(args) == 0 {
		return usageError("decider", "missing command")
	}
	if args[0] == "-h" || args[0] == "--help" {
		fs := flag.NewFlagSet("decider", flag.ContinueOnError)
		fs.String("review-api", "", "decision API URL (mandatory)")
		fs.Bool("once", false, "run one poll cycle and exit")
		fs.Duration("interval", 3*time.Second, "poll interval (>= 2s, the server's polling floor)")
		if handleHelp(fs, doc, args[:1]) {
			return 0
		}
	}
	if args[0] != "run" {
		if strings.HasPrefix(args[0], "-") {
			return usageError("decider", "unknown flag: %s", args[0])
		}
		return usageError("decider", "unknown command %q", args[0])
	}
	fs := flag.NewFlagSet("decider run", flag.ContinueOnError)
	reviewAPI := fs.String("review-api", "", "decision API URL (mandatory)")
	once := fs.Bool("once", false, "run one poll cycle and exit")
	interval := fs.Duration("interval", 3*time.Second, "poll interval (>= 2s, the server's polling floor)")
	runDoc := commandHelp{
		args:     "--review-api <url> [--once] [--interval 3s]",
		summary:  doc.summary,
		groups:   doc.groups,
		examples: doc.examples,
	}
	if handleHelp(fs, runDoc, args[1:]) {
		return 0
	}
	rest, err := parseArgs(fs, args[1:])
	if err != nil {
		return parseError("decider run", err)
	}
	if len(rest) != 0 {
		return usageError("decider run", "unexpected argument %q", rest[0])
	}
	if *reviewAPI == "" {
		return usageError("decider run", "--review-api is required: the review gate cannot be disabled (design §14.8)")
	}
	if *interval < 2*time.Second {
		*interval = 2 * time.Second
	}

	st := mustStore()
	id := mustIdentity()
	p := mustPaths()
	vaultRaw, ok, _ := st.GetKV(session.KVVaultID)
	if !ok || len(vaultRaw) == 0 {
		return fatalf(1, "not paired; run keyref pair --kind decider first")
	}
	ownerPub, err := syncing.OwnerSignPub(st)
	if err != nil {
		return fatalf(1, "owner signing key unavailable: %v", err)
	}
	cl := newClient(p, st, id)
	mgr := session.New(st, cl, id)
	deviceID, err := mgr.DeviceID()
	if err != nil {
		return fatalf(1, "not paired; run keyref pair --kind decider first")
	}

	d, err := decider.New(decider.Config{
		VaultID:            string(vaultRaw),
		DeviceID:           deviceID,
		Identity:           id,
		Client:             cl,
		OwnerSignPublicKey: ownerPub,
		Reviewer:           &decider.HTTPReviewer{URL: *reviewAPI},
		Logger:             log.New(os.Stderr, "", log.LstdFlags),
		// The signed directory authenticates the CLI behind each request
		// (protocol v2 A); re-read every cycle so a revocation lands.
		Devices: func() ([]audit.DeviceRecord, error) {
			dirSigned, ok, _ := st.GetKV(pair.KVDirectorySigned)
			if !ok || len(dirSigned) == 0 {
				return nil, errNoDirectory
			}
			dirSig, ok, _ := st.GetKV(pair.KVDirectorySig)
			if !ok || len(dirSig) == 0 {
				return nil, errNoDirectory
			}
			if err := syncing.VerifyStoredDirectory(st, dirSigned, dirSig); err != nil {
				return nil, err
			}
			return audit.ParseDirectory(dirSigned)
		},
	})
	if err != nil {
		return fatalf(1, "%v", err)
	}

	runOnce := func() {
		n, err := d.RunOnce(context.Background())
		if err != nil {
			fmt.Fprintf(os.Stderr, "keyref: decider: %v\n", err)
			return
		}
		if n > 0 {
			fmt.Fprintf(os.Stderr, "keyref: decider: auto-approved %d\n", n)
		}
	}
	if *once {
		runOnce()
		return 0
	}

	fmt.Fprintf(os.Stderr, "keyref: decider running (review API %s, interval %s)\n", *reviewAPI, *interval)
	ticker := time.NewTicker(*interval)
	defer ticker.Stop()
	for range ticker.C {
		runOnce()
	}
	return 0
}

// Errors used by the approval directory refresh (protocol v2 B).
var (
	errNotPaired   = errorString("keyref: not paired")
	errNoDirectory = errorString("keyref: signed directory unavailable; run keyref sync")
)

type errorString string

func (e errorString) Error() string { return string(e) }
