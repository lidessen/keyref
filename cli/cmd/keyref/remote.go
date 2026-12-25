package main

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	osexec "os/exec"
	"os/signal"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"time"

	"github.com/lidessen/keyref/cli/internal/config"
	"github.com/lidessen/keyref/cli/internal/keyring"
	"github.com/lidessen/keyref/cli/internal/meta"
	"github.com/lidessen/keyref/cli/internal/source"
	"github.com/lidessen/keyref/lib/exec"
	"github.com/lidessen/keyref/lib/exitcode"
	"github.com/lidessen/keyref/lib/local"
	"github.com/lidessen/keyref/lib/secret"
	"github.com/lidessen/keyref/proto/crypto"
	"github.com/lidessen/keyref/proto/remote"
)

const remoteKeyringService = "keyref-remote"

type remoteClient struct {
	origin  string
	http    *http.Client
	session remote.Session
}

type remoteError struct {
	status int
	code   string
}

func (e *remoteError) Error() string { return fmt.Sprintf("remote server returned HTTP %d", e.status) }

func (c *remoteClient) request(ctx context.Context, method, path string, in, out any) error {
	var body io.Reader
	if in != nil {
		data, err := json.Marshal(in)
		if err != nil {
			return errors.New("could not encode request")
		}
		defer clear(data)
		body = bytes.NewReader(data)
	}
	req, err := http.NewRequestWithContext(ctx, method, c.origin+remote.Path+path, body)
	if err != nil {
		return errors.New("invalid remote request")
	}
	if in != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if c.session.Token != "" {
		req.Header.Set("Authorization", "Bearer "+c.session.Token)
	}
	res, err := c.http.Do(req)
	if err != nil {
		return errors.New("could not reach remote server")
	}
	defer res.Body.Close()
	rd := json.NewDecoder(io.LimitReader(res.Body, remote.MaxBody))
	if res.StatusCode < 200 || res.StatusCode >= 300 {
		var errorBody struct {
			Error string `json:"error"`
		}
		_ = rd.Decode(&errorBody)
		return &remoteError{res.StatusCode, errorBody.Error}
	}
	if out != nil && rd.Decode(out) != nil {
		return errors.New("invalid remote response")
	}
	return nil
}

func newRemoteClient(p config.Paths) (*remoteClient, error) {
	return remoteClientForOrigin(config.Origin(p))
}

func remoteClientForOrigin(origin string) (*remoteClient, error) {
	normalized, err := normalizeRemoteOrigin(origin)
	if err != nil {
		return nil, err
	}
	return &remoteClient{origin: normalized, http: &http.Client{
		Timeout: 15 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}}, nil
}

func normalizeRemoteOrigin(origin string) (string, error) {
	u, err := url.Parse(origin)
	if err != nil || u.Hostname() == "" || u.User != nil || (u.Path != "" && u.Path != "/") || u.RawQuery != "" || u.ForceQuery || u.Fragment != "" ||
		(u.Scheme != "https" && !(u.Scheme == "http" && (u.Hostname() == "localhost" || u.Hostname() == "127.0.0.1"))) {
		return "", errors.New("configure an HTTPS server origin with keyref server set")
	}
	return u.Scheme + "://" + strings.ToLower(u.Host), nil
}

func (c *remoteClient) keyringSlot(p config.Paths) string {
	return c.origin + "|" + filepath.Clean(p.Dir)
}

func (c *remoteClient) loadSession(p config.Paths, ks keyring.SecretStore) error {
	state, err := ks.Get(remoteKeyringService, c.keyringSlot(p))
	if err != nil {
		return err
	}
	rawState := []byte(state)
	defer clear(rawState)
	c.session, err = decodeRemoteSession(rawState)
	return err
}

var errRemoteSession = errors.New("remote login state is invalid; sign in with keyref remote login")

func decodeRemoteSession(raw []byte) (remote.Session, error) {
	var session remote.Session
	if err := json.Unmarshal(raw, &session); err != nil || !validRemoteSession(session) {
		clear(session.VaultKey)
		return remote.Session{}, errRemoteSession
	}
	return session, nil
}

func remoteSessionError(err error) int {
	return remoteSessionErrorTo(os.Stderr, err)
}

func remoteSessionErrorTo(w io.Writer, err error) int {
	switch {
	case errors.Is(err, keyring.ErrNotFound):
		return fatalfTo(w, exitcode.SessionLocked, "sign in with keyref remote login")
	case errors.Is(err, errRemoteSession):
		return fatalfTo(w, exitcode.SessionLocked, "%v", err)
	default:
		return fatalfTo(w, 1, "could not access remote login in keyring")
	}
}

func remoteRootHelp() commandHelp {
	return commandHelp{
		args:     "<login|logout|status|list|get|set|delete|exec>",
		summary:  "Use a GitHub-authenticated account vault.",
		examples: []string{"keyref remote login", "keyref remote list"},
	}
}

func cmdRemote(args []string) int {
	if len(args) == 0 {
		return usageError("remote", "missing command")
	}
	if args[0] == "-h" || args[0] == "--help" {
		fs := flag.NewFlagSet("remote", flag.ContinueOnError)
		handleHelp(fs, remoteRootHelp(), args[:1])
		return 0
	}
	cmd, rest := args[0], args[1:]
	if strings.HasPrefix(cmd, "-") {
		return usageError("remote", "unknown flag: %s", cmd)
	}
	if cmd == "login" {
		return cmdRemoteLogin(rest)
	}
	fs := flag.NewFlagSet("remote "+cmd, flag.ContinueOnError)
	var doc commandHelp
	var reveal, raw, jsonOut bool
	var envs multiFlag
	switch cmd {
	case "status":
		doc = commandHelp{summary: "Report remote vault session status.", examples: []string{"keyref remote status"}}
	case "logout":
		fs.BoolVar(&jsonOut, "json", false, "output compact JSON")
		doc = commandHelp{
			args:     "[--json]",
			summary:  "End the remote vault session.",
			groups:   []flagGroup{{"Output", []string{"json"}}},
			examples: []string{"keyref remote logout", "keyref remote logout --json"},
		}
	case "list":
		doc = commandHelp{summary: "List remote refs and masks.", examples: []string{"keyref remote list"}}
	case "delete":
		doc = commandHelp{args: "REF", summary: "Delete a remote vault entry.", examples: []string{"keyref remote delete old-token"}}
	case "get":
		fs.BoolVar(&reveal, "reveal", false, "write raw bytes after terminal confirmation")
		doc = commandHelp{
			args: "REF [--reveal]", summary: "Show masked metadata for a remote vault entry.",
			groups: []flagGroup{{"Output", []string{"reveal"}}}, examples: []string{"keyref remote get github-token"},
		}
	case "set":
		fs.BoolVar(&raw, "raw", false, "keep input bytes unchanged")
		doc = commandHelp{
			args: "[--raw] REF", summary: "Store a single secret from stdin in the remote vault.",
			groups: []flagGroup{{"Input", []string{"raw"}}}, examples: []string{"keyref remote set github-token < token-file"},
		}
	case "exec":
		fs.Var(&envs, "env", "inject a remote secret as an environment variable (repeatable)")
		doc = commandHelp{
			args: "--env NAME=REF -- COMMAND", summary: "Inject remote credentials after confirmation on the controlling terminal.",
			groups:   []flagGroup{{"Injection", []string{"env NAME=REF"}}},
			examples: []string{"keyref remote exec --env GH_TOKEN=github-token -- gh api user --jq .login"},
		}
	default:
		return usageError("remote", "unknown command %q", cmd)
	}
	if handleHelp(fs, doc, rest) {
		return 0
	}
	var positionals, argv []string
	switch cmd {
	case "status", "logout", "list":
		pos, err := parseArgs(fs, rest)
		if err != nil {
			return parseError("remote "+cmd, err)
		}
		if len(pos) != 0 {
			return usageError("remote "+cmd, "unexpected argument %q", pos[0])
		}
	case "get", "set", "delete":
		pos, err := parseArgs(fs, rest)
		if err != nil {
			return parseError("remote "+cmd, err)
		}
		if len(pos) == 0 {
			return usageError("remote "+cmd, "missing required argument REF")
		}
		if len(pos) > 1 {
			return usageError("remote "+cmd, "unexpected argument %q", pos[1])
		}
		if !local.ValidRef(pos[0]) {
			return usageError("remote "+cmd, "invalid ref %q", pos[0])
		}
		positionals = pos
	case "exec":
		if err := fs.Parse(rest); err != nil {
			return parseError("remote exec", err)
		}
		argv = fs.Args()
		if len(envs) == 0 {
			return usageError("remote exec", "requires at least one --env NAME=REF")
		}
		if len(argv) == 0 {
			return usageError("remote exec", "missing command after --")
		}
	}
	if cmd == "status" {
		p, err := config.Locate()
		if err != nil {
			return fatalf(1, "could not resolve keyref configuration")
		}
		return statusSource(p, source.Spec{Name: source.RemoteName, Kind: source.KindRemote})
	}
	readOnly := cmd == "list" || cmd == "get"
	var p config.Paths
	var err error
	if readOnly {
		p, err = config.Locate()
	} else {
		p, err = config.Resolve()
	}
	if err != nil {
		return fatalf(1, "could not resolve keyref configuration")
	}
	c, err := newRemoteClient(p)
	if err != nil {
		return fatalf(2, "%v", err)
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	defer stop()
	var ks keyring.SecretStore
	if readOnly {
		ks, err = secretStoreReadOnlyOrError()
	} else {
		ks, err = secretStoreOrError()
	}
	if err != nil {
		return fatalf(1, "%v", err)
	}
	slot := c.keyringSlot(p)
	if err := c.loadSession(p, ks); err != nil {
		return remoteSessionError(err)
	}
	defer clear(c.session.VaultKey)
	switch cmd {
	case "logout":
		err := c.request(ctx, http.MethodDelete, "session", nil, nil)
		if err != nil && !remoteSessionExpired(err) {
			return remoteFail(err)
		}
		if err := ks.Delete(remoteKeyringService, slot); err != nil && !errors.Is(err, keyring.ErrNotFound) {
			return fatalf(1, "could not clear remote login state")
		}
		return printReceipt(jsonOut, writeReceipt{Action: "logout", Vault: source.RemoteName}, "Logged out of remote")
	case "list":
		metas, err := c.listMetadata(ctx)
		if err != nil {
			return remoteFail(err)
		}
		sort.Slice(metas, func(i, j int) bool { return metas[i].Ref < metas[j].Ref })
		for _, meta := range metas {
			fmt.Printf("%s\t%s\n", meta.Ref, meta.Mask)
		}
		return 0
	case "get":
		return c.get(ctx, positionals[0], true, false, reveal)
	case "delete":
		id := remote.ItemID(c.session.VaultKey, positionals[0])
		if err := c.request(ctx, http.MethodDelete, "items/"+id, nil, nil); err != nil {
			return remoteFail(err)
		}
		return printReceipt(false, writeReceipt{Action: "delete", Vault: source.RemoteName, Ref: positionals[0]}, fmt.Sprintf("Deleted %s/%s", source.RemoteName, positionals[0]))
	case "set":
		if code := c.putFromStdin(ctx, positionals[0], raw, ""); code != 0 {
			return code
		}
		return printReceipt(false, writeReceipt{Action: "set", Vault: source.RemoteName, Ref: positionals[0]}, fmt.Sprintf("Set %s/%s", source.RemoteName, positionals[0]))
	case "exec":
		return c.runExec(ctx, execOptions{
			EnvRefs: envs, Argv: argv, Stdout: os.Stdout, Stderr: os.Stderr,
		})
	}
	return usageError("remote", "unknown command %q", cmd)
}

func cmdRemoteLogin(args []string) int {
	fs := flag.NewFlagSet("remote login", flag.ContinueOnError)
	makeDefault := fs.Bool("default", false, "select remote as the default vault after signing in")
	openBrowser := fs.Bool("open", false, "open the GitHub device verification page")
	force := fs.Bool("force", false, "start a new sign-in even if the current session is active")
	doc := commandHelp{
		args: "[ORIGIN] [flags]", summary: "Sign in to a remote vault with GitHub device authorization.",
		groups:   []flagGroup{{"Sign-in", []string{"default", "open", "force"}}},
		examples: []string{"keyref remote login --open", "keyref remote login https://vault.example.com"},
	}
	if handleHelp(fs, doc, args) {
		return 0
	}
	rest, err := parseArgs(fs, args)
	if err != nil {
		return parseError("remote login", err)
	}
	if len(rest) > 1 {
		return usageError("remote login", "unexpected argument %q", rest[1])
	}
	var origin string
	if len(rest) == 1 {
		origin = rest[0]
		if _, err := normalizeRemoteOrigin(origin); err != nil {
			return usageError("remote login", "%v", err)
		}
	}
	p := mustPaths()
	if origin != "" {
		if err := config.SetOrigin(p, origin); err != nil {
			return fatalf(2, "%v", err)
		}
	}
	c, err := newRemoteClient(p)
	if err != nil {
		return fatalf(2, "%v", err)
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	defer stop()
	ks := secretStore()
	if !*force {
		err := c.loadSession(p, ks)
		switch {
		case err == nil:
			defer clear(c.session.VaultKey)
			info, err := c.sessionInfo(ctx)
			if err == nil {
				setRemoteDefault(p, *makeDefault)
				fmt.Printf("Already signed in to %s (expires %s).\n", c.origin, time.UnixMilli(info.ExpiresAt).UTC().Format(time.RFC3339))
				return 0
			}
			if !remoteSessionExpired(err) {
				return fatalf(1, "%v", err)
			}
		case !errors.Is(err, keyring.ErrNotFound) && !errors.Is(err, errRemoteSession):
			return remoteSessionError(err)
		}
		clear(c.session.VaultKey)
		c.session = remote.Session{}
	}
	if err := c.login(ctx, ks, c.keyringSlot(p), *openBrowser); err != nil {
		return fatalf(1, "%v", err)
	}
	setRemoteDefault(p, *makeDefault)
	fmt.Printf("Signed in to %s.\n", c.origin)
	return 0
}

func setRemoteDefault(p config.Paths, requested bool) {
	if requested {
		if err := source.SetDefault(p, source.RemoteName); err != nil {
			fmt.Fprintf(os.Stderr, "keyref: warning: could not set remote as the default vault: %v\n", err)
		}
	}
}

func (c *remoteClient) sessionInfo(ctx context.Context) (remote.SessionInfo, error) {
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	var info remote.SessionInfo
	err := c.request(ctx, http.MethodGet, "session", nil, &info)
	return info, err
}

func remoteSessionExpired(err error) bool {
	var apiErr *remoteError
	return errors.As(err, &apiErr) && apiErr.status == http.StatusUnauthorized
}

func collectRemoteStatus(p config.Paths) (vaultStatus, int) {
	origin := config.Origin(p)
	res := vaultStatus{
		Vault:  source.RemoteName,
		Kind:   string(source.KindRemote),
		Origin: origin,
	}
	c, err := remoteClientForOrigin(origin)
	if err != nil {
		// Malformed configuration may contain embedded credentials.
		if strings.ContainsAny(origin, "@?#\r\n") {
			origin = "(redacted)"
		}
		return res, fatalf(1, "invalid remote origin: %s", origin)
	}
	ks, ksErr := secretStoreReadOnlyOrError()
	if ksErr != nil {
		res.Session = "not_signed_in"
		return res, 0
	}
	err = c.loadSession(p, ks)
	if err != nil {
		res.Session = "not_signed_in"
		return res, 0
	}
	defer clear(c.session.VaultKey)
	info, err := c.sessionInfo(context.Background())
	switch {
	case err == nil:
		exp := time.UnixMilli(info.ExpiresAt).UTC()
		res.Session = "active"
		res.ExpiresAt = exp.Format(time.RFC3339)
	case remoteSessionExpired(err):
		res.Session = "expired"
	default:
		res.Session = "unreachable"
		res.Error = err.Error()
	}
	return res, 0
}

func statusRemote(p config.Paths) int {
	origin := config.Origin(p)
	if _, err := remoteClientForOrigin(origin); err != nil {
		// Malformed configuration may contain embedded credentials.
		if strings.ContainsAny(origin, "@?#\r\n") {
			origin = "(redacted)"
		}
		fmt.Printf("origin: %s (invalid)\n", origin)
		return 1
	}
	res, code := collectRemoteStatus(p)
	if code != 0 {
		return code
	}
	fmt.Printf("origin: %s\n", res.Origin)
	switch res.Session {
	case "active":
		exp, _ := time.Parse(time.RFC3339, res.ExpiresAt)
		fmt.Printf("session: active (expires %s, %s remaining)\n", res.ExpiresAt, time.Until(exp).Round(time.Second))
	case "expired":
		fmt.Println("session: expired (run keyref remote login)")
	case "unreachable":
		fmt.Printf("session: unreachable (%s)\n", res.Error)
	default:
		fmt.Println("session: not signed in (run keyref remote login)")
	}
	return 0
}

func (c *remoteClient) listMetadata(ctx context.Context) ([]remote.Metadata, error) {
	var items []remote.Item
	if err := c.request(ctx, http.MethodGet, "items", nil, &items); err != nil {
		return nil, err
	}
	metas := make([]remote.Metadata, 0, len(items))
	for _, item := range items {
		meta, err := c.metadata(item)
		if err != nil {
			return nil, err
		}
		metas = append(metas, meta)
	}
	return metas, nil
}

func validRemoteSession(s remote.Session) bool {
	decoded, err := hex.DecodeString(s.Token)
	defer clear(decoded)
	return err == nil && len(decoded) == 32 && len(s.VaultKey) == 32
}

func (c *remoteClient) login(ctx context.Context, ks keyring.SecretStore, slot string, openBrowser bool) error {
	var d remote.Device
	if err := c.request(ctx, http.MethodPost, "login/device", nil, &d); err != nil {
		return err
	}
	if d.VerificationURI != "https://github.com/login/device" || len(d.DeviceCode) < 16 || len(d.DeviceCode) > 256 ||
		len(d.UserCode) > 16 || d.UserCode == "" || strings.IndexFunc(d.UserCode, func(r rune) bool { return !(r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || r == '-') }) >= 0 ||
		d.ExpiresIn < 1 || d.ExpiresIn > 1800 || d.Interval < 1 || d.Interval > 60 {
		return errors.New("invalid GitHub authorization instructions")
	}
	ctx, cancel := context.WithTimeout(ctx, time.Duration(d.ExpiresIn)*time.Second)
	defer cancel()
	if copyRemoteUserCode(ctx, d.UserCode) {
		fmt.Fprintf(os.Stderr, "Open %s and enter code %s (copied to clipboard).\n", d.VerificationURI, d.UserCode)
	} else {
		fmt.Fprintf(os.Stderr, "Open %s and enter code %s.\n", d.VerificationURI, d.UserCode)
	}
	if openBrowser {
		openRemoteVerification(d.VerificationURI)
	}
	interval := time.Duration(d.Interval) * time.Second
	for {
		select {
		case <-ctx.Done():
			return errors.New("GitHub authorization canceled or expired")
		case <-time.After(interval):
		}
		var s remote.Session
		err := c.request(ctx, http.MethodPost, "login/poll", remote.Poll{DeviceCode: d.DeviceCode}, &s)
		if err == nil {
			defer clear(s.VaultKey)
			if !validRemoteSession(s) {
				return errors.New("invalid remote session")
			}
			raw, err := json.Marshal(s)
			if err != nil {
				return err
			}
			defer clear(raw)
			if err := ks.Set(remoteKeyringService, slot, string(raw)); err != nil {
				return errors.New("could not store remote login in keyring")
			}
			return nil
		}
		clear(s.VaultKey)
		var apiErr *remoteError
		if !errors.As(err, &apiErr) {
			return err
		}
		switch {
		case apiErr.status == 409 && apiErr.code == "authorization_pending":
		case apiErr.status == 409 && apiErr.code == "slow_down":
			interval += 5 * time.Second
		case apiErr.status == 429:
			interval += 5 * time.Second
		default:
			return err
		}
	}
}

func copyRemoteUserCode(ctx context.Context, code string) bool {
	if code == "" {
		return false
	}
	var commands [][]string
	switch runtime.GOOS {
	case "darwin":
		commands = [][]string{{"pbcopy"}}
	case "linux":
		commands = [][]string{{"wl-copy"}, {"xclip", "-selection", "clipboard"}, {"xsel", "--clipboard", "--input"}}
	}
	for _, argv := range commands {
		copyCtx, cancel := context.WithTimeout(ctx, time.Second)
		cmd := osexec.CommandContext(copyCtx, argv[0], argv[1:]...)
		cmd.Stdin = strings.NewReader(code)
		err := cmd.Run()
		cancel()
		if err == nil {
			return true
		}
	}
	return false
}

func openRemoteVerification(uri string) {
	var opener string
	switch runtime.GOOS {
	case "darwin":
		opener = "open"
	case "linux":
		opener = "xdg-open"
	default:
		return
	}
	cmd := osexec.Command(opener, uri)
	if cmd.Start() == nil {
		go func() { _ = cmd.Wait() }()
	}
}

func remoteFail(err error) int {
	return remoteFailTo(os.Stderr, err)
}

func remoteFailTo(w io.Writer, err error) int {
	var apiErr *remoteError
	if errors.As(err, &apiErr) {
		switch apiErr.status {
		case 401:
			return fatalfTo(w, exitcode.SessionLocked, "sign in with keyref remote login")
		case 404:
			return fatalfTo(w, exitcode.UnknownRef, "remote entry not found or remote vault unavailable")
		}
	}
	return fatalfTo(w, 1, "%v", err)
}

func (c *remoteClient) metadata(item remote.Item) (remote.Metadata, error) {
	key := remote.CipherKey(c.session.VaultKey)
	defer clear(key)
	var m remote.Metadata
	raw, err := crypto.OpenBlob(key, remote.ItemAAD(item.ID, "meta"), item.Metadata)
	defer clear(raw)
	if err != nil || json.Unmarshal(raw, &m) != nil || !local.ValidRef(m.Ref) ||
		remote.ItemID(c.session.VaultKey, m.Ref) != item.ID {
		return m, errors.New("could not authenticate remote entry")
	}
	return m, nil
}

func (c *remoteClient) item(ctx context.Context, ref string, metaOnly bool) (remote.Item, error) {
	id := remote.ItemID(c.session.VaultKey, ref)
	path := "items/" + id
	if metaOnly {
		path += "?metadata=1"
	}
	var i remote.Item
	err := c.request(ctx, http.MethodGet, path, nil, &i)
	if err == nil && i.ID != id {
		err = errors.New("remote entry did not match request")
	}
	return i, err
}

func runRemoteGet(p config.Paths, ref string, jsonOut, reveal bool) int {
	if !local.ValidRef(ref) {
		return usageError("remote get", "invalid remote ref")
	}
	c, err := loadRemoteSourceReadOnly(p)
	if err != nil {
		return remoteSessionError(err)
	}
	defer clear(c.session.VaultKey)
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	defer stop()
	return c.get(ctx, ref, false, jsonOut, reveal)
}

// rawTab preserves the tab-separated output of keyref remote get.
func (c *remoteClient) get(ctx context.Context, ref string, rawTab, jsonOut, reveal bool) int {
	if reveal {
		if err := confirmReveal(ref); err != nil {
			return fatalf(exitcode.PolicyRejection, "%v", err)
		}
	}
	item, err := c.item(ctx, ref, !reveal)
	if err != nil {
		return remoteFail(err)
	}
	m, err := c.metadata(item)
	if err != nil {
		return remoteFail(err)
	}
	if reveal {
		raw, err := c.openValue(item)
		defer clear(raw)
		if err != nil {
			return fatalf(exitcode.UnwrapFailed, "could not decrypt remote value")
		}
		if _, err := os.Stdout.Write(raw); err != nil {
			return fatalf(1, "could not write remote value: %v", err)
		}
		return 0
	}
	if rawTab {
		fmt.Printf("%s\t%s\n", m.Ref, m.Mask)
		return 0
	}
	e := remoteEntry(m)
	return printEntry(&e, jsonOut)
}

func remoteEntry(m remote.Metadata) meta.Entry {
	return meta.Entry{
		Ref: m.Ref, Name: m.Ref, Type: "secret", Vault: source.RemoteName,
		Masked: m.Mask, Description: m.Description, Sensitivity: "standard", Injectable: true,
	}
}

func (c *remoteClient) openValue(item remote.Item) ([]byte, error) {
	key := remote.CipherKey(c.session.VaultKey)
	defer clear(key)
	return crypto.OpenBlob(key, remote.ItemAAD(item.ID, "value"), item.Value)
}

func (c *remoteClient) putFromStdin(ctx context.Context, ref string, raw bool, description string) int {
	value, err := readLocalSecret(os.Stdin, raw)
	defer clear(value)
	if err != nil || len(value) == 0 || len(value) > remote.MaxSecret {
		return usageError("remote set", "remote secret must be between 1 and 65536 bytes")
	}
	id := remote.ItemID(c.session.VaultKey, ref)
	key := remote.CipherKey(c.session.VaultKey)
	defer clear(key)
	rawMeta, err := json.Marshal(remote.Metadata{Ref: ref, Mask: local.Mask(value), Size: len(value), Description: description})
	if err != nil || len(rawMeta) > remote.MaxMetadata {
		return usageError("remote set", "remote metadata exceeds size limit")
	}
	meta, err := crypto.SealBlob(key, remote.ItemAAD(id, "meta"), rawMeta)
	if err != nil {
		return remoteFail(err)
	}
	sealed, err := crypto.SealBlob(key, remote.ItemAAD(id, "value"), value)
	if err != nil {
		return remoteFail(err)
	}
	if err := c.request(ctx, http.MethodPut, "items/"+id, remote.Item{ID: id, Metadata: meta, Value: sealed}, nil); err != nil {
		return remoteFail(err)
	}
	return 0
}

func runRemoteExec(p config.Paths, opts execOptions) int {
	if opts.LoginRef != "" || len(opts.Replies) > 0 {
		return fatalfTo(opts.Stderr, exitcode.PolicyRejection, "--stdin-login and --reply are unsupported by the remote source")
	}
	var c *remoteClient
	var err error
	if opts.DryRun {
		c, err = loadRemoteSourceReadOnly(p)
	} else {
		c, err = loadRemoteSource(p)
	}
	if err != nil {
		return remoteSessionErrorTo(opts.Stderr, err)
	}
	defer clear(c.session.VaultKey)
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	defer stop()
	return c.runExec(ctx, opts)
}

func (c *remoteClient) runExec(ctx context.Context, opts execOptions) int {
	req := exec.Request{
		DryRun: opts.DryRun, EnvRefs: opts.EnvRefs, PassNames: opts.PassNames,
		StdinRef: opts.StdinRef, FdRefs: opts.FdRefs, FdTemplate: opts.FdTemplate, FdRaw: opts.FdRaw,
		AllowArgv: opts.AllowArgv, Pty: opts.Pty, Argv: opts.Argv,
		Refs: map[string]*exec.ResolvedRef{}, ParentEnv: os.Environ(),
		Stdout: opts.Stdout, Stderr: opts.Stderr, Stdin: opts.Stdin,
	}
	items := map[string]remote.Item{}
	confirmRefs := exec.CollectRefs(&req)
	for _, ref := range confirmRefs {
		if !local.ValidRef(ref) {
			return fatalfTo(opts.Stderr, 2, "invalid remote ref")
		}
		item, err := c.item(ctx, ref, opts.DryRun)
		if err != nil {
			return remoteFailTo(opts.Stderr, err)
		}
		if _, err := c.metadata(item); err != nil {
			return remoteFailTo(opts.Stderr, err)
		}
		items[ref] = item
		req.Refs[ref] = &exec.ResolvedRef{Ref: ref, Injectable: true}
	}
	if opts.DryRun {
		return exec.Run(&req)
	}
	var confirmErr error
	if len(confirmRefs) > 0 {
		req.OnPolicyPassed = func(resolved *exec.ResolvedCommand) {
			confirmErr = confirmRemoteUse(confirmRefs, req.Argv, resolved.FirstReal)
		}
	}
	req.ResolveValue = func(ref string) (*secret.Plaintext, int, string) {
		if confirmErr != nil {
			fmt.Fprintln(req.Stderr, "keyref:", confirmErr)
			return nil, exitcode.PolicyRejection, "remote-confirmation"
		}
		raw, err := c.openValue(items[ref])
		defer clear(raw)
		if err != nil {
			fmt.Fprintln(req.Stderr, "keyref: could not decrypt remote value")
			return nil, exitcode.UnwrapFailed, "unwrap_failed"
		}
		p, err := secret.NewPlaintextFromBytes(raw)
		if err != nil {
			return nil, exitcode.UnwrapFailed, "unwrap_failed"
		}
		return p, 0, ""
	}
	return exec.Run(&req)
}

func confirmRemoteUse(refs, argv []string, executable string) error {
	tty, err := os.OpenFile("/dev/tty", os.O_RDWR, 0)
	if err != nil {
		return errors.New("remote credentials require confirmation on a controlling terminal")
	}
	defer tty.Close()
	if _, err := fmt.Fprintf(tty, "allow %q (executable %q) to use remote credentials %q once? [y/N] ", argv, executable, refs); err != nil {
		return fmt.Errorf("write remote confirmation: %w", err)
	}
	answer, err := readConfirmLine(tty)
	if err != nil || !confirmed(answer) {
		return errors.New("remote credential use was not confirmed")
	}
	return nil
}
