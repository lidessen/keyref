package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/lidessen/keyref/cli/internal/config"
	"github.com/lidessen/keyref/cli/internal/keyring"
	"github.com/lidessen/keyref/cli/internal/meta"
	"github.com/lidessen/keyref/cli/internal/source"
	"github.com/lidessen/keyref/lib/exitcode"
	"github.com/lidessen/keyref/lib/local"
	"github.com/lidessen/keyref/proto/crypto"
	"github.com/lidessen/keyref/proto/remote"
)

func remoteTestPaths(t *testing.T) config.Paths {
	t.Helper()
	dir := t.TempDir()
	t.Setenv(config.EnvHome, dir)
	t.Setenv(config.EnvServer, "")
	t.Setenv("KEYREF_VAULT", "")
	t.Setenv("KEYREF_KEYRING_DIR", filepath.Join(dir, "keyring"))
	p, err := config.Resolve()
	if err != nil {
		t.Fatal(err)
	}
	return p
}

func remoteCommandOutput(t *testing.T, run func() int) (code int, output string) {
	t.Helper()
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	defer w.Close()
	old := os.Stdout
	os.Stdout = w
	defer func() { os.Stdout = old }()
	func() {
		defer recoverFatal(&code)
		code = run()
	}()
	w.Close()
	raw, err := io.ReadAll(r)
	if err != nil {
		t.Fatal(err)
	}
	return code, string(raw)
}

const remoteTestOrigin = "http://127.0.0.1:8765"

type remoteTestTransport func(*http.Request) (*http.Response, error)

func (f remoteTestTransport) RoundTrip(r *http.Request) (*http.Response, error) {
	return f(r)
}

func mockRemoteTransport(t *testing.T, handler http.HandlerFunc) (disconnect func()) {
	t.Helper()
	old := http.DefaultTransport
	t.Cleanup(func() { http.DefaultTransport = old })
	var unreachable atomic.Bool
	http.DefaultTransport = remoteTestTransport(func(r *http.Request) (*http.Response, error) {
		if unreachable.Load() || r.URL.Scheme+"://"+r.URL.Host != remoteTestOrigin {
			return nil, errors.New("test server unreachable")
		}
		w := httptest.NewRecorder()
		handler(w, r)
		return w.Result(), nil
	})
	return func() { unreachable.Store(true) }
}

func TestRemoteLogin(t *testing.T) {
	p := remoteTestPaths(t)
	t.Setenv("PATH", t.TempDir())
	var flows, checks atomic.Int32
	var expired atomic.Bool
	session := remote.Session{Token: strings.Repeat("ab", 32), VaultKey: make([]byte, 32)}
	exp := time.Now().UTC().Add(time.Hour).Truncate(time.Second)
	disconnect := mockRemoteTransport(t, func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodPost && r.URL.Path == remote.Path+"login/device":
			flows.Add(1)
			if r.Header.Get("Authorization") != "" {
				t.Error("device flow received a stored session")
			}
			json.NewEncoder(w).Encode(remote.Device{
				VerificationURI: "https://github.com/login/device",
				DeviceCode:      "dummy-device-code", UserCode: "TEST-CODE", ExpiresIn: 10, Interval: 1,
			})
		case r.Method == http.MethodPost && r.URL.Path == remote.Path+"login/poll":
			json.NewEncoder(w).Encode(session)
		case r.Method == http.MethodGet && r.URL.Path == remote.Path+"session":
			checks.Add(1)
			if r.Header.Get("Authorization") != "Bearer "+session.Token {
				t.Error("session check did not authenticate")
			}
			if expired.Load() {
				w.WriteHeader(http.StatusUnauthorized)
				return
			}
			json.NewEncoder(w).Encode(remote.SessionInfo{ExpiresAt: exp.UnixMilli()})
		default:
			http.NotFound(w, r)
		}
	})

	run := func(want string, args ...string) {
		t.Helper()
		code, out := remoteCommandOutput(t, func() int { return cmdRemote(append([]string{"login"}, args...)) })
		if code != 0 || out != want {
			t.Fatalf("login exit %d, stdout %q, want %q", code, out, want)
		}
	}
	signedIn := "Signed in to " + remoteTestOrigin + ".\n"
	run(signedIn, remoteTestOrigin, "--default")
	if got := config.Origin(p); got != remoteTestOrigin {
		t.Fatalf("saved origin = %q, want %q", got, remoteTestOrigin)
	}
	spec, err := source.Resolve(p, "")
	if err != nil || spec.Name != source.RemoteName {
		t.Fatalf("default source = %q, error = %v", spec.Name, err)
	}
	if err := source.SetDefault(p, source.LocalName); err != nil {
		t.Fatal(err)
	}
	run("Already signed in to "+remoteTestOrigin+" (expires "+exp.Format(time.RFC3339)+").\n", "--default")
	spec, err = source.Resolve(p, "")
	if err != nil || spec.Name != source.RemoteName {
		t.Fatalf("default source after reuse = %q, error = %v", spec.Name, err)
	}
	if flows.Load() != 1 || checks.Load() != 1 {
		t.Fatalf("after reuse got %d flows and %d checks", flows.Load(), checks.Load())
	}
	run(signedIn, "--force")
	if flows.Load() != 2 || checks.Load() != 1 {
		t.Fatalf("after force got %d flows and %d checks", flows.Load(), checks.Load())
	}
	expired.Store(true)
	run(signedIn)
	if flows.Load() != 3 || checks.Load() != 2 {
		t.Fatalf("after expiry got %d flows and %d checks", flows.Load(), checks.Load())
	}
	disconnect()
	code, _ := remoteCommandOutput(t, func() int { return cmdRemote([]string{"login"}) })
	if code != 1 {
		t.Fatalf("unreachable login exit = %d, want 1", code)
	}
	c, err := newRemoteClient(p)
	if err != nil {
		t.Fatal(err)
	}
	if err := c.loadSession(p, secretStore()); err != nil {
		t.Fatalf("unreachable login did not preserve the keyring entry: %v", err)
	}
	clear(c.session.VaultKey)
}

func TestRemoteStatus(t *testing.T) {
	p := remoteTestPaths(t)
	ringDir := os.Getenv("KEYREF_KEYRING_DIR")
	var expired atomic.Bool
	var checks atomic.Int32
	exp := time.Now().UTC().Add(time.Hour).Truncate(time.Second)
	disconnect := mockRemoteTransport(t, func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet || r.URL.Path != remote.Path+"session" {
			http.NotFound(w, r)
			return
		}
		checks.Add(1)
		if expired.Load() {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		json.NewEncoder(w).Encode(remote.SessionInfo{ExpiresAt: exp.UnixMilli()})
	})
	if err := config.SetOrigin(p, remoteTestOrigin); err != nil {
		t.Fatal(err)
	}
	assertStatus := func(want string) {
		t.Helper()
		code, out := remoteCommandOutput(t, func() int { return cmdStatus([]string{"--vault", "remote"}) })
		header := "vault: remote\norigin: " + remoteTestOrigin + "\n"
		if code != 0 || !strings.HasPrefix(out, header+want) {
			t.Errorf("status --vault remote exit %d, stdout %q, want prefix %q", code, out, header+want)
		}
	}

	notSignedIn := "session: not signed in (run keyref remote login)\n"
	assertStatus(notSignedIn)
	if _, err := os.Stat(ringDir); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("status touched the missing keyring directory: %v", err)
	}
	ks, err := keyring.NewDirStore(ringDir)
	if err != nil {
		t.Fatal(err)
	}
	slot := remoteTestOrigin + "|" + p.Dir
	if err := ks.Set(remoteKeyringService, slot, "invalid fixture"); err != nil {
		t.Fatal(err)
	}
	assertStatus(notSignedIn)
	if checks.Load() != 0 {
		t.Fatal("status contacted the server without a valid keyring entry")
	}
	raw, err := json.Marshal(remote.Session{Token: strings.Repeat("ab", 32), VaultKey: make([]byte, 32)})
	if err != nil {
		t.Fatal(err)
	}
	if err := ks.Set(remoteKeyringService, slot, string(raw)); err != nil {
		t.Fatal(err)
	}
	assertStatus("session: active (expires " + exp.Format(time.RFC3339) + ", ")
	expired.Store(true)
	assertStatus("session: expired (run keyref remote login)\n")
	disconnect()
	assertStatus("session: unreachable (could not reach remote server)\n")
	if got, err := ks.Get(remoteKeyringService, slot); err != nil || got != string(raw) {
		t.Fatal("status changed the keyring entry")
	}
}

func TestRemoteStatusInvalidOriginAndFlags(t *testing.T) {
	remoteTestPaths(t)
	t.Setenv(config.EnvServer, "http://insecure.example")
	code, out := remoteCommandOutput(t, func() int { return cmdStatus([]string{"--vault", "remote"}) })
	if code != 1 || !strings.Contains(out, "origin: http://insecure.example (invalid)\n") {
		t.Fatalf("invalid origin: exit %d, stdout %q", code, out)
	}
	code, _ = remoteCommandOutput(t, func() int { return cmdStatus([]string{"--all", "--vault", "remote"}) })
	if code != 2 {
		t.Fatalf("conflicting flags: exit %d, want 2", code)
	}
}

func TestListRemoteSessionFallback(t *testing.T) {
	for _, tc := range []struct {
		name                      string
		local, signedIn, explicit bool
		all                       bool
		status                    int
		wantCode                  int
		wantMessage               string
		expectRemote              bool
	}{
		{"default local only", true, true, false, false, 200, 0, "", false},
		{"expired all", true, true, false, true, 401, 0, "warning: remote session expired (run keyref remote login)", true},
		{"signed out all", true, false, false, true, 0, 0, "warning: remote not signed in (run keyref remote login)", false},
		{"expired explicit", true, true, true, false, 401, exitcode.SessionLocked, "sign in with keyref remote login", true},
		{"signed out explicit", true, false, true, false, 0, exitcode.SessionLocked, "sign in with keyref remote login", false},
		{"expired only all", false, true, false, true, 401, exitcode.SessionLocked, "sign in with keyref remote login", true},
		{"signed out only all", false, false, false, true, 0, exitcode.SessionLocked, "sign in with keyref remote login", false},
		{"server error all", true, true, false, true, 500, 1, "remote server returned HTTP 500", true},
		{"healthy all", true, true, false, true, 200, 0, "", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p := remoteTestPaths(t)
			if err := config.SetOrigin(p, remoteTestOrigin); err != nil {
				t.Fatal(err)
			}
			if tc.local {
				spec := mcpInitLocal(t)
				mcpPut(t, spec, "local-token", "synthetic-local-token")
			}
			if tc.signedIn {
				ks := secretStore()
				raw, err := json.Marshal(remote.Session{Token: strings.Repeat("ab", 32), VaultKey: make([]byte, 32)})
				if err != nil {
					t.Fatal(err)
				}
				if err := ks.Set(remoteKeyringService, remoteTestOrigin+"|"+p.Dir, string(raw)); err != nil {
					t.Fatal(err)
				}
			}
			var remoteCalls atomic.Int32
			mockRemoteTransport(t, func(w http.ResponseWriter, r *http.Request) {
				remoteCalls.Add(1)
				if !tc.signedIn || r.Method != http.MethodGet || r.URL.Path != remote.Path+"items" {
					t.Fatalf("unexpected remote request: %s %s", r.Method, r.URL.Path)
				}
				w.WriteHeader(tc.status)
				if tc.status == 200 {
					io.WriteString(w, "[]")
				}
			})
			args := []string{"--json"}
			if tc.all {
				args = append(args, "--all")
			}
			if tc.explicit {
				args = append(args, "--vault", "remote")
			}
			stderr, err := os.CreateTemp(t.TempDir(), "stderr")
			if err != nil {
				t.Fatal(err)
			}
			defer stderr.Close()
			old := os.Stderr
			os.Stderr = stderr
			defer func() { os.Stderr = old }()
			code, out := remoteCommandOutput(t, func() int { return cmdList(args) })
			os.Stderr = old
			diagnostic, err := os.ReadFile(stderr.Name())
			if err != nil {
				t.Fatal(err)
			}
			if code != tc.wantCode {
				t.Fatalf("exit %d, want %d; stderr %q", code, tc.wantCode, diagnostic)
			}
			if tc.wantMessage == "" {
				if len(diagnostic) != 0 {
					t.Fatalf("unexpected stderr %q", diagnostic)
				}
			} else if string(diagnostic) != "keyref: "+tc.wantMessage+"\n" {
				t.Fatalf("stderr %q, want %q", diagnostic, tc.wantMessage)
			}
			if got := remoteCalls.Load() > 0; got != tc.expectRemote {
				t.Fatalf("remote requested = %v, want %v", got, tc.expectRemote)
			}
			if code == 0 {
				var entries []meta.Entry
				if err := json.Unmarshal([]byte(out), &entries); err != nil {
					t.Fatal(err)
				}
				if tc.local {
					if len(entries) != 1 || entries[0].Ref != "local-token" || entries[0].Vault != "local" {
						t.Fatalf("unexpected entries: %s", out)
					}
				} else if len(entries) != 0 {
					t.Fatalf("unexpected entries: %s", out)
				}
			} else if out != "" {
				t.Fatalf("failed list emitted stdout: %q", out)
			}
		})
	}
}

func TestListEquivalentSecretsAcrossVaults(t *testing.T) {
	p := remoteTestPaths(t)
	if err := config.SetOrigin(p, remoteTestOrigin); err != nil {
		t.Fatal(err)
	}
	spec := mcpInitLocal(t)
	const ref, value = "token", "synthetic-token"
	mcpPut(t, spec, ref, value)
	mask := local.Mask([]byte(value))
	session := remote.Session{Token: strings.Repeat("ab", 32), VaultKey: make([]byte, 32)}
	raw, err := json.Marshal(session)
	if err != nil {
		t.Fatal(err)
	}
	if err := secretStore().Set(remoteKeyringService, remoteTestOrigin+"|"+p.Dir, string(raw)); err != nil {
		t.Fatal(err)
	}
	id := remote.ItemID(session.VaultKey, ref)
	raw, err = json.Marshal(remote.Metadata{Ref: ref, Mask: mask, Size: len(value), Description: "mcp test entry"})
	if err != nil {
		t.Fatal(err)
	}
	blob, err := crypto.SealBlob(remote.CipherKey(session.VaultKey), remote.ItemAAD(id, "meta"), raw)
	if err != nil {
		t.Fatal(err)
	}
	mockRemoteTransport(t, func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet || r.URL.Path != remote.Path+"items" {
			t.Fatalf("unexpected remote request: %s %s", r.Method, r.URL.Path)
		}
		json.NewEncoder(w).Encode([]remote.Item{{ID: id, Metadata: blob}})
	})
	for _, tc := range []struct {
		name   string
		args   []string
		vaults []string
	}{
		{"default local", nil, []string{"local"}},
		{"all", []string{"--all"}, []string{"local", "remote"}},
		{"local", []string{"--vault", "local"}, []string{"local"}},
		{"remote", []string{"--vault", "remote"}, []string{"remote"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			code, out := remoteCommandOutput(t, func() int { return cmdList(tc.args) })
			want := "VAULT\tREF\tTYPE\tMASKED\n"
			for _, vault := range tc.vaults {
				want += fmt.Sprintf("%s\t%s\t%s\t%s\n", vault, ref, "secret", mask)
			}
			if code != 0 || out != want {
				t.Fatalf("exit %d, output %q, want %q", code, out, want)
			}
		})
	}
	code, out := remoteCommandOutput(t, func() int { return cmdList([]string{"--json", "--all"}) })
	entries := []meta.Entry{
		{Ref: ref, Name: ref, Description: "mcp test entry", Type: "secret", Vault: "local", Masked: mask, Sensitivity: "standard", Injectable: true},
		{Ref: ref, Name: ref, Description: "mcp test entry", Type: "secret", Vault: "remote", Masked: mask, Sensitivity: "standard", Injectable: true},
	}
	want, err := marshalJSON(entries)
	if err != nil {
		t.Fatal(err)
	}
	if code != 0 || out != string(want)+"\n" {
		t.Fatalf("exit %d, output %q, want %q", code, out, want)
	}
}

func TestRemoteGetRevealIsRejected(t *testing.T) {
	isolatedEnv(t)
	code, out, stderr := invokeDispatch(t, "get", "example", "--vault", "remote", "--reveal")
	if code != 2 || out != "" || !strings.Contains(stderr, "local vaults") {
		t.Fatalf("remote reveal: exit %d stdout %q stderr %q", code, out, stderr)
	}
}

func TestRemoteExecRejectsUnsupportedInjectionModes(t *testing.T) {
	for _, tc := range []struct {
		name    string
		args    []string
		want    int
		message string
	}{
		{
			name:    "stdin-login",
			args:    []string{"exec", "--dry-run", "--vault", "remote", "--stdin-login", "login", "--", "/bin/true"},
			want:    exitcode.PolicyRejection,
			message: "--stdin-login is not supported for source \"remote\"",
		},
		{
			name:    "ssh",
			args:    []string{"exec", "--dry-run", "--vault", "remote", "--ssh", "prod", "--", "/bin/true"},
			want:    2,
			message: "SSH credentials are supported on local vaults",
		},
		{
			name:    "reply",
			args:    []string{"exec", "--dry-run", "--vault", "remote", "--pty", "--reply", "Password:=item", "--", "/bin/true"},
			want:    exitcode.PolicyRejection,
			message: "--reply is not supported for source \"remote\"",
		},
		{
			name:    "allow-argv",
			args:    []string{"exec", "--dry-run", "--vault", "remote", "--allow-argv", "--env", "K=item", "--", "/bin/true"},
			want:    exitcode.PolicyRejection,
			message: "--allow-argv is not supported for source \"remote\"",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			isolatedEnv(t)
			code, out, stderr := invokeDispatch(t, tc.args...)
			if code != tc.want || out != "" || !strings.Contains(stderr, tc.message) {
				t.Fatalf("exit %d stdout %q stderr %q; want exit %d containing %q", code, out, stderr, tc.want, tc.message)
			}
		})
	}
}

func TestRemoteLogoutClearsSession(t *testing.T) {
	p := remoteTestPaths(t)
	if err := config.SetOrigin(p, remoteTestOrigin); err != nil {
		t.Fatal(err)
	}
	session := remote.Session{Token: strings.Repeat("ab", 32), VaultKey: make([]byte, 32)}
	raw, err := json.Marshal(session)
	if err != nil {
		t.Fatal(err)
	}
	ks := secretStore()
	slot := remoteTestOrigin + "|" + p.Dir
	if err := ks.Set(remoteKeyringService, slot, string(raw)); err != nil {
		t.Fatal(err)
	}
	deleted := false
	mockRemoteTransport(t, func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodDelete && r.URL.Path == remote.Path+"session" {
			deleted = true
			w.WriteHeader(http.StatusNoContent)
			return
		}
		http.NotFound(w, r)
	})
	code, out, stderr := invokeDispatch(t, "remote", "logout")
	if code != 0 || out != "Logged out of remote\n" || stderr != "" || !deleted {
		t.Fatalf("logout: exit %d stdout %q stderr %q deleted=%v", code, out, stderr, deleted)
	}
	if _, err := ks.Get(remoteKeyringService, slot); !errors.Is(err, keyring.ErrNotFound) {
		t.Fatalf("logout left the keyring session: %v", err)
	}
}
