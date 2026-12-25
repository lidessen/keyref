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
		commands := []struct {
			name string
			run  func() int
		}{
			{"status --vault remote", func() int { return cmdStatus([]string{"--vault", "remote"}) }},
			{"remote status", func() int { return cmdRemote([]string{"status"}) }},
		}
		for _, cmd := range commands {
			code, out := remoteCommandOutput(t, cmd.run)
			header := "source: remote (remote)\norigin: " + remoteTestOrigin + "\n"
			if code != 0 || !strings.HasPrefix(out, header+want) {
				t.Errorf("%s exit %d, stdout %q, want prefix %q", cmd.name, code, out, header+want)
			}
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
	code, out := remoteCommandOutput(t, func() int { return cmdRemote([]string{"status"}) })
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
		status                    int
		wantCode                  int
		wantMessage               string
	}{
		{"expired mixed", true, true, false, 401, 0, "warning: remote session expired (run keyref remote login)"},
		{"signed out mixed", true, false, false, 0, 0, "warning: remote not signed in (run keyref remote login)"},
		{"expired explicit", true, true, true, 401, exitcode.SessionLocked, "sign in with keyref remote login"},
		{"signed out explicit", true, false, true, 0, exitcode.SessionLocked, "sign in with keyref remote login"},
		{"expired only", false, true, false, 401, exitcode.SessionLocked, "sign in with keyref remote login"},
		{"signed out only", false, false, false, 0, exitcode.SessionLocked, "sign in with keyref remote login"},
		{"server error mixed", true, true, false, 500, 1, "remote server returned HTTP 500"},
		{"healthy mixed", true, true, false, 200, 0, ""},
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
			mockRemoteTransport(t, func(w http.ResponseWriter, r *http.Request) {
				if !tc.signedIn || r.Method != http.MethodGet || r.URL.Path != remote.Path+"items" {
					t.Fatalf("unexpected remote request: %s %s", r.Method, r.URL.Path)
				}
				w.WriteHeader(tc.status)
				if tc.status == 200 {
					io.WriteString(w, "[]")
				}
			})
			args := []string{"--format", "json"}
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
			if code == 0 {
				var entries []meta.Entry
				if err := json.Unmarshal([]byte(out), &entries); err != nil {
					t.Fatal(err)
				}
				if len(entries) != 1 || entries[0].Ref != "local-token" || entries[0].Source != "local" {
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
		name                       string
		args                       []string
		header, entryType, sources string
	}{
		{"auto", nil, "SOURCES", "secret", "local, remote"},
		{"local", []string{"--vault", "local"}, "SOURCE", "secret", "local"},
		{"remote", []string{"--vault", "remote"}, "SOURCE", "secret", "remote"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			code, out := remoteCommandOutput(t, func() int { return cmdList(tc.args) })
			want := fmt.Sprintf("%-24s %-10s %-16s %s\n", "REF", "TYPE", tc.header, "MASKED") +
				fmt.Sprintf("%-24s %-10s %-16s %s\n", ref, tc.entryType, tc.sources, mask)
			if code != 0 || out != want {
				t.Fatalf("exit %d, output %q, want %q", code, out, want)
			}
		})
	}
	code, out := remoteCommandOutput(t, func() int { return cmdList([]string{"--format", "json"}) })
	entries := []meta.Entry{
		{Ref: ref, Name: ref, Description: "mcp test entry", Type: "local", Source: "local", Masked: mask, Sensitivity: "standard", Injectable: true},
		{Ref: ref, Name: ref, Description: "mcp test entry", Type: "remote", Source: "remote", Masked: mask, Sensitivity: "standard", Injectable: true},
	}
	want, err := json.MarshalIndent(entries, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	if code != 0 || out != string(want)+"\n" {
		t.Fatalf("exit %d, output %q, want %q", code, out, want)
	}
}
