package main

import (
	"encoding/json"
	"errors"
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
	"github.com/lidessen/keyref/cli/internal/source"
	"github.com/lidessen/keyref/proto/remote"
)

func remoteTestPaths(t *testing.T) config.Paths {
	t.Helper()
	dir := t.TempDir()
	t.Setenv(config.EnvHome, dir)
	t.Setenv(config.EnvServer, "")
	t.Setenv("KEYREF_SOURCE", "")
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
	spec, err := resolveSource(p, "")
	if err != nil || spec.Name != source.RemoteName {
		t.Fatalf("default source = %q, error = %v", spec.Name, err)
	}
	if err := source.SetDefault(p, source.LocalName); err != nil {
		t.Fatal(err)
	}
	run("Already signed in to "+remoteTestOrigin+" (expires "+exp.Format(time.RFC3339)+").\n", "--default")
	spec, err = resolveSource(p, "")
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
