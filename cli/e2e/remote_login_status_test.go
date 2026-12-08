//go:build e2e

package e2e

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/lidessen/keyref/proto/remote"
)

func TestRemoteLoginAndStatus(t *testing.T) {
	_, _, env := localHome(t)
	env = append(env, "PATH="+t.TempDir())
	var flows, checks atomic.Int32
	session := remote.Session{Token: strings.Repeat("ab", 32), VaultKey: make([]byte, 32)}
	exp := time.Now().UTC().Add(time.Hour).Truncate(time.Second)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodPost && r.URL.Path == remote.Path+"login/device":
			flows.Add(1)
			json.NewEncoder(w).Encode(remote.Device{
				VerificationURI: "https://github.com/login/device",
				DeviceCode:      "dummy-device-code", UserCode: "TEST-CODE", ExpiresIn: 10, Interval: 1,
			})
		case r.Method == http.MethodPost && r.URL.Path == remote.Path+"login/poll":
			json.NewEncoder(w).Encode(session)
		case r.Method == http.MethodGet && r.URL.Path == remote.Path+"session":
			checks.Add(1)
			if r.Header.Get("Authorization") != "Bearer "+session.Token {
				w.WriteHeader(http.StatusUnauthorized)
				return
			}
			json.NewEncoder(w).Encode(remote.SessionInfo{ExpiresAt: exp.UnixMilli()})
		default:
			http.NotFound(w, r)
		}
	}))
	defer server.Close()

	run := func(want string, args ...string) {
		t.Helper()
		result := localRun(t, env, "", args...)
		if strings.Contains(result.stdout+result.stderr, session.Token) || strings.Contains(result.stdout+result.stderr, "dummy-device-code") {
			t.Fatalf("%v exposed a session token or device code", args)
		}
		if result.code != 0 || !strings.Contains(result.stdout, want) {
			t.Fatalf("%v exited %d, stdout %q, stderr %q, want %q", args, result.code, result.stdout, result.stderr, want)
		}
	}
	signedIn := "Signed in to " + server.URL + "."
	run(signedIn, "remote", "login", server.URL, "--default")
	run("Already signed in to "+server.URL+" (expires "+exp.Format(time.RFC3339)+").", "remote", "login")
	if flows.Load() != 1 || checks.Load() != 1 {
		t.Fatalf("after reuse got %d flows and %d checks", flows.Load(), checks.Load())
	}
	run(signedIn, "remote", "login", "--force")
	if flows.Load() != 2 || checks.Load() != 1 {
		t.Fatalf("after force got %d flows and %d checks", flows.Load(), checks.Load())
	}
	active := "source: remote (remote)\norigin: " + server.URL + "\nsession: active (expires " + exp.Format(time.RFC3339)
	run(active, "status", "--vault", "remote")
	run(active, "remote", "status")
	run(active, "status")
	run(active, "status", "--all")
}
