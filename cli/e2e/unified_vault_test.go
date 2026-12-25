//go:build e2e

package e2e

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"github.com/lidessen/keyref/cli/internal/keyring"
	"github.com/lidessen/keyref/lib/exitcode"
	"github.com/lidessen/keyref/proto/remote"
)

func TestUnifiedLocalAndRemoteVaults(t *testing.T) {
	home, ringDir, env := localHome(t)
	var mu sync.Mutex
	var stored remote.Item
	var allowFullItem bool
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		switch {
		case r.Method == http.MethodPut && strings.HasPrefix(r.URL.Path, remote.Path+"items/"):
			if err := json.NewDecoder(r.Body).Decode(&stored); err != nil {
				http.Error(w, "bad item", http.StatusBadRequest)
				return
			}
			w.WriteHeader(http.StatusNoContent)
		case r.Method == http.MethodGet && stored.ID != "" && r.URL.Path == remote.Path+"items/"+stored.ID:
			item := stored
			if r.URL.Query().Get("metadata") == "1" {
				item.Value = nil
			} else if !allowFullItem {
				t.Error("expected a metadata-only request")
				http.Error(w, "full item unavailable", http.StatusBadRequest)
				return
			}
			_ = json.NewEncoder(w).Encode(item)
		case r.Method == http.MethodDelete && stored.ID != "" && r.URL.Path == remote.Path+"items/"+stored.ID:
			stored = remote.Item{}
			w.WriteHeader(http.StatusNoContent)
		case r.Method == http.MethodGet && r.URL.Path == remote.Path+"items":
			item := stored
			item.Value = nil
			_ = json.NewEncoder(w).Encode([]remote.Item{item})
		default:
			http.NotFound(w, r)
		}
	}))
	defer server.Close()
	env = append(env, "KEYREF_SERVER="+server.URL)
	store, err := keyring.NewDirStore(ringDir)
	if err != nil {
		t.Fatal(err)
	}
	session, err := json.Marshal(remote.Session{Token: strings.Repeat("ab", 32), VaultKey: make([]byte, 32)})
	if err != nil {
		t.Fatal(err)
	}
	if err := store.Set("keyref-remote", server.URL+"|"+home, string(session)); err != nil {
		t.Fatal(err)
	}

	run := func(stdin string, args ...string) string {
		t.Helper()
		result := localRun(t, env, stdin, args...)
		if result.code != 0 {
			t.Fatalf("%v exited %d: %s", args, result.code, result.stderr)
		}
		assertNoLocalLeak(t, strings.Join(args, " "), result.stdout, result.stderr)
		return result.stdout
	}
	list := func(args ...string) []struct{ Ref, Vault, Description string } {
		t.Helper()
		raw := run("", append([]string{"list", "--json"}, args...)...)
		var entries []struct{ Ref, Vault, Description string }
		if err := json.Unmarshal([]byte(raw), &entries); err != nil {
			t.Fatal(err)
		}
		return entries
	}

	run(localSecret, "set", "same-ref", "--description", "account entry")
	if rows := list("--all"); len(rows) != 1 || rows[0].Vault != "remote" || rows[0].Description != "account entry" {
		t.Fatalf("unexpected remote-only list: %+v", rows)
	}

	for _, tc := range []struct{ flag, value, errorText string }{
		{"--type", "local", "Use --vault local"},
		{"--type", "remote", "Use --vault remote"},
		{"--type", "generic", "invalid credential type"},
		{"--url", "https://", "invalid URL filter"},
	} {
		r := localRun(t, env, "", "list", tc.flag, tc.value)
		if r.code != 2 || r.stdout != "" || !strings.Contains(r.stderr, tc.errorText) {
			t.Fatalf("list %s %s: exit %d, stdout %q, stderr %q", tc.flag, tc.value, r.code, r.stdout, r.stderr)
		}
	}

	run("", "init")
	if ambiguous := localRun(t, env, localSecret, "set", "same-ref"); ambiguous.code != 2 || !strings.Contains(ambiguous.stderr, "--vault NAME") {
		t.Fatalf("ambiguous write: exit %d, %s", ambiguous.code, ambiguous.stderr)
	}
	run(localSecret, "set", "same-ref", "--vault", "local")
	if rows := list("--all"); len(rows) != 2 || rows[0].Vault != "local" || rows[1].Vault != "remote" || rows[0].Ref != rows[1].Ref {
		t.Fatalf("unexpected combined list: %+v", rows)
	}
	if rows := list(); len(rows) != 1 || rows[0].Vault != "local" {
		t.Fatalf("default list must query only the effective vault: %+v", rows)
	}
	run(localSecret, "set", "same-ref", "--vault", "remote", "--description", "updated")
	if rows := list("--vault", "remote", "--type", "secret"); len(rows) != 1 || rows[0].Description != "updated" {
		t.Fatalf("unexpected filtered list: %+v", rows)
	}

	text := run("", "get", "same-ref", "--vault", "remote")
	if !strings.Contains(text, "Description:  updated") || !strings.Contains(text, "Masked:") {
		t.Fatalf("unexpected remote text metadata: %q", text)
	}
	run("", "vault", "default", "remote")
	var entry struct {
		Ref, Vault, Description, Masked, Type string
		Injectable                            bool
	}
	data := run("", "get", "same-ref", "--json")
	if err := json.Unmarshal([]byte(data), &entry); err != nil || entry.Ref != "same-ref" ||
		entry.Vault != "remote" || entry.Type != "secret" || entry.Description != "updated" || entry.Masked == "" || !entry.Injectable {
		t.Fatalf("unexpected remote JSON metadata: %+v (%v)", entry, err)
	}
	marker := filepath.Join(home, "spawned")
	for _, selection := range [][]string{nil, {"--vault", "remote"}} {
		args := append([]string{"exec", "--dry-run", "--env", "TOKEN=same-ref"}, selection...)
		plan := run("", append(args, "--", "/usr/bin/touch", marker)...)
		if !strings.Contains(plan, "command policy: allowed") || !strings.Contains(plan, "same-ref") || !strings.Contains(plan, "TOKEN") {
			t.Fatalf("unexpected remote dry-run plan: %q", plan)
		}
	}
	if _, err := os.Stat(marker); !os.IsNotExist(err) {
		t.Fatalf("dry-run marker should be absent: %v", err)
	}
	// Reveal is local-only: a remote vault rejects it before any
	// terminal confirmation or value fetch.
	t.Run("remote reveal rejected", func(t *testing.T) {
		result := localRunNoTTY(t, env, "get", "same-ref", "--reveal", "--vault", "remote")
		if result.code != 2 || result.stdout != "" || !strings.Contains(result.stderr, "local vaults") {
			t.Fatalf("remote reveal without a terminal: exit %d stdout %q stderr %q", result.code, result.stdout, result.stderr)
		}
		withTTY := localRevealRun(t, env, "get", "same-ref", "--reveal", "--vault", "remote")
		if withTTY.code != 2 || withTTY.stdout != "" || !strings.Contains(withTTY.stderr, "local vaults") {
			t.Fatalf("remote reveal with a terminal: exit %d stdout %q stderr %q", withTTY.code, withTTY.stdout, withTTY.stderr)
		}
	})
	t.Run("confirmed reveal", func(t *testing.T) {
		mu.Lock()
		allowFullItem = true
		mu.Unlock()
		defer func() {
			mu.Lock()
			allowFullItem = false
			mu.Unlock()
		}()
		result := localRevealRun(t, env, "get", "same-ref", "--reveal", "--vault", "local")
		if result.code != 0 || result.stdout != localSecret || result.stderr != "" {
			t.Fatalf("local reveal did not return the exact bytes (exit %d)", result.code)
		}
	})
	if got := run("", "delete", "same-ref", "--vault", "remote"); got != "Deleted remote/same-ref\n" {
		t.Fatalf("unexpected delete output: %q", got)
	}
	if result := localRun(t, env, "", "get", "same-ref"); result.code != exitcode.UnknownRef {
		t.Fatalf("remote entry is still available or get returned the wrong error (exit %d)", result.code)
	}
	run("", "get", "same-ref", "--vault", "local")
	run(localSecret, "set", "same-ref", "--vault", "remote")
	run("", "delete", "same-ref")
}
