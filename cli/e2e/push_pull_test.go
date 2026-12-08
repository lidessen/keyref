//go:build e2e

package e2e

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	"github.com/lidessen/keyref/cli/internal/keyring"
	"github.com/lidessen/keyref/lib/exitcode"
	"github.com/lidessen/keyref/proto/remote"
)

func TestPushPull(t *testing.T) {
	var mu sync.Mutex
	items := make(map[string]remote.Item)
	var puts, metadataReads, valueReads int
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		path := strings.TrimPrefix(r.URL.Path, remote.Path)
		id := strings.TrimPrefix(path, "items/")
		switch {
		case r.Method == http.MethodGet && path == "items":
			list := make([]remote.Item, 0, len(items))
			for _, item := range items {
				item.Value = nil
				list = append(list, item)
			}
			_ = json.NewEncoder(w).Encode(list)
		case r.Method == http.MethodPut && id != path:
			puts++
			var item remote.Item
			if err := json.NewDecoder(r.Body).Decode(&item); err != nil || item.ID != id || len(item.Value) == 0 {
				http.Error(w, "bad item", http.StatusBadRequest)
				return
			}
			items[id] = item
			w.WriteHeader(http.StatusNoContent)
		case r.Method == http.MethodGet && id != path:
			item, ok := items[id]
			if !ok {
				http.NotFound(w, r)
				return
			}
			if r.URL.Query().Get("metadata") == "1" {
				metadataReads++
				item.Value = nil
			} else {
				valueReads++
			}
			_ = json.NewEncoder(w).Encode(item)
		default:
			http.NotFound(w, r)
		}
	}))
	defer server.Close()

	newClient := func() []string {
		t.Helper()
		home, ringDir, env := localHome(t)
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
		return append(env, "KEYREF_SERVER="+server.URL)
	}
	assertRequests := func(wantPuts, wantMetadata, wantValues int) {
		t.Helper()
		mu.Lock()
		defer mu.Unlock()
		if puts != wantPuts || metadataReads != wantMetadata || valueReads != wantValues {
			t.Fatalf("request totals (PUT, metadata GET, full GET) = (%d, %d, %d), want (%d, %d, %d)",
				puts, metadataReads, valueReads, wantPuts, wantMetadata, wantValues)
		}
	}
	otherSecret := localSecret + "-second"
	replacement := localSecret + "-updated"
	check := func(result cliRun, code int, outputs ...string) {
		t.Helper()
		assertNoLocalLeak(t, "vault transfer", result.stdout, result.stderr)
		if result.code != code {
			t.Fatalf("exit %d, want %d. Stderr: %s", result.code, code, result.stderr)
		}
		for _, want := range outputs {
			if !strings.Contains(result.stdout+result.stderr, want) {
				t.Errorf("missing output %q", want)
			}
		}
	}

	from := newClient()
	check(localRun(t, from, "", "init"), 0)
	check(localRun(t, from, localSecret, "set", "first", "--vault", "local", "--description", "first description", "--expect-command", "curl"), 0)
	check(localRun(t, from, otherSecret, "set", "second", "--vault", "local"), 0)
	check(localRunNoTTY(t, from, "push", "--all", "--dry-run"), 0,
		"create first", "create second", "create 2, overwrite 0, skip 0", "cannot preserve")
	check(localRunNoTTY(t, from, "push", "--all"), exitcode.PolicyRejection, "controlling terminal")
	check(localRunTTY(t, from, "n\n", "push", "--all"), exitcode.PolicyRejection)
	check(localRunNoTTY(t, from, "push", "first", "missing"), exitcode.UnknownRef)
	assertRequests(0, 0, 0)

	check(localRevealRun(t, from, "push", "--all"), 0, "create 2, overwrite 0, skip 0")
	assertRequests(2, 2, 0)
	check(localRunNoTTY(t, from, "push", "--all"), 0, "create 0, overwrite 0, skip 2")
	assertRequests(2, 2, 0)

	to := newClient()
	check(localRunNoTTY(t, to, "pull", "--all"), 1, "keyref init")
	check(localRun(t, to, "", "source", "add", "work"), 0)
	check(localRun(t, to, "", "init", "--vault", "work"), 0)
	check(localRunNoTTY(t, to, "pull", "--all", "--to", "work", "--dry-run"), 0,
		"create first", "create second", "create 2, overwrite 0, skip 0")
	check(localRunNoTTY(t, to, "get", "first", "--vault", "work"), exitcode.UnknownRef)
	check(localRunNoTTY(t, to, "pull", "--all", "--to", "work"), exitcode.PolicyRejection, "controlling terminal")
	check(localRunNoTTY(t, to, "pull", "first", "missing", "--to", "work"), exitcode.UnknownRef)
	assertRequests(2, 2, 0)

	check(localRevealRun(t, to, "pull", "--all", "--to", "work"), 0, "create 2, overwrite 0, skip 0")
	assertRequests(2, 2, 2)
	assertValue := func(ref, want string) {
		t.Helper()
		result := localRevealRun(t, to, "get", ref, "--vault", "work", "--reveal")
		if result.code != 0 || result.stdout != want || result.stderr != "" {
			t.Fatalf("reveal of %q did not return the exact bytes (exit %d)", ref, result.code)
		}
	}
	assertValue("first", localSecret)
	assertValue("second", otherSecret)
	check(localRunNoTTY(t, to, "get", "first", "--vault", "work"), 0, "description: first description")
	check(localRunNoTTY(t, to, "pull", "--all", "--to", "work"), 0, "create 0, overwrite 0, skip 2")
	assertRequests(2, 2, 2)

	check(localRun(t, from, replacement, "set", "first", "--vault", "local"), 0)
	check(localRevealRun(t, from, "push", "first", "--from", "local", "--overwrite"), 0, "create 0, overwrite 1, skip 0")
	assertRequests(3, 3, 2)
	check(localRevealRun(t, to, "pull", "--all", "--to", "work", "--overwrite"), 0, "create 0, overwrite 2, skip 0")
	assertRequests(3, 3, 4)
	assertValue("first", replacement)

	check(localRun(t, from, strings.Repeat("a", remote.MaxSecret+1), "set", "too-large", "--vault", "local"), 0)
	check(localRevealRun(t, from, "push", "--all", "--overwrite"), 2, "remote secret limit")
	assertRequests(3, 3, 4)
}
