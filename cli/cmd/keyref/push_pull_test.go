package main

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"testing"

	"github.com/lidessen/keyref/cli/internal/source"
	"github.com/lidessen/keyref/lib/local"
	"github.com/lidessen/keyref/proto/remote"
)

func TestTransferArgumentValidation(t *testing.T) {
	for _, test := range []struct {
		name string
		args []string
	}{
		{"no selection", nil},
		{"conflicting selection", []string{"--all", "valid-ref"}},
		{"invalid ref", []string{"valid-ref", "Invalid-ref"}},
		{"unknown flag", []string{"--all", "--force"}},
	} {
		for _, command := range []string{"push", "pull"} {
			t.Run(command+"/"+test.name, func(t *testing.T) {
				if code := dispatch(command, test.args); code != 2 {
					t.Errorf("exit %d, want 2", code)
				}
			})
		}
	}
}

func TestTransferRejectsNonLocalSources(t *testing.T) {
	t.Setenv("KEYREF_HOME", t.TempDir())
	for _, args := range [][]string{
		{"push", "--from", "remote", "--all"},
		{"push", "--from", "sync", "--all"},
		{"pull", "--to", "remote", "--all"},
		{"pull", "--to", "sync", "--all"},
	} {
		if code := dispatch(args[0], args[1:]); code != 2 {
			t.Errorf("%v exited %d, want 2", args, code)
		}
	}
}

type transferTransport func(*http.Request) (*http.Response, error)

func (fn transferTransport) RoundTrip(r *http.Request) (*http.Response, error) {
	return fn(r)
}

func TestTransferEntryRoundTrip(t *testing.T) {
	ctx := t.Context()
	newVault := func() *local.Store {
		t.Helper()
		dir := t.TempDir()
		if err := os.Chmod(dir, 0o700); err != nil {
			t.Fatal(err)
		}
		vault, err := local.Create(filepath.Join(dir, "vault.db"), make([]byte, 32))
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { vault.Close() })
		return vault
	}
	from, to := newVault(), newVault()
	const ref = "binary-token"
	const description = "test description"
	raw := []byte{0, 1, 2, 0xff, '\n'}
	if _, err := from.Put(ctx, ref, raw, local.PutOptions{Description: description}); err != nil {
		t.Fatal(err)
	}
	entry, err := from.Stat(ctx, ref)
	if err != nil {
		t.Fatal(err)
	}
	var stored remote.Item
	var requests []string
	c := &remoteClient{
		origin:  "http://vault.test",
		session: remote.Session{VaultKey: make([]byte, 32)},
		http: &http.Client{Transport: transferTransport(func(req *http.Request) (*http.Response, error) {
			reply := httptest.NewRecorder()
			switch {
			case req.Method == http.MethodPut:
				requests = append(requests, "put")
				if err := json.NewDecoder(req.Body).Decode(&stored); err != nil {
					t.Error(err)
					reply.WriteHeader(http.StatusBadRequest)
				} else {
					reply.WriteHeader(http.StatusNoContent)
				}
			case req.Method == http.MethodGet && req.URL.Query().Get("metadata") == "1":
				requests = append(requests, "metadata")
				metaOnly := stored
				metaOnly.Value = nil
				_ = json.NewEncoder(reply).Encode(metaOnly)
			case req.Method == http.MethodGet:
				requests = append(requests, "value")
				_ = json.NewEncoder(reply).Encode(stored)
			default:
				reply.WriteHeader(http.StatusMethodNotAllowed)
			}
			return reply.Result(), nil
		})},
	}
	if code := pushEntry(ctx, c, from, *entry); code != 0 {
		t.Fatalf("push entry exited %d", code)
	}
	if code := pullEntry(ctx, c, to, ref); code != 0 {
		t.Fatalf("pull entry exited %d", code)
	}
	if !slices.Equal(requests, []string{"put", "metadata", "value"}) {
		t.Fatalf("unexpected request sequence %v", requests)
	}
	got, err := to.Stat(ctx, ref)
	if err != nil || got.Description != description || got.Bytes != len(raw) {
		t.Fatalf("incorrect local metadata after pull (error %v)", err)
	}
	if err := to.Use(ctx, ref, func(value []byte) error {
		if !bytes.Equal(value, raw) {
			t.Error("pull did not preserve the exact value")
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
}

func TestTransferDefaultUsesEffectiveLocalVault(t *testing.T) {
	p := remoteTestPaths(t)
	t.Setenv(source.EnvVault, "")
	if _, err := source.Add(p, "work", filepath.Join(p.Dir, "work.db")); err != nil {
		t.Fatal(err)
	}
	spec, err := transferLocalVault(p, "from", "", false)
	if err != nil || spec.Name != source.LocalName || spec.Kind != source.KindLocal {
		t.Fatalf("default transfer vault = (%+v, %v), want local", spec, err)
	}
	if err := source.SetDefault(p, "work"); err != nil {
		t.Fatal(err)
	}
	spec, err = transferLocalVault(p, "from", "", false)
	if err != nil || spec.Name != "work" || spec.Kind != source.KindLocal {
		t.Fatalf("saved-default transfer vault = (%+v, %v), want work", spec, err)
	}
	spec, err = transferLocalVault(p, "from", "local", true)
	if err != nil || spec.Name != source.LocalName {
		t.Fatalf("explicit transfer vault = (%+v, %v), want local", spec, err)
	}
	t.Setenv(source.EnvVault, "local")
	spec, err = transferLocalVault(p, "from", "", false)
	if err != nil || spec.Name != source.LocalName {
		t.Fatalf("KEYREF_VAULT transfer vault = (%+v, %v), want local", spec, err)
	}
	t.Setenv(source.EnvVault, source.RemoteName)
	if _, err := transferLocalVault(p, "from", "", false); err == nil {
		t.Fatal("expected remote effective vault to fail local check")
	}
}
