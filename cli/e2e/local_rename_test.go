//go:build e2e

package e2e

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/lidessen/keyref/lib/local"
)

func TestLocalRenamePreservesCLIAndLibraryLogin(t *testing.T) {
	home, _, env := localHome(t)
	key := bytes.Repeat([]byte{0x37}, 32)
	env = append(env, "KEYREF_LOCAL_MASTER="+base64.StdEncoding.EncodeToString(key))
	const username = "fixture-user"
	if r := localRun(t, env, "", "init"); r.code != 0 {
		t.Fatal(r.stderr)
	}
	if r := localRun(t, env, localSecret, "set", "old-login", "--type", "login", "--username", username,
		"--url", "https://example.test", "--description", "test login", "--allow-host", "example.test",
		"--expect-command", filepath.Base(helperBin), "--allow-argv"); r.code != 0 {
		t.Fatal(r.stderr)
	}
	vault, err := local.Open(filepath.Join(home, "local.db"), key)
	if err != nil {
		t.Fatal(err)
	}
	defer vault.Close()
	ctx := context.Background()
	before, err := vault.Stat(ctx, "old-login")
	if err != nil {
		t.Fatal(err)
	}
	if r := localRun(t, env, "", "rename", "old-login", "new-login", "--vault", "local"); r.code != 0 || r.stdout != "renamed \"old-login\" to \"new-login\"\n" || r.stderr != "" {
		t.Fatalf("rename: %d %q %q", r.code, r.stdout, r.stderr)
	}
	after, err := vault.Stat(ctx, "new-login")
	before.Ref = "new-login"
	if err != nil || !reflect.DeepEqual(before, after) {
		t.Fatalf("rename changed metadata: got %+v, want %+v, error %v", after, before, err)
	}
	if err := vault.UseLogin(ctx, "new-login", func(user, value []byte) error {
		if !bytes.Equal(user, []byte(username)) || !bytes.Equal(value, []byte(localSecret)) {
			t.Error("library received different login fields")
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	digest := sha256.Sum256([]byte(username + "\n" + localSecret + "\n"))
	if r := localRun(t, env, "", "exec", "--stdin-login", "new-login", "--", helperBin, "login", hex.EncodeToString(digest[:])); r.code != 0 || r.stdout != "***\n***\n" || r.stderr != "" {
		t.Fatalf("renamed login injection: code %d, redacted %t", r.code, r.stdout == "***\n***\n")
	}
	if r := localRun(t, env, "", "exec", "--stdin-login", "old-login", "--", helperBin, "exit42"); r.code != 11 || !strings.Contains(r.stderr, "unknown ref") {
		t.Fatalf("old login should be missing: %d %q", r.code, r.stderr)
	}
	if r := localRun(t, env, "", "lock"); r.code != 0 {
		t.Fatal(r.stderr)
	}
	if r := localRun(t, env, "", "rename", "new-login", "another-login"); r.code != 12 {
		t.Fatalf("locked rename: code %d, want 12", r.code)
	}
}

func TestLocalCredentialCommandDiagnostics(t *testing.T) {
	_, _, env := localHome(t)
	if r := localRun(t, env, "", "get", "old", "--vault", "missing", "--format", "json", "--reveal"); r.code != 2 || !strings.Contains(r.stderr, "cannot be combined") {
		t.Fatalf("get option validation: %d %q", r.code, r.stderr)
	}
	if r := localRun(t, env, "", "init"); r.code != 0 {
		t.Fatal(r.stderr)
	}
	if r := localRun(t, env, localSecret, "set", "plain", "--expect-command", filepath.Base(helperBin)); r.code != 0 {
		t.Fatal(r.stderr)
	}
	if r := localRun(t, env, "", "exec", "--dry-run", "--stdin-login", "plain", "--", helperBin); r.code != 15 || !strings.Contains(r.stderr, "requires a login item") {
		t.Fatalf("dry-run credential type: %d %q", r.code, r.stderr)
	}
	for _, name := range []string{"remote", "sync"} {
		if r := localRun(t, env, "", "rename", "old", "new", "--vault", name); r.code != 2 || !strings.Contains(r.stderr, "only supported on local vaults") {
			t.Fatalf("rename on %s: %d %q", name, r.code, r.stderr)
		}
	}
}
