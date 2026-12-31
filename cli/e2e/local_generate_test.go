//go:build e2e

package e2e

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"path/filepath"
	"strings"
	"testing"

	"github.com/lidessen/keyref/lib/local"
)

func TestLocalGenerateCLIAndMCP(t *testing.T) {
	home, _, env := localHome(t)
	key := bytes.Repeat([]byte{0x55}, 32)
	env = append(env, "KEYREF_LOCAL_MASTER="+base64.StdEncoding.EncodeToString(key))

	if r := localRun(t, env, "", "init"); r.code != 0 {
		t.Fatalf("init exit %d: %s", r.code, r.stderr)
	}

	// Non-local vaults reject generate with exit 2.
	for _, name := range []string{"remote", "sync"} {
		if r := localRun(t, env, "", "generate", "bad-"+name, "--vault", name); r.code != 2 || !strings.Contains(r.stderr, "only supported on local vaults") {
			t.Fatalf("generate on %s: exit %d %q", name, r.code, r.stderr)
		}
	}

	// Generate a secret via CLI (stdin must be ignored).
	r := localRun(t, env, "stdin-must-be-ignored", "generate", "api-tok",
		"--description", "generated token",
		"--expect-command", filepath.Base(helperBin),
		"--length", "24",
		"--charset", "full",
	)
	if r.code != 0 || r.stdout != "Generated local/api-tok\n" || r.stderr != "" {
		t.Fatalf("generate secret: exit=%d out=%q err=%q", r.code, r.stdout, r.stderr)
	}

	// Generate a login entry with --json receipt.
	rl := localRun(t, env, "", "generate", "db-login",
		"--type", "login",
		"--username", "admin",
		"--url", "https://db.example.test",
		"--length", "20",
		"--charset", "alnum",
		"--json",
	)
	if rl.code != 0 || rl.stderr != "" {
		t.Fatalf("generate login: exit=%d out=%q err=%q", rl.code, rl.stdout, rl.stderr)
	}
	var receipt map[string]any
	if err := json.Unmarshal([]byte(rl.stdout), &receipt); err != nil {
		t.Fatalf("decode generate json %q: %v", rl.stdout, err)
	}
	if len(receipt) != 3 || receipt["action"] != "generate" || receipt["vault"] != "local" || receipt["ref"] != "db-login" {
		t.Fatalf("unexpected generate JSON receipt: %q", rl.stdout)
	}

	// Open the vault directly to inspect masked metadata and plaintext without
	// exposing anything to stdout/stderr.
	vault, err := local.Open(filepath.Join(home, "local.db"), key)
	if err != nil {
		t.Fatal(err)
	}
	defer vault.Close()
	ctx := context.Background()

	ms, err := vault.Stat(ctx, "api-tok")
	if err != nil {
		t.Fatal(err)
	}
	if ms.Masked != "***" || ms.Bytes != 24 || ms.Description != "generated token" {
		t.Fatalf("unexpected generated secret meta: %+v", ms)
	}
	var secretVal []byte
	if err := vault.Use(ctx, "api-tok", func(v []byte) error {
		secretVal = append([]byte(nil), v...)
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if len(secretVal) != 24 || string(secretVal) == "stdin-must-be-ignored" {
		t.Fatalf("unexpected generated secret value")
	}

	// Conflict must fail without modifying the existing secret.
	rc := localRun(t, env, "", "generate", "api-tok", "--description", "overwrite-attempt")
	if rc.code != 1 || !strings.Contains(rc.stderr, "already exists") {
		t.Fatalf("conflict generate: exit=%d out=%q err=%q", rc.code, rc.stdout, rc.stderr)
	}
	ms2, err := vault.Stat(ctx, "api-tok")
	if err != nil {
		t.Fatal(err)
	}
	if ms2.Description != "generated token" || ms2.Masked != "***" {
		t.Fatalf("conflict modified metadata: %+v", ms2)
	}
	if err := vault.Use(ctx, "api-tok", func(v []byte) error {
		if !bytes.Equal(v, secretVal) {
			t.Fatal("conflict modified value")
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}

	// Verify generated secret injects normally via keyref exec and is redacted.
	re := localRun(t, env, "", "exec", "--env", "K=api-tok", "--", helperBin, "print-env")
	if re.code != 0 || !strings.Contains(re.stdout, "K=<redacted:api-tok>") {
		t.Fatalf("exec generated secret: exit=%d out=%q err=%q", re.code, re.stdout, re.stderr)
	}
	if strings.Contains(re.stdout, string(secretVal)) || strings.Contains(re.stderr, string(secretVal)) {
		t.Fatal("exec leaked generated secret")
	}

	// Verify generated login injects normally via --stdin-login and is redacted.
	var loginPass []byte
	if err := vault.UseLogin(ctx, "db-login", func(u, v []byte) error {
		if string(u) != "admin" {
			t.Fatalf("unexpected username %q", u)
		}
		loginPass = append([]byte(nil), v...)
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	digest := sha256.Sum256(append([]byte("admin\n"), append(loginPass, '\n')...))
	rlExec := localRun(t, env, "", "exec", "--stdin-login", "db-login", "--", helperBin, "login", hex.EncodeToString(digest[:]))
	if rlExec.code != 0 || rlExec.stdout != "***\n***\n" {
		t.Fatalf("exec generated login: exit=%d out=%q err=%q", rlExec.code, rlExec.stdout, rlExec.stderr)
	}
	if strings.Contains(rl.stdout, string(loginPass)) || strings.Contains(rl.stdout, "20") {
		t.Fatal("generate login receipt leaked password or length")
	}

	// Verify get/list show masked "***" and never plaintext.
	rg := localRun(t, env, "", "get", "api-tok", "--json")
	if rg.code != 0 || !strings.Contains(rg.stdout, `"masked":"***"`) || strings.Contains(rg.stdout, string(secretVal)) {
		t.Fatalf("get generated secret: exit=%d out=%q err=%q", rg.code, rg.stdout, rg.stderr)
	}

	// MCP generate on local vault works, returns only action/vault/ref, and rejects conflicts.
	m := startLocalMCP(t, env)
	mcpOut := mcpText(t, m.tool(t, "generate", map[string]any{
		"ref":         "mcp-gen",
		"description": "from mcp",
		"length":      18,
		"charset":     "alnum",
	}))
	var mcpReceipt map[string]any
	if err := json.Unmarshal([]byte(mcpOut), &mcpReceipt); err != nil {
		t.Fatalf("decode mcp generate %q: %v", mcpOut, err)
	}
	if len(mcpReceipt) != 3 || mcpReceipt["action"] != "generate" || mcpReceipt["vault"] != "local" || mcpReceipt["ref"] != "mcp-gen" {
		t.Fatalf("unexpected mcp generate receipt: %q", mcpOut)
	}
	mm, err := vault.Stat(ctx, "mcp-gen")
	if err != nil {
		t.Fatal(err)
	}
	if mm.Masked != "***" || mm.Bytes != 18 {
		t.Fatalf("unexpected mcp-gen meta: %+v", mm)
	}
	if err := vault.Use(ctx, "mcp-gen", func(v []byte) error {
		if len(v) != 18 || strings.Contains(mcpOut, string(v)) || strings.Contains(mcpOut, "18") || strings.Contains(mcpOut, "***") {
			t.Fatal("mcp generate leaked plaintext, length, or mask")
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	mcpConflict := mcpText(t, m.tool(t, "generate", map[string]any{"ref": "mcp-gen"}))
	if !strings.Contains(mcpConflict, `"exit_code":1`) || !strings.Contains(mcpConflict, "already exists") {
		t.Fatalf("mcp generate conflict: %q", mcpConflict)
	}
}
