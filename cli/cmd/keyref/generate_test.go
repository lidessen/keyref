package main

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"strings"
	"testing"

	"github.com/lidessen/keyref/cli/internal/config"
	"github.com/lidessen/keyref/cli/internal/source"
	"github.com/lidessen/keyref/lib/exitcode"
)

func TestGenerateCLISecretLoginAndConflict(t *testing.T) {
	sshTestVault(t)

	// Text output receipt; stdin content must be ignored.
	out, stderr := sshTestInvoke(t, []byte("ignored-stdin-value"), 0, "generate", "api-key", "--description", "generated key")
	if out != "Generated local/api-key\n" || stderr != "" {
		t.Fatalf("generate text output = (%q, %q)", out, stderr)
	}

	p, err := config.Resolve()
	if err != nil {
		t.Fatal(err)
	}
	spec, err := source.Resolve(p, "local")
	if err != nil {
		t.Fatal(err)
	}
	vault, err := openLocal(p, spec)
	if err != nil {
		t.Fatal(err)
	}
	m, err := vault.Stat(context.Background(), "api-key")
	if err != nil {
		vault.Close()
		t.Fatal(err)
	}
	if m.Masked != "***" || m.Description != "generated key" || m.Bytes != 16 {
		vault.Close()
		t.Fatalf("unexpected meta after generate: %+v", m)
	}
	var firstVal []byte
	if err := vault.Use(context.Background(), "api-key", func(v []byte) error {
		firstVal = append([]byte(nil), v...)
		return nil
	}); err != nil {
		vault.Close()
		t.Fatal(err)
	}
	vault.Close()
	if len(firstVal) != 16 || string(firstVal) == "ignored-stdin-value" {
		t.Fatalf("unexpected generated value length=%d", len(firstVal))
	}
	if strings.Contains(out, string(firstVal)) || strings.Contains(stderr, string(firstVal)) {
		t.Fatal("generate leaked plaintext")
	}

	// Conflict must fail without modifying existing entry.
	out, stderr = sshTestInvoke(t, nil, 1, "generate", "api-key", "--description", "new desc")
	if out != "" || !strings.Contains(stderr, "already exists") {
		t.Fatalf("conflict generate = (%q, %q)", out, stderr)
	}
	vault, err = openLocal(p, spec)
	if err != nil {
		t.Fatal(err)
	}
	m2, err := vault.Stat(context.Background(), "api-key")
	if err != nil {
		vault.Close()
		t.Fatal(err)
	}
	if m2.Description != "generated key" || m2.Masked != "***" {
		vault.Close()
		t.Fatalf("conflict modified meta: %+v", m2)
	}
	if err := vault.Use(context.Background(), "api-key", func(v []byte) error {
		if !bytes.Equal(v, firstVal) {
			t.Fatal("conflict modified value")
		}
		return nil
	}); err != nil {
		vault.Close()
		t.Fatal(err)
	}
	vault.Close()

	// JSON output receipt must carry only action, vault, ref.
	out, stderr = sshTestInvoke(t, nil, 0, "generate", "app-login", "--type", "login", "--username", "alice", "--url", "https://example.test", "--length", "24", "--charset", "alnum", "--json")
	if stderr != "" {
		t.Fatalf("generate login json stderr = %q", stderr)
	}
	var receipt map[string]any
	if err := json.Unmarshal([]byte(out), &receipt); err != nil {
		t.Fatalf("decode receipt %q: %v", out, err)
	}
	if len(receipt) != 3 || receipt["action"] != "generate" || receipt["vault"] != "local" || receipt["ref"] != "app-login" {
		t.Fatalf("unexpected JSON receipt: %q", out)
	}

	vault, err = openLocal(p, spec)
	if err != nil {
		t.Fatal(err)
	}
	defer vault.Close()
	ml, err := vault.Stat(context.Background(), "app-login")
	if err != nil {
		t.Fatal(err)
	}
	if ml.Type != "login" || ml.Username != "alice" || ml.URL != "https://example.test" || ml.Masked != "***" || ml.Bytes != 24 {
		t.Fatalf("unexpected login meta: %+v", ml)
	}
	if err := vault.UseLogin(context.Background(), "app-login", func(u, v []byte) error {
		if string(u) != "alice" || len(v) != 24 {
			t.Fatalf("unexpected login payload lengths u=%d v=%d", len(u), len(v))
		}
		if strings.Contains(out, string(v)) || strings.Contains(out, "24") || strings.Contains(out, "***") {
			t.Fatal("JSON receipt leaked value, length, or mask")
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
}

func TestGenerateCLIValidationAndNonLocalRejection(t *testing.T) {
	for _, tc := range []struct {
		name string
		args []string
		want string
	}{
		{"invalid ref", []string{"generate", "BadRef"}, "invalid ref"},
		{"ssh type", []string{"generate", "k", "--type", "ssh"}, "not supported by generate"},
		{"passkey type", []string{"generate", "k", "--type", "passkey"}, "not supported by generate"},
		{"unknown type", []string{"generate", "k", "--type", "other"}, "type must be secret or login"},
		{"secret with username", []string{"generate", "k", "--type", "secret", "--username", "alice"}, "cannot be combined"},
		{"secret with empty username", []string{"generate", "k", "--username", ""}, "cannot be combined"},
		{"secret with url", []string{"generate", "k", "--url", "https://example.test"}, "cannot be combined"},
		{"login missing username", []string{"generate", "k", "--type", "login"}, "username is required"},
		{"login empty username", []string{"generate", "k", "--type", "login", "--username", ""}, "username is required"},
		{"login crlf username", []string{"generate", "k", "--type", "login", "--username", "a\nb"}, "must not contain CR, LF, or NUL"},
		{"length 0", []string{"generate", "k", "--length", "0"}, "between 8 and 128"},
		{"length 7", []string{"generate", "k", "--length", "7"}, "between 8 and 128"},
		{"length 129", []string{"generate", "k", "--length", "129"}, "between 8 and 128"},
		{"bad charset", []string{"generate", "k", "--charset", "hex"}, "charset must be"},
		{"raw rejected", []string{"generate", "k", "--raw"}, "unknown flag: --raw"},
		{"replace rejected", []string{"generate", "k", "--replace"}, "unknown flag: --replace"},
		{"overwrite rejected", []string{"generate", "k", "--overwrite"}, "unknown flag: --overwrite"},
		{"sync rejected", []string{"generate", "k", "--vault", "sync"}, "only supported on local vaults"},
		{"remote rejected", []string{"generate", "k", "--vault", "remote"}, "only supported on local vaults"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			isolatedEnv(t)
			code, out, stderr := invokeDispatch(t, tc.args...)
			if code != 2 || out != "" || !strings.Contains(stderr, tc.want) {
				t.Fatalf("%v: exit=%d out=%q stderr=%q (want %q)", tc.args, code, out, stderr, tc.want)
			}
		})
	}
}

func TestMCPGenerateLocalAndSync(t *testing.T) {
	mcpTestEnv(t)

	// Sync session: generate must be hidden in tools/list and rejected on call.
	syncSrv := mcpSession(t, source.SyncName)
	resp, _ := mcpRoundTrip(t, syncSrv, `{"jsonrpc":"2.0","id":1,"method":"tools/list"}`)
	result := resp.Result.(map[string]any)
	for _, tl := range result["tools"].([]any) {
		if tl.(map[string]any)["name"] == "generate" {
			t.Fatal("generate tool must be hidden on sync sessions")
		}
	}
	resp, _ = mcpRoundTrip(t, syncSrv, `{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"generate","arguments":{"ref":"db-pass"}}}`)
	errText := mcpText(t, resp)
	if !strings.Contains(errText, `"exit_code":2`) || !strings.Contains(errText, "only supported on local vaults") {
		t.Fatalf("sync generate rejection: %q", errText)
	}

	// Local session: tools/list includes generate.
	spec := mcpInitLocal(t)
	localSrv := mcpSession(t, "")
	resp, _ = mcpRoundTrip(t, localSrv, `{"jsonrpc":"2.0","id":3,"method":"tools/list"}`)
	result = resp.Result.(map[string]any)
	found := false
	for _, tl := range result["tools"].([]any) {
		m := tl.(map[string]any)
		if m["name"] == "generate" {
			found = true
			desc := m["description"].(string)
			if !strings.Contains(desc, "ref") || !strings.Contains(strings.ToUpper(desc), "NEVER") {
				t.Fatalf("generate description missing ref-not-secret guidance: %q", desc)
			}
		}
	}
	if !found {
		t.Fatal("generate tool missing on local session")
	}

	// Valid generate call returns compact JSON with only action/vault/ref.
	resp, _ = mcpRoundTrip(t, localSrv, `{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"generate","arguments":{"ref":"db-pass","description":"db root","length":20,"charset":"alnum"}}}`)
	text := mcpResultText(t, resp)
	var receipt map[string]any
	if err := json.Unmarshal([]byte(text), &receipt); err != nil {
		t.Fatalf("decode generate result %q: %v", text, err)
	}
	if len(receipt) != 3 || receipt["action"] != "generate" || receipt["vault"] != "local" || receipt["ref"] != "db-pass" {
		t.Fatalf("unexpected MCP generate receipt: %q", text)
	}

	p, err := config.Resolve()
	if err != nil {
		t.Fatal(err)
	}
	vault, err := openLocal(p, spec)
	if err != nil {
		t.Fatal(err)
	}
	m, err := vault.Stat(context.Background(), "db-pass")
	if err != nil {
		vault.Close()
		t.Fatal(err)
	}
	if m.Masked != "***" || m.Bytes != 20 {
		vault.Close()
		t.Fatalf("unexpected meta: %+v", m)
	}
	if err := vault.Use(context.Background(), "db-pass", func(v []byte) error {
		if len(v) != 20 || strings.Contains(text, string(v)) || strings.Contains(text, "20") || strings.Contains(text, "***") {
			t.Fatal("MCP generate leaked secret, length, or mask")
		}
		return nil
	}); err != nil {
		vault.Close()
		t.Fatal(err)
	}
	vault.Close()

	// Conflict returns standard MCP tool error.
	resp, _ = mcpRoundTrip(t, localSrv, `{"jsonrpc":"2.0","id":5,"method":"tools/call","params":{"name":"generate","arguments":{"ref":"db-pass"}}}`)
	errText = mcpText(t, resp)
	if !strings.Contains(errText, `"exit_code":1`) || !strings.Contains(errText, "already exists") {
		t.Fatalf("conflict MCP generate: %q", errText)
	}

	// Forbidden extra arguments must be rejected.
	for _, args := range []string{
		`{"ref":"x","vault":"local"}`,
		`{"ref":"x","allow_argv":true}`,
		`{"ref":"x","allow_host":["example.com"]}`,
		`{"ref":"x","expected_commands":["curl"]}`,
		`{"ref":"x","overwrite":true}`,
		`{"ref":"x","length":0}`,
		`{"ref":"x","charset":""}`,
		`{"ref":"x","type":"ssh"}`,
	} {
		resp, _ = mcpRoundTrip(t, localSrv, `{"jsonrpc":"2.0","id":6,"method":"tools/call","params":{"name":"generate","arguments":`+args+`}}`)
		errText = mcpText(t, resp)
		if !strings.Contains(errText, `"exit_code":2`) {
			t.Fatalf("args %s should fail with exit_code 2, got %q", args, errText)
		}
	}

	// Lock enforcement returns exit 12.
	if err := os.WriteFile(p.LockFile, []byte("1\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	resp, _ = mcpRoundTrip(t, localSrv, `{"jsonrpc":"2.0","id":7,"method":"tools/call","params":{"name":"generate","arguments":{"ref":"after-lock"}}}`)
	errText = mcpText(t, resp)
	if !strings.Contains(errText, fmtExitCode(exitcode.SessionLocked)) {
		t.Fatalf("locked MCP generate: %q", errText)
	}
}

func fmtExitCode(code int) string {
	b, _ := json.Marshal(code)
	return `"exit_code":` + string(b)
}
