package main

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"strings"
	"testing"

	"github.com/lidessen/keyref/cli/internal/config"
	"github.com/lidessen/keyref/cli/internal/meta"
	"github.com/lidessen/keyref/cli/internal/source"
	"github.com/lidessen/keyref/lib/exitcode"
	"github.com/lidessen/keyref/lib/local"
	"github.com/lidessen/keyref/lib/passkey"
	keycrypto "github.com/lidessen/keyref/proto/crypto"
	"github.com/lidessen/keyref/proto/remote"
)

func addTestPasskey(t *testing.T, p config.Paths, ref, rpID, confirm string) (privB64 string) {
	t.Helper()
	spec, err := source.Resolve(p, "local")
	if err != nil {
		t.Fatal(err)
	}
	vault, err := openLocal(p, spec)
	if err != nil {
		t.Fatal(err)
	}
	defer vault.Close()
	chal := make([]byte, 32)
	if _, err := rand.Read(chal); err != nil {
		t.Fatal(err)
	}
	res, err := passkey.CreateCredential(passkey.CreateRequest{
		RPID:      rpID,
		Origin:    "https://" + rpID,
		Challenge: base64.RawURLEncoding.EncodeToString(chal),
		Algorithm: passkey.AlgES256,
	})
	if err != nil {
		t.Fatal(err)
	}
	privB64 = base64.StdEncoding.EncodeToString(res.PrivateKey)
	defer keycrypto.WipeKey(res.PrivateKey)
	if _, err := vault.PutPasskey(context.Background(), ref, local.PutPasskeyOptions{
		Description:  "Test passkey for " + rpID,
		CredentialID: res.CredentialID,
		RPID:         res.RPID,
		RPName:       "Example RP",
		UserHandle:   []byte("user-handle"),
		UserName:     "alice@" + rpID,
		Algorithm:    res.Algorithm,
		PublicKey:    res.PublicKeyCOSE,
		PrivateKey:   res.PrivateKey,
		Confirm:      confirm,
	}); err != nil {
		t.Fatal(err)
	}
	return privB64
}

func TestPasskeyCLILifecycleAndMetadataOnly(t *testing.T) {
	sshTestVault(t)
	p, err := config.Resolve()
	if err != nil {
		t.Fatal(err)
	}
	privB64 := addTestPasskey(t, p, "gh-pk", "github.com", "")
	addTestPasskey(t, p, "ex-pk", "example.com", local.PasskeyConfirmAlways)
	sshTestInvoke(t, []byte("ordinary-secret-value\n"), 0, "set", "plain-key")

	// passkey list --json returns only passkeys, no private key material, injectable=false.
	out, _ := sshTestInvoke(t, nil, 0, "passkey", "list", "--json")
	if strings.Contains(out, privB64) || strings.Contains(out, "plain-key") {
		t.Fatalf("passkey list leaked private key or included non-passkey: %s", out)
	}
	var entries []meta.Entry
	if err := json.Unmarshal([]byte(out), &entries); err != nil {
		t.Fatalf("invalid passkey list JSON: %v\n%s", err, out)
	}
	if len(entries) != 2 {
		t.Fatalf("passkey list count = %d, want 2", len(entries))
	}
	for _, e := range entries {
		if e.Type != "passkey" || e.Injectable || e.Masked != "***" || e.Passkey == nil || e.Passkey.SignCount != 0 {
			t.Fatalf("unexpected passkey entry: %+v", e)
		}
	}

	// passkey list --rp-id filters cleanly.
	filtered, _ := sshTestInvoke(t, nil, 0, "passkey", "list", "--rp-id", "github.com", "--json")
	if !strings.Contains(filtered, "gh-pk") || strings.Contains(filtered, "ex-pk") {
		t.Fatalf("passkey list --rp-id unexpected output: %s", filtered)
	}

	// Shared list --type passkey --url github.com also matches RP ID.
	sharedList, _ := sshTestInvoke(t, nil, 0, "list", "--type", "passkey", "--url", "github.com", "--json")
	if !strings.Contains(sharedList, "gh-pk") || strings.Contains(sharedList, "ex-pk") {
		t.Fatalf("list --type passkey --url unexpected output: %s", sharedList)
	}

	// passkey get --json shows metadata only, confirm=never default, no private key.
	gotOut, _ := sshTestInvoke(t, nil, 0, "passkey", "get", "gh-pk", "--json")
	if strings.Contains(gotOut, privB64) {
		t.Fatal("passkey get leaked private key")
	}
	var got meta.Entry
	if err := json.Unmarshal([]byte(gotOut), &got); err != nil {
		t.Fatalf("invalid passkey get JSON: %v", err)
	}
	if got.Passkey == nil || got.Passkey.RPID != "github.com" || got.Passkey.Confirm != "never" || got.Passkey.SignCount != 0 || got.Injectable {
		t.Fatalf("unexpected passkey get entry: %+v", got)
	}

	// passkey get text output includes RP ID / Confirm / Sign count without private key.
	textOut, _ := sshTestInvoke(t, nil, 0, "passkey", "get", "ex-pk")
	if strings.Contains(textOut, privB64) || !strings.Contains(textOut, "example.com") || !strings.Contains(textOut, "always") {
		t.Fatalf("unexpected passkey get text: %s", textOut)
	}

	// passkey rename preserves metadata and keeps signing intact.
	sshTestInvoke(t, nil, 0, "passkey", "rename", "gh-pk", "gh-pk-v2")
	sshTestInvoke(t, nil, exitcode.UnknownRef, "passkey", "get", "gh-pk")
	renamedOut, _ := sshTestInvoke(t, nil, 0, "passkey", "get", "gh-pk-v2", "--json")
	if !strings.Contains(renamedOut, `"rp_id":"github.com"`) {
		t.Fatalf("renamed passkey lost metadata: %s", renamedOut)
	}

	// passkey commands reject non-passkey refs and non-local vaults.
	sshTestInvoke(t, nil, exitcode.InjectionInvalid, "passkey", "get", "plain-key")
	sshTestInvoke(t, nil, exitcode.InjectionInvalid, "passkey", "rename", "plain-key", "plain-key-2")
	sshTestInvoke(t, nil, exitcode.InjectionInvalid, "passkey", "delete", "plain-key")
	sshTestInvoke(t, nil, 2, "passkey", "list", "--vault", "sync")
	sshTestInvoke(t, nil, 2, "passkey", "list", "--vault", "remote")
	sshTestInvoke(t, nil, 2, "set", "bad-pk", "--type", "passkey")

	// passkey delete removes the entry.
	sshTestInvoke(t, nil, 0, "passkey", "delete", "gh-pk-v2")
	sshTestInvoke(t, nil, exitcode.UnknownRef, "passkey", "get", "gh-pk-v2")
}

func TestPasskeyGuards2And3_RevealAndExecRefusedCLIAndMCP(t *testing.T) {
	sshTestVault(t)
	p, err := config.Resolve()
	if err != nil {
		t.Fatal(err)
	}
	privB64 := addTestPasskey(t, p, "locked-pk", "example.com", local.PasskeyConfirmNever)

	// Guard 2: get --reveal must refuse passkey immediately with exit 10 (even without TTY).
	out, stderr := sshTestInvoke(t, nil, exitcode.PolicyRejection, "get", "locked-pk", "--reveal")
	if strings.Contains(out, privB64) || strings.Contains(stderr, privB64) || !strings.Contains(stderr, "cannot be revealed") {
		t.Fatalf("get --reveal unexpected output=%q stderr=%q", out, stderr)
	}

	// Guard 3: exec (env, stdin, dry-run) must refuse passkey with exit 10.
	for _, args := range [][]string{
		{"exec", "--env", "PK=locked-pk", "--", "true"},
		{"exec", "--stdin", "locked-pk", "--", "true"},
		{"exec", "--dry-run", "--env", "PK=locked-pk", "--", "true"},
	} {
		out, stderr = sshTestInvoke(t, nil, exitcode.PolicyRejection, args...)
		if strings.Contains(out, privB64) || strings.Contains(stderr, privB64) || !strings.Contains(stderr, "cannot be injected") {
			t.Fatalf("%v unexpected output=%q stderr=%q", args, out, stderr)
		}
	}

	// MCP list/get serve metadata with injectable=false; MCP exec refuses passkey with exit_code 10.
	mcpOKText := func(resp mcpResponse) string {
		t.Helper()
		if resp.Error != nil {
			t.Fatalf("unexpected MCP RPC error: %+v", resp.Error)
		}
		res, _ := resp.Result.(map[string]any)
		if res["isError"] == true {
			t.Fatalf("unexpected MCP tool error: %+v", res)
		}
		content, _ := res["content"].([]any)
		if len(content) == 0 {
			t.Fatalf("empty MCP content: %+v", res)
		}
		first, _ := content[0].(map[string]any)
		text, _ := first["text"].(string)
		return text
	}
	srv := mcpSession(t, "local")
	listResp, listRaw := mcpRoundTrip(t, srv, `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"list","arguments":{"type":"passkey","url":"example.com"}}}`)
	listText := mcpOKText(listResp)
	if !strings.Contains(listText, "locked-pk") || strings.Contains(listRaw, privB64) || !strings.Contains(listText, `"injectable":false`) {
		t.Fatalf("MCP list passkey unexpected: %s", listRaw)
	}
	getResp, getRaw := mcpRoundTrip(t, srv, `{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"get","arguments":{"ref":"locked-pk"}}}`)
	getText := mcpOKText(getResp)
	if !strings.Contains(getText, `"rp_id"`) || strings.Contains(getRaw, privB64) || !strings.Contains(getText, `"injectable":false`) {
		t.Fatalf("MCP get passkey unexpected: %s", getRaw)
	}
	execResp, execRaw := mcpRoundTrip(t, srv, `{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"exec","arguments":{"argv":["true"],"env":{"PK":"locked-pk"}}}}`)
	text := mcpText(t, execResp)
	if !strings.Contains(text, `"exit_code":10`) || strings.Contains(execRaw, privB64) {
		t.Fatalf("MCP exec passkey unexpected: %s", execRaw)
	}
}

func TestPasskeyGuard4_PushRefusesExplicitAndPushAllSkips(t *testing.T) {
	p := remoteTestPaths(t)
	t.Setenv(config.EnvServer, remoteTestOrigin)
	t.Setenv("KEYREF_LOCAL_MASTER", base64.StdEncoding.EncodeToString(make([]byte, 32)))
	mcpInitLocal(t)

	// Store a fake signed-in remote session.
	c, err := newRemoteClient(p)
	if err != nil {
		t.Fatal(err)
	}
	ks, err := secretStoreOrError()
	if err != nil {
		t.Fatal(err)
	}
	rawSess, err := json.Marshal(remote.Session{
		Token:    strings.Repeat("cd", 32),
		VaultKey: make([]byte, 32),
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := ks.Set(remoteKeyringService, c.keyringSlot(p), string(rawSess)); err != nil {
		t.Fatal(err)
	}

	mockRemoteTransport(t, func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodGet && r.URL.Path == remote.Path+"items" {
			json.NewEncoder(w).Encode([]remote.Item{})
			return
		}
		t.Errorf("unexpected remote request: %s %s", r.Method, r.URL.Path)
		w.WriteHeader(http.StatusInternalServerError)
	})

	spec, err := source.Resolve(p, "local")
	if err != nil {
		t.Fatal(err)
	}
	vault, err := openLocal(p, spec)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := vault.Put(context.Background(), "api-token", []byte("synthetic-token-12345"), local.PutOptions{}); err != nil {
		t.Fatal(err)
	}
	vault.Close()
	addTestPasskey(t, p, "my-passkey", "example.com", local.PasskeyConfirmNever)

	// Explicit push refuses passkey with exit 10.
	code, _ := remoteCommandOutput(t, func() int {
		return dispatch("push", []string{"--from", "local", "--dry-run", "my-passkey"})
	})
	if code != exitcode.PolicyRejection {
		t.Fatalf("explicit push passkey exit = %d, want %d", code, exitcode.PolicyRejection)
	}

	// push --all --overwrite --dry-run skips passkey and plans ordinary secret.
	code, out := remoteCommandOutput(t, func() int {
		return dispatch("push", []string{"--from", "local", "--all", "--overwrite", "--dry-run", "--json"})
	})
	if code != 0 {
		t.Fatalf("push --all --dry-run exit = %d, out = %s", code, out)
	}
	var receipt batchReceipt
	if err := json.Unmarshal([]byte(out), &receipt); err != nil {
		t.Fatalf("invalid push --all JSON: %v\n%s", err, out)
	}
	if receipt.Summary["create"] != 1 || receipt.Summary["skip"] != 1 {
		t.Fatalf("unexpected push --all summary: %+v", receipt)
	}
	statuses := map[string]string{}
	for _, it := range receipt.Items {
		statuses[it.Ref] = it.Status
	}
	if statuses["api-token"] != "create" || statuses["my-passkey"] != "skip" {
		t.Fatalf("unexpected push --all statuses: %+v", statuses)
	}
}
