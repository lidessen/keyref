package main

import (
	"encoding/json"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/lidessen/keyref/cli/internal/config"
	"github.com/lidessen/keyref/cli/internal/source"
	"github.com/lidessen/keyref/lib/local"
	"github.com/lidessen/keyref/proto/remote"
)

func TestUnifiedWriteReceiptsAndLockStdout(t *testing.T) {
	home, _ := isolatedEnv(t)
	if old, ok := os.LookupEnv("KEYREF_LOCAL_MASTER"); ok {
		t.Cleanup(func() { _ = os.Setenv("KEYREF_LOCAL_MASTER", old) })
		_ = os.Unsetenv("KEYREF_LOCAL_MASTER")
	}
	altPath := filepath.Join(home, "work.db")

	// init
	out, stderr := sshTestInvoke(t, nil, 0, "init")
	if out != "Initialized local\n" || stderr != "" {
		t.Fatalf("init text = (%q, %q)", out, stderr)
	}
	// vault add
	out, stderr = sshTestInvoke(t, nil, 0, "vault", "add", "work", "--path", altPath, "--json")
	if out != `{"action":"add","vault":"work","path":"`+altPath+`"}`+"\n" {
		t.Fatalf("vault add --json = %q (stderr %q)", out, stderr)
	}
	// init --json
	out, stderr = sshTestInvoke(t, nil, 0, "init", "--vault", "work", "--json")
	if out != `{"action":"init","vault":"work"}`+"\n" || stderr != "" {
		t.Fatalf("init --json = (%q, %q)", out, stderr)
	}
	// vault list --json
	out, stderr = sshTestInvoke(t, nil, 0, "vault", "list", "--json")
	var vaults []vaultInfo
	if err := json.Unmarshal([]byte(out), &vaults); err != nil || len(vaults) < 2 || stderr != "" {
		t.Fatalf("vault list --json = %q (%v, stderr %q)", out, err, stderr)
	}
	if strings.Contains(out, "\n  ") {
		t.Fatalf("vault list --json must be compact single-line: %q", out)
	}
	// vault default query --json
	out, stderr = sshTestInvoke(t, nil, 0, "vault", "default", "--json")
	if out != `{"vault":"local"}`+"\n" || stderr != "" {
		t.Fatalf("vault default --json = (%q, %q)", out, stderr)
	}
	// vault default set --json
	out, stderr = sshTestInvoke(t, nil, 0, "vault", "default", "work", "--json")
	if out != `{"action":"default","vault":"work"}`+"\n" || stderr != "" {
		t.Fatalf("vault default set --json = (%q, %q)", out, stderr)
	}
	out, stderr = sshTestInvoke(t, nil, 0, "vault", "default", "local")
	if out != "Default vault set to local\n" || stderr != "" {
		t.Fatalf("vault default set text = (%q, %q)", out, stderr)
	}
	// set (create and overwrite produce identical upsert receipt)
	const secretVal = "synthetic-receipt-secret-value"
	for _, attempt := range []string{"create", "overwrite"} {
		out, stderr = sshTestInvoke(t, []byte(secretVal), 0, "set", "api-key", "--json")
		if out != `{"action":"set","vault":"local","ref":"api-key"}`+"\n" || stderr != "" {
			t.Fatalf("set (%s) --json = (%q, %q)", attempt, out, stderr)
		}
		if strings.Contains(out+stderr, secretVal) {
			t.Fatal("set leaked secret value")
		}
	}
	// rename
	out, stderr = sshTestInvoke(t, nil, 0, "rename", "api-key", "api-key-v2", "--json")
	if out != `{"action":"rename","vault":"local","ref":"api-key","new_ref":"api-key-v2"}`+"\n" || stderr != "" {
		t.Fatalf("rename --json = (%q, %q)", out, stderr)
	}
	out, stderr = sshTestInvoke(t, nil, 0, "rename", "api-key-v2", "api-key")
	if out != "Renamed local/api-key-v2 to api-key\n" || stderr != "" {
		t.Fatalf("rename text = (%q, %q)", out, stderr)
	}
	// delete
	out, stderr = sshTestInvoke(t, nil, 0, "delete", "api-key", "--json")
	if out != `{"action":"delete","vault":"local","ref":"api-key"}`+"\n" || stderr != "" {
		t.Fatalf("delete --json = (%q, %q)", out, stderr)
	}
	// lock / unlock write to stdout, not stderr
	out, stderr = sshTestInvoke(t, nil, 0, "lock")
	if out != "Locked\n" || stderr != "" {
		t.Fatalf("lock text = (%q, %q)", out, stderr)
	}
	out, stderr = sshTestInvoke(t, nil, 0, "lock", "--json")
	if out != `{"action":"lock"}`+"\n" || stderr != "" {
		t.Fatalf("lock --json = (%q, %q)", out, stderr)
	}
	out, stderr = sshTestInvoke(t, nil, 0, "unlock")
	if out != "Unlocked\n" || stderr != "" {
		t.Fatalf("unlock text = (%q, %q)", out, stderr)
	}
	out, stderr = sshTestInvoke(t, nil, 0, "unlock", "--json")
	if out != `{"action":"unlock"}`+"\n" || stderr != "" {
		t.Fatalf("unlock --json = (%q, %q)", out, stderr)
	}
	// vault remove
	out, stderr = sshTestInvoke(t, nil, 0, "vault", "remove", "work", "--json")
	if out != `{"action":"remove","vault":"work"}`+"\n" {
		t.Fatalf("vault remove --json = %q (stderr %q)", out, stderr)
	}
}

func TestStatusNameDeduplicationAndJSON(t *testing.T) {
	home, _ := isolatedEnv(t)
	sshTestInvoke(t, nil, 0, "init")
	sshTestInvoke(t, nil, 0, "vault", "add", "work", "--path", filepath.Join(home, "work.db"))
	sshTestInvoke(t, nil, 0, "init", "--vault", "work")

	out, _ := sshTestInvoke(t, nil, 0, "status", "--vault", "local")
	if !strings.HasPrefix(out, "vault: local\n") {
		t.Fatalf("redundant (local) should be omitted: %q", out)
	}
	out, _ = sshTestInvoke(t, nil, 0, "status", "--vault", "work")
	if !strings.HasPrefix(out, "vault: work (local)\n") {
		t.Fatalf("non-matching kind should be shown: %q", out)
	}
	out, _ = sshTestInvoke(t, nil, 0, "status", "--all", "--json")
	var statuses []vaultStatus
	if err := json.Unmarshal([]byte(out), &statuses); err != nil {
		t.Fatalf("invalid status JSON %q: %v", out, err)
	}
	if len(statuses) < 3 {
		t.Fatalf("expected at least 3 statuses, got %+v", statuses)
	}
	if strings.Contains(out, "\n  ") {
		t.Fatalf("status JSON must be compact single-line: %q", out)
	}
	if statuses[0].Locked == nil {
		t.Fatalf("local status must always emit locked boolean: %+v", statuses[0])
	}
	foundLocal, foundWork := false, false
	for _, st := range statuses {
		switch st.Vault {
		case "local":
			foundLocal = st.Kind == "local" && st.Locked != nil
		case "work":
			foundWork = st.Kind == "local" && st.Locked != nil
		}
	}
	if !foundLocal || !foundWork {
		t.Fatalf("status JSON labels/fields mismatch text labels: %+v", statuses)
	}
	out, _ = sshTestInvoke(t, nil, 0, "status", "--vault", "work")
	if !strings.Contains(out, "vault: work (local)\n") || !strings.Contains(out, "path: ") {
		t.Fatalf("status text labels must match JSON fields: %q", out)
	}
}

func TestListAllJSONIntersection(t *testing.T) {
	home, _ := isolatedEnv(t)
	sshTestInvoke(t, nil, 0, "init")
	sshTestInvoke(t, []byte(localSecret), 0, "set", "shared", "--vault", "local")
	sshTestInvoke(t, nil, 0, "vault", "add", "work", "--path", filepath.Join(home, "work.db"))
	sshTestInvoke(t, nil, 0, "init", "--vault", "work")
	sshTestInvoke(t, []byte(localSecret), 0, "set", "shared", "--vault", "work")

	out, stderr := sshTestInvoke(t, nil, 0, "list", "--all", "--json")
	if stderr != "" {
		t.Fatalf("list --all --json stderr = %q", stderr)
	}
	var all []struct {
		Ref   string `json:"ref"`
		Vault string `json:"vault"`
	}
	if err := json.Unmarshal([]byte(out), &all); err != nil || len(all) != 2 {
		t.Fatalf("list --all --json = %q (%v)", out, err)
	}
	vaults := map[string]bool{}
	for _, e := range all {
		vaults[e.Vault] = true
	}
	if !vaults["local"] || !vaults["work"] {
		t.Fatalf("list --all --json vaults = %v (%q)", vaults, out)
	}
	if strings.Contains(out, "\n  ") {
		t.Fatalf("list --all --json must be compact: %q", out)
	}

	out, _ = sshTestInvoke(t, nil, 0, "list", "--json")
	if err := json.Unmarshal([]byte(out), &all); err != nil || len(all) != 1 || all[0].Vault != "local" {
		t.Fatalf("list --json default vault = %q (%v)", out, err)
	}
	if out, stderr = sshTestInvoke(t, nil, 2, "list", "--all", "--vault", "local", "--json"); out != "" || !strings.Contains(stderr, "--all cannot be combined with --vault") {
		t.Fatalf("list --all --vault conflict = (%q, %q)", out, stderr)
	}
}

func TestFormatFlagRemovedAndRevealMutex(t *testing.T) {
	isolatedEnv(t)
	for _, args := range [][]string{
		{"list", "--format", "json"},
		{"get", "foo", "--format", "json"},
		{"get", "foo", "--reveal", "--json"},
	} {
		out, stderr := sshTestInvoke(t, nil, 2, args...)
		if out != "" || stderr == "" {
			t.Fatalf("%v should exit 2 with stderr error only; got (%q, %q)", args, out, stderr)
		}
	}
}

func TestRemoteSetIsomorphicReceiptAndLogoutJSON(t *testing.T) {
	p := remoteTestPaths(t)
	if err := config.SetOrigin(p, remoteTestOrigin); err != nil {
		t.Fatal(err)
	}
	session := remote.Session{Token: strings.Repeat("ab", 32), VaultKey: make([]byte, 32)}
	raw, err := json.Marshal(session)
	if err != nil {
		t.Fatal(err)
	}
	if err := secretStore().Set(remoteKeyringService, remoteTestOrigin+"|"+p.Dir, string(raw)); err != nil {
		t.Fatal(err)
	}
	var gets int
	mockRemoteTransport(t, func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodPut && strings.HasPrefix(r.URL.Path, remote.Path+"items/"):
			w.WriteHeader(http.StatusNoContent)
		case r.Method == http.MethodGet:
			gets++
			http.NotFound(w, r)
		case r.Method == http.MethodDelete && r.URL.Path == remote.Path+"session":
			w.WriteHeader(http.StatusNoContent)
		default:
			http.NotFound(w, r)
		}
	})

	oldStdin := os.Stdin
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	_, _ = w.WriteString("synthetic-remote-secret")
	_ = w.Close()
	os.Stdin = r
	code, out := remoteCommandOutput(t, func() int { return cmdSet([]string{"--vault", "remote", "tok", "--json"}) })
	os.Stdin = oldStdin
	_ = r.Close()
	if code != 0 || out != `{"action":"set","vault":"remote","ref":"tok"}`+"\n" {
		t.Fatalf("remote set --json = (%d, %q)", code, out)
	}
	if gets != 0 {
		t.Fatalf("remote set issued %d extra GET requests", gets)
	}

	code, out = remoteCommandOutput(t, func() int { return cmdRemote([]string{"logout", "--json"}) })
	if code != 0 || out != `{"action":"logout","vault":"remote"}`+"\n" {
		t.Fatalf("remote logout --json = (%d, %q)", code, out)
	}
}

func TestImportEnvJSONReceiptAndConflictCheck(t *testing.T) {
	dir, _ := isolatedEnv(t)
	sshTestInvoke(t, nil, 0, "init")
	envFile := filepath.Join(dir, "in.env")
	if err := os.WriteFile(envFile, []byte("TOKEN=synthetic-import-value-1\nOTHER=synthetic-import-value-2\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	out, stderr := sshTestInvoke(t, nil, 0, "import-env", "--file", envFile, "--map", "TOKEN=tok", "--map", "OTHER=other", "--json")
	if stderr != "" {
		t.Fatalf("unexpected stderr: %q", stderr)
	}
	var receipt batchReceipt
	if err := json.Unmarshal([]byte(out), &receipt); err != nil {
		t.Fatalf("invalid import-env JSON %q: %v", out, err)
	}
	if receipt.Action != "import-env" || receipt.Target != "local" || receipt.DryRun != nil ||
		len(receipt.Items) != 2 || receipt.Summary["created"] != 2 {
		t.Fatalf("unexpected receipt: %+v", receipt)
	}
	if strings.Contains(out, "synthetic-import-value") {
		t.Fatal("import-env JSON leaked secret value")
	}

	// Secret value equal to a JSON receipt key/value ("action") must fail
	// safely before writing.
	conflictFile := filepath.Join(dir, "conflict.env")
	if err := os.WriteFile(conflictFile, []byte("TOKEN=action\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	out, stderr = sshTestInvoke(t, nil, 2, "import-env", "--file", conflictFile, "--map", "TOKEN=new-ref", "--json")
	if out != "" || !strings.Contains(stderr, "OUTPUT_CONFLICT") {
		t.Fatalf("expected OUTPUT_CONFLICT, got (%q, %q)", out, stderr)
	}
	sshTestInvoke(t, nil, 11, "get", "new-ref")
}

func TestPushDryRunAndPartialFailureReceipts(t *testing.T) {
	ctx := t.Context()
	p := remoteTestPaths(t)
	if err := config.SetOrigin(p, remoteTestOrigin); err != nil {
		t.Fatal(err)
	}
	spec := mcpInitLocal(t)
	vault, err := openLocal(p, spec)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := vault.Put(ctx, "alpha", []byte("synthetic-alpha-secret"), local.PutOptions{}); err != nil {
		t.Fatal(err)
	}
	if _, err := vault.Put(ctx, "beta", []byte("synthetic-beta-secret"), local.PutOptions{}); err != nil {
		t.Fatal(err)
	}
	_ = vault.Close()

	session := remote.Session{Token: strings.Repeat("ab", 32), VaultKey: make([]byte, 32)}
	raw, _ := json.Marshal(session)
	if err := secretStore().Set(remoteKeyringService, remoteTestOrigin+"|"+p.Dir, string(raw)); err != nil {
		t.Fatal(err)
	}
	alphaID := remote.ItemID(session.VaultKey, "alpha")
	var storedAlpha remote.Item
	mockRemoteTransport(t, func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodGet && r.URL.Path == remote.Path+"items":
			_, _ = w.Write([]byte("[]"))
		case r.Method == http.MethodPut && r.URL.Path == remote.Path+"items/"+alphaID:
			_ = json.NewDecoder(r.Body).Decode(&storedAlpha)
			w.WriteHeader(http.StatusNoContent)
		case r.Method == http.MethodGet && r.URL.Path == remote.Path+"items/"+alphaID:
			m := storedAlpha
			m.Value = nil
			_ = json.NewEncoder(w).Encode(m)
		default:
			w.WriteHeader(http.StatusInternalServerError)
		}
	})

	// Dry-run JSON
	code, out := remoteCommandOutput(t, func() int { return cmdTransfer("push", []string{"--all", "--dry-run", "--json"}) })
	if code != 0 {
		t.Fatalf("push --dry-run --json exited %d: %q", code, out)
	}
	var receipt batchReceipt
	if err := json.Unmarshal([]byte(out), &receipt); err != nil {
		t.Fatalf("invalid push dry-run JSON %q: %v", out, err)
	}
	if receipt.Action != "push" || receipt.From != "local" || receipt.To != "remote" ||
		receipt.DryRun == nil || !*receipt.DryRun || receipt.Summary["create"] != 2 {
		t.Fatalf("unexpected dry-run receipt: %+v", receipt)
	}
	if strings.Contains(out, "synthetic-") {
		t.Fatal("push dry-run leaked secret value")
	}

	// Verify pushEntryErr / pullEntryErr return safe errors without printing receipts.
	c, err := loadRemoteSource(p)
	if err != nil {
		t.Fatal(err)
	}
	defer clear(c.session.VaultKey)
	vault, err = openLocal(p, source.Spec{Name: "local", Kind: source.KindLocal, Path: spec.Path})
	if err != nil {
		t.Fatal(err)
	}
	defer vault.Close()
	alphaMeta, err := vault.Stat(ctx, "alpha")
	if err != nil {
		t.Fatal(err)
	}
	betaMeta, err := vault.Stat(ctx, "beta")
	if err != nil {
		t.Fatal(err)
	}
	if c1, msg := pushEntryErr(ctx, c, *alphaMeta, vault); c1 != 0 || msg != "" {
		t.Fatalf("expected alpha push success, got (%d, %q)", c1, msg)
	}
	if c2, msg := pushEntryErr(ctx, c, *betaMeta, vault); c2 == 0 || !strings.Contains(msg, "HTTP 500") || strings.Contains(msg, "synthetic-") {
		t.Fatalf("expected safe beta push failure, got (%d, %q)", c2, msg)
	}
}

func TestMCPExecAndErrorStructuredJSON(t *testing.T) {
	mcpTestEnv(t)
	spec := mcpInitLocal(t)
	mcpPut(t, spec, "tok", localSecret)
	srv := mcpSession(t, "")

	// Successful exec returns compact JSON with unescaped <redacted:tok>.
	resp, _ := mcpRoundTrip(t, srv, `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"exec","arguments":{"argv":["/usr/bin/printenv","K"],"env":{"K":"tok"}}}}`)
	text := mcpResultText(t, resp)
	if strings.Contains(text, `\u003c`) || !strings.Contains(text, "<redacted:tok>") {
		t.Fatalf("exec JSON should not HTML-escape redaction markers: %q", text)
	}
	var execRes mcpExecResult
	if err := json.Unmarshal([]byte(text), &execRes); err != nil {
		t.Fatalf("invalid MCP exec JSON %q: %v", text, err)
	}
	if execRes.ExitCode != 0 || !strings.Contains(execRes.Stdout, "<redacted:tok>") || strings.Contains(text, localSecret) {
		t.Fatalf("unexpected MCP exec result: %+v", execRes)
	}

	// Tool error returns compact JSON {"exit_code":..., "message":"..."}.
	resp, _ = mcpRoundTrip(t, srv, `{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"get","arguments":{"ref":"nope"}}}`)
	errText := mcpText(t, resp)
	var errRes mcpToolError
	if err := json.Unmarshal([]byte(errText), &errRes); err != nil {
		t.Fatalf("invalid MCP error JSON %q: %v", errText, err)
	}
	if errRes.ExitCode != 11 || !strings.Contains(errRes.Message, "unknown ref") {
		t.Fatalf("unexpected MCP error result: %+v", errRes)
	}
}
