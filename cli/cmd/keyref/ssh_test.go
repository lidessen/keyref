package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"net"
	"os"
	osexec "os/exec"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"testing"

	"github.com/lidessen/keyref/cli/internal/meta"
	"github.com/lidessen/keyref/lib/local"
	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/agent"
)

const sshTestPassword = "synthetic-ssh-password"

func TestMain(m *testing.M) {
	if len(os.Args) > 1 {
		switch os.Args[1] {
		case "__ssh-askpass":
			os.Exit(dispatch(os.Args[1], os.Args[2:]))
		case "__test-keyref":
			os.Args = os.Args[1:]
			os.Exit(protectedMain())
		}
	}
	os.Exit(m.Run())
}

func sshTestInvoke(t *testing.T, input []byte, want int, args ...string) (string, string) {
	t.Helper()
	cmd := osexec.Command(os.Args[0], append([]string{"__test-keyref"}, args...)...)
	cmd.Stdin = bytes.NewReader(input)
	cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true}
	var out, stderr bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &stderr
	err := cmd.Run()
	var exit *osexec.ExitError
	switch {
	case err == nil && want == 0:
	case errors.As(err, &exit) && exit.ExitCode() == want:
	default:
		t.Fatalf("%s exited with %v, want %d; stderr: %s", args[0], err, want, stderr.String())
	}
	return out.String(), stderr.String()
}

func sshTestVault(t *testing.T) {
	t.Helper()
	mcpTestEnv(t)
	t.Setenv("KEYREF_VAULT", "")
	t.Setenv("KEYREF_LOCAL_MASTER", base64.StdEncoding.EncodeToString(make([]byte, 32)))
	mcpInitLocal(t)
}

func sshTestInstallClient(t *testing.T) {
	t.Helper()
	binDir := t.TempDir()
	fakeSSH := filepath.Join(binDir, "ssh")
	if err := os.WriteFile(fakeSSH, []byte("#!/bin/sh\nfor a in \"$@\"; do printf '%s\\n' \"$a\"; done\n"), 0o700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", binDir+string(os.PathListSeparator)+os.Getenv("PATH"))
}

func sshTestKey(t *testing.T, encrypted bool) []byte {
	t.Helper()
	_, key, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	var block *pem.Block
	if encrypted {
		block, err = ssh.MarshalPrivateKeyWithPassphrase(key, "test", []byte("synthetic passphrase"))
	} else {
		block, err = ssh.MarshalPrivateKey(key, "test")
	}
	if err != nil {
		t.Fatal(err)
	}
	return pem.EncodeToMemory(block)
}

func sshTestGet(t *testing.T, ref string) meta.Entry {
	t.Helper()
	out, _ := sshTestInvoke(t, nil, 0, "get", ref, "--json")
	var fields map[string]any
	if err := json.Unmarshal([]byte(out), &fields); err != nil || fields["ssh_auth"] == nil {
		t.Fatalf("missing ssh_auth: %s", out)
	}
	if _, ok := fields["sshAuth"]; ok {
		t.Fatalf("legacy sshAuth in JSON: %s", out)
	}
	var entry meta.Entry
	if err := json.Unmarshal([]byte(out), &entry); err != nil {
		t.Fatal(err)
	}
	return entry
}

func TestSSHMetadata(t *testing.T) {
	sshTestVault(t)
	sshTestInvoke(t, []byte(sshTestPassword+"\n"), 0, "set", "ssh-password", "--type", "ssh", "--auth", "password", "--host", "example.com", "--port", "2222", "--username", "alice")
	checks := [][]string{{"--type", "ssh"}, {"--url", "example.com"}, {"--url", "example.com:2222"}}
	for _, filter := range checks {
		out, _ := sshTestInvoke(t, nil, 0, append([]string{"list", "--json"}, filter...)...)
		var entries []meta.Entry
		if err := json.Unmarshal([]byte(out), &entries); err != nil || len(entries) != 1 || entries[0].Ref != "ssh-password" {
			t.Fatalf("list filter %v returned unexpected metadata", filter)
		}
	}
	out, _ := sshTestInvoke(t, nil, 0, "list", "--json", "--url", "example.com:22")
	var entries []meta.Entry
	if err := json.Unmarshal([]byte(out), &entries); err != nil || len(entries) != 0 {
		t.Fatal("SSH port mismatch passed the list filter")
	}

	entry := sshTestGet(t, "ssh-password")
	if entry.Vault != "local" || entry.Type != "ssh" || entry.Masked != "***" || entry.Host != "example.com" || entry.Port != 2222 || entry.SSHAuth != "password" || entry.Username != "alice" {
		t.Fatal("unexpected password metadata")
	}
	srv := mcpSession(t, "")
	vault, err := openLocal(srv.p, srv.spec)
	if err != nil {
		t.Fatal(err)
	}
	if err := vault.Use(context.Background(), entry.Ref, func(value []byte) error {
		if !bytes.Equal(value, []byte(sshTestPassword)) {
			t.Error("stored password differs from the input line")
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	vault.Close()

	keyFile := filepath.Join(t.TempDir(), "key")
	if err := os.WriteFile(keyFile, sshTestKey(t, false), 0600); err != nil {
		t.Fatal(err)
	}
	sshTestInvoke(t, nil, 0, "set", "ssh-key", "--type", "ssh", "--host", "git.example.com", "--key-file", keyFile)
	entry = sshTestGet(t, "ssh-key")
	if entry.Type != "ssh" || entry.SSHAuth != "key" || entry.Host != "git.example.com" || !strings.HasPrefix(entry.Fingerprint, "SHA256:") {
		t.Fatal("unexpected key metadata")
	}
	_, stderr := sshTestInvoke(t, sshTestKey(t, true), 2, "set", "encrypted-key", "--type", "ssh", "--auth", "key")
	if !strings.Contains(stderr, "encrypted SSH key requires a passphrase on a controlling terminal") {
		t.Fatal("missing encrypted key diagnostic")
	}
}

func TestSSHCommand(t *testing.T) {
	sshTestVault(t)
	sshTestInstallClient(t)
	sshTestInvoke(t, sshTestKey(t, false), 0, "set", "ssh-key", "--type", "ssh", "--auth", "key", "--host", "example.com", "--username", "alice", "--port", "2222")
	out, _ := sshTestInvoke(t, nil, 0, "ssh", "ssh-key", "--dry-run", "--", "uptime")
	if !strings.Contains(out, "ssh-key") || !strings.Contains(out, "command policy: allowed") {
		t.Fatal("SSH dry run did not report the policy result")
	}
	helpOut, _ := sshTestInvoke(t, nil, 0, "ssh", "ssh-key", "--dry-run", "--", "ls", "--help")
	if !strings.Contains(helpOut, "command policy: allowed") {
		t.Fatal("remote --help after -- triggered keyref help instead of dry-run policy")
	}
	m := &local.Meta{SSHAuth: "key", Host: "example.com", Username: "alice", Port: 2222}
	argv, err := sshCommand(m, []string{"uptime"})
	if err != nil || !slices.Equal(argv, []string{"ssh", "-p", "2222", "alice@example.com", "uptime"}) {
		t.Fatalf("unexpected SSH argv %q, error %v", argv, err)
	}
	wantedKey := sshTestKey(t, false)
	sshTestInvoke(t, wantedKey, 0, "set", "piped-key", "--type", "ssh", "--auth", "key")
	srv := mcpSession(t, "")
	vault, err := openLocal(srv.p, srv.spec)
	if err != nil {
		t.Fatal(err)
	}
	defer vault.Close()
	if err := vault.UseSSH(context.Background(), "piped-key", func(cred local.SSHCredential) error {
		if !bytes.Equal(cred.Secret, wantedKey) {
			t.Error("piped key was changed")
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	sshTestInvoke(t, nil, 11, "exec", "--ssh", "missing", "--dry-run", "--", "/bin/true")
	sshTestInvoke(t, nil, 11, "ssh", "missing", "--dry-run")
	sshTestInvoke(t, nil, 2, "ssh", "piped-key", "--dry-run")
	sshTestInvoke(t, nil, 2, "exec", "--ssh", "ssh-key", "--vault", "remote", "--", "/bin/true")
	sshTestInvoke(t, []byte("synthetic input"), 0, "set", "plain")
	sshTestInvoke(t, nil, 15, "exec", "--ssh", "plain", "--", "/bin/true")
	for _, args := range [][]string{
		{"--auth", "key"}, {"--type", "login", "--host", ""}, {"--type", "ssh", "--url", ""},
		{"--type", "ssh", "--port", "65536"}, {"--type", "ssh", "--vault", "sync"},
		{"--type", "ssh", "--vault", "remote"}, {"--type", "ssh", "--auth", "password", "--key-file", "key"},
	} {
		sshTestInvoke(t, nil, 2, append([]string{"set", "invalid"}, args...)...)
	}

	resp, _ := mcpRoundTrip(t, srv, `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"exec","arguments":{"argv":["/bin/true"],"ssh_ref":"missing"}}}`)
	if !strings.Contains(mcpText(t, resp), `"exit_code":11`) {
		t.Fatal("MCP did not return unknown ref for ssh_ref")
	}
}

func TestSSHAskpassWithoutBroker(t *testing.T) {
	t.Setenv("KEYREF_ASKPASS_SOCK", "")
	t.Setenv("KEYREF_ASKPASS_TOKEN", "")
	out, stderr := sshTestInvoke(t, nil, 1, "__ssh-askpass", "alice@example.com's password:")
	if out != "" || stderr != "" {
		t.Fatal("askpass without a broker should fail silently")
	}
}

func TestSSHBroker(t *testing.T) {
	ln, err := net.Listen("unix", filepath.Join(t.TempDir(), "probe"))
	if errors.Is(err, syscall.EPERM) || errors.Is(err, syscall.EACCES) {
		t.Skip("environment prohibits Unix socket binding")
	}
	if err != nil {
		t.Fatal(err)
	}
	ln.Close()
	sshTestVault(t)
	sshTestInvoke(t, []byte(sshTestPassword+"\n"), 0, "set", "ssh-password", "--type", "ssh", "--auth", "password", "--username", "alice")
	const script = `
		test "$SSH_ASKPASS_REQUIRE" = force && test "$DISPLAY" = keyref:0 || exit 91
		"$SSH_ASKPASS" "Are you sure you want to continue connecting (yes/no)?" && exit 92
		"$SSH_ASKPASS" "alice@example.com's password:" || exit 93
		printf '%s\n' alice
	`
	out, _ := sshTestInvoke(t, nil, 0, "exec", "--ssh", "ssh-password", "--", "/bin/sh", "-c", script)
	if out != "***\n***\n" {
		t.Fatal("askpass value or username was not redacted")
	}

	srv := mcpSession(t, "")
	request, err := json.Marshal(map[string]any{
		"jsonrpc": "2.0", "id": 1, "method": "tools/call",
		"params": map[string]any{"name": "exec", "arguments": map[string]any{
			"argv": []string{"/bin/sh", "-c", script}, "ssh_ref": "ssh-password",
		}},
	})
	if err != nil {
		t.Fatal(err)
	}
	resp, raw := mcpRoundTrip(t, srv, string(request))
	result, ok := resp.Result.(map[string]any)
	if resp.Error != nil || !ok || result["isError"] == true || !strings.Contains(raw, "***") || strings.Contains(raw, sshTestPassword) {
		t.Fatal("MCP SSH password exchange or redaction failed")
	}

	sshTestInvoke(t, sshTestKey(t, false), 0, "set", "ssh-key", "--type", "ssh", "--auth", "key")
	sshTestInvoke(t, nil, 0, "exec", "--ssh", "ssh-key", "--", os.Args[0], "-test.run=^TestSSHAgentChild$", "--", "check-agent")
}

func TestSSHAgentChild(t *testing.T) {
	if !slices.Contains(os.Args, "check-agent") {
		return
	}
	socket := os.Getenv("SSH_AUTH_SOCK")
	files, err := os.ReadDir(filepath.Dir(socket))
	if err != nil || len(files) != 1 || files[0].Name() != filepath.Base(socket) {
		t.Fatal("SSH agent directory should contain only its socket")
	}
	conn, err := net.Dial("unix", socket)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	client := agent.NewClient(conn)
	keys, err := client.List()
	if err != nil || len(keys) != 1 {
		t.Fatal("SSH agent should offer one identity")
	}
	payload := []byte("keyref SSH test challenge")
	signature, err := client.Sign(keys[0], payload)
	if err != nil || keys[0].Verify(payload, signature) != nil {
		t.Fatalf("agent signing failed: %v", err)
	}
}
