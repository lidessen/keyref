package exec

import (
	"bytes"
	"crypto/ed25519"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	osexec "os/exec"
	"path/filepath"
	"reflect"
	"strings"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/lidessen/keyref/lib/exitcode"
	"github.com/lidessen/keyref/lib/secret"
	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/agent"
)

const (
	testSSHPassword   = "synthetic credential for askpass tests"
	testSSHPassphrase = "synthetic passphrase for SSH key tests"
	testAskpassArg    = "literal ' quote and $(no-expansion)"
)

func sshTestKey(t *testing.T, encrypted bool) (ssh.PublicKey, []byte) {
	t.Helper()
	key := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{0x81}, ed25519.SeedSize))
	defer clear(key)
	pub, err := ssh.NewPublicKey(key.Public())
	if err != nil {
		t.Fatal(err)
	}
	var block *pem.Block
	if encrypted {
		block, err = ssh.MarshalPrivateKeyWithPassphrase(key, "test", []byte(testSSHPassphrase))
	} else {
		block, err = ssh.MarshalPrivateKey(key, "test")
	}
	if err != nil {
		t.Fatal(err)
	}
	defer clear(block.Bytes)
	return pub, pem.EncodeToMemory(block)
}

func sshTestPlaintext(t *testing.T, value []byte) *secret.Plaintext {
	t.Helper()
	p, err := secret.NewPlaintextFromBytes(value)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(p.Destroy)
	return p
}

func sshTestRequest(t *testing.T, auth, mode string) *Request {
	t.Helper()
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	return &Request{
		Argv:              []string{exe, "-test.run=^TestSSHChild$", "--", mode},
		SSHRef:            "ssh-test",
		SSHAskpassCommand: []string{exe, "-test.run=^TestSSHChild$", "--", "askpass", testAskpassArg},
		Refs:              map[string]*ResolvedRef{"ssh-test": {Injectable: true, SSHAuth: auth}},
	}
}

func TestSSHKeyBroker(t *testing.T) {
	requireSSHUnixSocket(t)
	for _, mode := range []string{"key", "encrypted-key"} {
		t.Run(mode, func(t *testing.T) {
			encrypted := mode == "encrypted-key"
			_, raw := sshTestKey(t, encrypted)
			defer clear(raw)
			req := sshTestRequest(t, "key", mode)
			rr := req.Refs[req.SSHRef]
			var passphrase *secret.Plaintext
			req.ResolveValue = func(ref string) (*secret.Plaintext, int, string) {
				if ref != req.SSHRef {
					t.Fatal("wrong SSH ref resolved")
				}
				if encrypted {
					passphrase = sshTestPlaintext(t, []byte(testSSHPassphrase))
					rr.SSHPassphrase = passphrase
				}
				return sshTestPlaintext(t, raw), 0, ""
			}
			var outcome *Outcome
			req.OnOutcome = func(o *Outcome) { outcome = o }
			code, stdout, stderr := runReq(req)
			if code != 0 || !strings.Contains(stdout, "public key and signature verified") {
				t.Fatalf("SSH key child failed with exit %d", code)
			}
			if !strings.Contains(stdout, "pem-line=***") ||
				(encrypted && !strings.Contains(stderr, "passphrase=***")) ||
				strings.Contains(stderr, testSSHPassphrase) {
				t.Fatal("SSH key output was not redacted")
			}
			if passphrase != nil && len(passphrase.Bytes()) != 0 {
				t.Fatal("guarded passphrase survived Run")
			}
			if !reflect.DeepEqual(outcome.Injection, []string{"ssh"}) || !reflect.DeepEqual(outcome.Refs, []string{req.SSHRef}) ||
				!reflect.DeepEqual(CollectRefs(req), []string{req.SSHRef}) {
				t.Fatal("SSH ref missing from outcome or CollectRefs")
			}
			assertSSHDirRemoved(t, stdout)
		})
	}
}

func TestSSHPasswordBroker(t *testing.T) {
	requireSSHUnixSocket(t)
	req := sshTestRequest(t, "password", "password")
	req.Refs[req.SSHRef].Value = sshTestPlaintext(t, []byte(testSSHPassword))
	code, stdout, stderr := runReq(req)
	if code != 0 || !strings.Contains(stdout, "password=***") || !strings.Contains(stderr, "password=***") ||
		strings.Contains(stdout+stderr, testSSHPassword) || !strings.Contains(stdout, "askpass verified") {
		t.Fatalf("SSH password exchange or redaction failed with exit %d", code)
	}
	assertSSHDirRemoved(t, stdout)
}

func TestSSHPreflight(t *testing.T) {
	for _, tc := range []struct {
		name   string
		change func(*Request)
	}{
		{"unknown", func(req *Request) { delete(req.Refs, req.SSHRef) }},
		{"nil", func(req *Request) { req.Refs[req.SSHRef] = nil }},
		{"sms", func(req *Request) { req.SSHRef = "sms:test"; req.Refs[req.SSHRef] = &ResolvedRef{SSHAuth: "password"} }},
		{"auth", func(req *Request) { req.Refs[req.SSHRef].SSHAuth = "other" }},
		{"helper", func(req *Request) { req.SSHAskpassCommand = nil }},
		{"socket", func(req *Request) { req.EnvRefs = []string{"KEYREF_ASKPASS_SOCK=other"} }},
		{"token", func(req *Request) { req.EnvRefs = []string{"KEYREF_ASKPASS_TOKEN=other"} }},
		{"agent", func(req *Request) { req.EnvRefs = []string{"SSH_AUTH_SOCK=other"} }},
		{"fd", func(req *Request) { req.FdRefs = []string{"3=" + req.SSHRef} }},
		{"post-resolve", func(req *Request) {
			req.ResolveValue = func(string) (*secret.Plaintext, int, string) {
				req.Refs[req.SSHRef].SSHAuth = ""
				return sshTestPlaintext(t, []byte(testSSHPassword)), 0, ""
			}
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			req := sshTestRequest(t, "password", "password")
			req.ResolveValue = func(string) (*secret.Plaintext, int, string) {
				t.Fatal("preflight resolved the value")
				return nil, 0, ""
			}
			tc.change(req)
			var outcome *Outcome
			req.OnOutcome = func(o *Outcome) { outcome = o }
			if code, _, _ := runReq(req); code != exitcode.InjectionInvalid || outcome.PolicyState != "deny:ssh-fields" {
				t.Fatalf("unexpected denial: exit %d, policy %s", code, outcome.PolicyState)
			}
		})
	}
	req := sshTestRequest(t, "key", "key")
	req.DryRun = true
	req.ResolveValue = func(string) (*secret.Plaintext, int, string) {
		t.Fatal("dry run resolved the key")
		return nil, 0, ""
	}
	if code, stdout, _ := runReq(req); code != 0 || !strings.Contains(stdout, req.SSHRef) {
		t.Fatal("dry run did not report the SSH ref")
	}
}

func requireSSHUnixSocket(t *testing.T) {
	t.Helper()
	dir, err := os.MkdirTemp("", "keyref-ssh-probe-")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(dir)
	ln, err := net.Listen("unix", filepath.Join(dir, "s"))
	if errors.Is(err, syscall.EPERM) || errors.Is(err, syscall.EACCES) {
		t.Skip("environment prohibits Unix socket binding")
	}
	if err != nil {
		t.Fatal(err)
	}
	_ = ln.Close()
}

func TestSSHAgentProtocol(t *testing.T) {
	pub, raw := sshTestKey(t, false)
	defer clear(raw)
	key, err := ssh.ParseRawPrivateKey(raw)
	if err != nil {
		t.Fatal(err)
	}
	defer wipeSSHKey(key)
	keyring := agent.NewKeyring()
	if err := keyring.Add(agent.AddedKey{PrivateKey: key}); err != nil {
		t.Fatal(err)
	}
	server, client := net.Pipe()
	done := make(chan struct{})
	go func() {
		defer close(done)
		defer server.Close()
		serveSSHAgent(keyring, server)
	}()
	defer func() { _ = client.Close(); <-done }()
	a := agent.NewClient(client)
	keys, err := a.List()
	if err != nil || len(keys) != 1 || !bytes.Equal(keys[0].Marshal(), pub.Marshal()) {
		t.Fatal("unexpected SSH agent identities")
	}
	challenge := []byte("SSH broker test challenge")
	signature, err := a.Sign(pub, challenge)
	if err != nil || pub.Verify(challenge, signature) != nil {
		t.Fatal("SSH agent signature failed")
	}
	if err := a.RemoveAll(); err == nil {
		t.Fatal("SSH agent allowed credential removal")
	}
}

func TestSSHAskpassProtocol(t *testing.T) {
	token := strings.Repeat("a", 64)
	var served atomic.Int32
	exchange := func(provided, prompt string) []byte {
		t.Helper()
		// The server only needs read, write and a deadline. Separate pipes
		// model the client's write-half close without a filesystem socket.
		in, input := io.Pipe()
		output, out := io.Pipe()
		conn := askpassPipe{Conn: nil, Reader: in, Writer: out}
		go func() {
			defer out.Close()
			serveAskpass(conn, token, []byte(testSSHPassword), &served)
		}()
		if _, err := io.WriteString(input, provided+"\n"+prompt+"\n"); err != nil {
			t.Fatal(err)
		}
		_ = input.Close()
		got, err := io.ReadAll(output)
		if err != nil {
			t.Fatal(err)
		}
		return got
	}
	if len(exchange(strings.Repeat("b", 64), "Password:")) != 0 ||
		len(exchange(token, "Are you sure you want to continue connecting to password-host?")) != 0 {
		t.Fatal("askpass accepted an unauthorized request")
	}
	for _, prompt := range []string{"Password:", "Enter passphrase:", "user@host's password:"} {
		if !bytes.Equal(exchange(token, prompt), []byte(testSSHPassword+"\n")) {
			t.Fatal("askpass did not return the password")
		}
	}
	if len(exchange(token, "Password:")) != 0 {
		t.Fatal("askpass exceeded request limit")
	}
}

type askpassPipe struct {
	net.Conn
	io.Reader
	io.Writer
}

func (p askpassPipe) Read(b []byte) (int, error)  { return p.Reader.Read(b) }
func (p askpassPipe) Write(b []byte) (int, error) { return p.Writer.Write(b) }
func (askpassPipe) SetDeadline(time.Time) error   { return nil }

func assertSSHDirRemoved(t *testing.T, stdout string) {
	t.Helper()
	for _, line := range strings.Split(stdout, "\n") {
		if dir, ok := strings.CutPrefix(line, "broker-dir="); ok {
			if _, err := os.Stat(dir); !os.IsNotExist(err) {
				t.Fatal("SSH broker directory survived child exit")
			}
			return
		}
	}
	t.Fatal("child did not report broker directory")
}

// TestSSHChild runs inside the real exec subprocess and the askpass shim.
func TestSSHChild(t *testing.T) {
	args := os.Args
	for len(args) > 0 && args[0] != "--" {
		args = args[1:]
	}
	if len(args) < 2 {
		return
	}
	switch args[1] {
	case "key", "encrypted-key":
		testSSHKeyChild(t, args[1] == "encrypted-key")
	case "password":
		testSSHPasswordChild(t)
	case "askpass":
		if len(args) != 4 || args[2] != testAskpassArg {
			os.Exit(2)
		}
		if err := RunSSHAskpassClient(os.Stdout, os.LookupEnv, args[3]); err != nil {
			os.Exit(1)
		}
		os.Exit(0)
	default:
		t.Fatal("unknown SSH subprocess mode")
	}
}

func testSSHKeyChild(t *testing.T, encrypted bool) {
	socket := os.Getenv("SSH_AUTH_SOCK")
	checkSSHBrokerFiles(t, socket, "")
	conn, err := net.Dial("unix", socket)
	if err != nil {
		t.Fatal("dial SSH agent")
	}
	defer conn.Close()
	client := agent.NewClient(conn)
	keys, err := client.List()
	pub, raw := sshTestKey(t, false)
	defer clear(raw)
	if err != nil || len(keys) != 1 || !bytes.Equal(keys[0].Marshal(), pub.Marshal()) {
		t.Fatal("unexpected SSH agent identities")
	}
	challenge := []byte("SSH broker test challenge")
	signature, err := client.Sign(pub, challenge)
	if err != nil || pub.Verify(challenge, signature) != nil {
		t.Fatal("SSH agent signature failed")
	}
	if err := client.RemoveAll(); err == nil {
		t.Fatal("SSH agent allowed credential removal")
	}
	lines := bytes.Split(raw, []byte("\n"))
	line := lines[1]
	if encrypted {
		line = lines[0]
		fmt.Fprintln(os.Stderr, "passphrase="+testSSHPassphrase)
	}
	fmt.Printf("pem-line=%s\npublic key and signature verified\n", line)
}

func testSSHPasswordChild(t *testing.T) {
	socket := os.Getenv("KEYREF_ASKPASS_SOCK")
	shim := os.Getenv("SSH_ASKPASS")
	checkSSHBrokerFiles(t, socket, shim)
	if os.Getenv("SSH_ASKPASS_REQUIRE") != "force" || os.Getenv("DISPLAY") != "keyref:0" {
		t.Fatal("wrong askpass environment")
	}
	script, err := os.ReadFile(shim)
	if err != nil || bytes.Contains(script, []byte(testSSHPassword)) || bytes.Contains(script, []byte(os.Getenv("KEYREF_ASKPASS_TOKEN"))) {
		t.Fatal("invalid askpass script")
	}
	prompt := "user@host's password:"
	for _, refused := range []string{"The authenticity of host cannot be established.", "Are you sure you want to continue connecting to password-host?"} {
		var out bytes.Buffer
		if err := RunSSHAskpassClient(&out, os.LookupEnv, refused); err == nil || out.Len() != 0 {
			t.Fatal("host key prompt received a response")
		}
	}
	wrongToken := func(name string) (string, bool) {
		if name == "KEYREF_ASKPASS_TOKEN" {
			return strings.Repeat("0", 64), true
		}
		return os.LookupEnv(name)
	}
	var out bytes.Buffer
	if err := RunSSHAskpassClient(&out, wrongToken, prompt); err == nil || out.Len() != 0 {
		t.Fatal("wrong token received a response")
	}
	for _, valid := range []string{prompt, "Enter passphrase:", "user@host's PASS\r\nWORD:"} {
		reply, err := osexec.Command(shim, valid).Output()
		if err != nil || !bytes.Equal(reply, []byte(testSSHPassword+"\n")) {
			t.Fatal("askpass did not return the password")
		}
		fmt.Fprintf(os.Stdout, "password=%s", reply)
		fmt.Fprintf(os.Stderr, "password=%s", reply)
		clear(reply)
	}
	if err := RunSSHAskpassClient(&out, os.LookupEnv, prompt); err == nil || out.Len() != 0 {
		t.Fatal("askpass exceeded request limit")
	}
	fmt.Println("askpass verified")
}

func checkSSHBrokerFiles(t *testing.T, socket, shim string) {
	t.Helper()
	dir := filepath.Dir(socket)
	info, err := os.Stat(dir)
	if err != nil || info.Mode().Perm() != 0o700 {
		t.Fatal("SSH broker directory is not private")
	}
	info, err = os.Stat(socket)
	if err != nil || info.Mode()&os.ModeSocket == 0 || info.Mode().Perm() != 0o600 {
		t.Fatal("SSH broker socket is not private")
	}
	count := 1
	if shim != "" {
		count++
		info, err = os.Stat(shim)
		if err != nil || !info.Mode().IsRegular() || info.Mode().Perm() != 0o700 {
			t.Fatal("askpass shim is not private")
		}
	}
	entries, err := os.ReadDir(dir)
	if err != nil || len(entries) != count {
		t.Fatal("unexpected SSH broker files")
	}
	fmt.Println("broker-dir=" + dir)
}

func TestSSHRedactionOfCredentialLines(t *testing.T) {
	_, raw := sshTestKey(t, false)
	defer clear(raw)
	secrets := map[string][]byte{"ssh-test": raw, "ssh-test#passphrase": []byte(testSSHPassphrase)}
	addSSHRedactionSecrets(secrets, "ssh-test", raw)
	line := bytes.Split(raw, []byte("\n"))[1]
	r := newRedactor(secrets, []byte("***"))
	defer r.Destroy()
	var out bytes.Buffer
	r.Attach(&out)
	for _, chunk := range [][]byte{line[:len(line)/2], line[len(line)/2:], []byte("\n" + testSSHPassphrase)} {
		if _, err := r.Write(chunk); err != nil {
			t.Fatal(err)
		}
	}
	if err := r.Flush(); err != nil {
		t.Fatal(err)
	}
	if out.String() != "***\n***" {
		t.Fatal("SSH key line or passphrase escaped redaction")
	}
}
