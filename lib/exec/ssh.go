package exec

import (
	"bytes"
	"crypto/dsa"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/rsa"
	"crypto/subtle"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"io"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
	"unicode/utf8"

	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/agent"
)

const (
	maxSSHSecret   = 1 << 20
	maxAskPrompt   = 4096
	askpassTimeout = 5 * time.Second
	askpassLimit   = 3
)

var (
	errSSHFields  = errors.New("invalid SSH injection fields")
	errSSHStaging = errors.New("SSH broker staging failed")
	errSSHAskpass = errors.New("SSH askpass request failed")
)

func validSSHRef(rr *ResolvedRef) bool {
	return rr != nil && !rr.Message && (rr.SSHAuth == "password" || rr.SSHAuth == "key")
}

func validSSHRequest(req *Request) bool {
	rr := req.Refs[req.SSHRef]
	if strings.HasPrefix(req.SSHRef, MessageRefPrefix) || !validSSHRef(rr) {
		return false
	}
	if rr.SSHAuth == "password" && !validAskpassCommand(req.SSHAskpassCommand) {
		return false
	}
	for _, spec := range req.EnvRefs {
		if name, _, err := splitEnvSpec(spec); err == nil && sshEnvConflict(name) {
			return false
		}
	}
	for _, name := range req.PassNames {
		if sshEnvConflict(name) {
			return false
		}
	}
	// A broker credential must not also go through a generic injection path.
	other := *req
	other.SSHRef = ""
	for _, ref := range CollectRefs(&other) {
		if base, _, _ := SplitRefField(ref); base == req.SSHRef || ref == req.SSHRef {
			return false
		}
	}
	return true
}

func validAskpassCommand(command []string) bool {
	if len(command) == 0 || command[0] == "" {
		return false
	}
	for _, arg := range command {
		if strings.ContainsRune(arg, 0) {
			return false
		}
	}
	return true
}

// Captured output can contain a single PEM line or a line from a
// multiline credential. Include those alongside the complete value.
func addSSHRedactionSecrets(secrets map[string][]byte, ref string, value []byte) {
	i := 0
	for line := range bytes.Lines(value) {
		line = bytes.TrimRight(line, "\r\n")
		if len(line) != 0 && len(line) != len(value) {
			secrets[ref+"#line"+strconv.Itoa(i)] = line
		}
		i++
	}
}

func stageSSH(rr *ResolvedRef, askpass []string) ([]string, func(), error) {
	value := rr.Value.Bytes()
	var env []string
	var serve func(*net.UnixConn)
	var socket string
	releaseKey := func() {}
	switch rr.SSHAuth {
	case "key":
		var key any
		var err error
		if rr.SSHPassphrase == nil {
			key, err = ssh.ParseRawPrivateKey(value)
		} else {
			key, err = ssh.ParseRawPrivateKeyWithPassphrase(value, rr.SSHPassphrase.Bytes())
		}
		if err != nil {
			return nil, nil, errSSHFields
		}
		keyring := agent.NewKeyring()
		releaseKey = func() {
			_ = keyring.RemoveAll()
			wipeSSHKey(key)
		}
		if err := keyring.Add(agent.AddedKey{PrivateKey: key}); err != nil {
			releaseKey()
			return nil, nil, errSSHFields
		}
		socket = "agent.sock"
		serve = func(conn *net.UnixConn) {
			serveSSHAgent(keyring, conn)
		}
	case "password":
		if !validAskpassCommand(askpass) || !utf8.Valid(value) || bytes.IndexByte(value, 0) >= 0 || rr.SSHPassphrase != nil {
			return nil, nil, errSSHFields
		}
		var random [32]byte
		if _, err := rand.Read(random[:]); err != nil {
			return nil, nil, errSSHStaging
		}
		token := hex.EncodeToString(random[:])
		clear(random[:])
		socket = "askpass.sock"
		env = []string{"SSH_ASKPASS_REQUIRE=force", "DISPLAY=keyref:0", "KEYREF_ASKPASS_TOKEN=" + token}
		var served atomic.Int32
		serve = func(conn *net.UnixConn) {
			serveAskpass(conn, token, value, &served)
		}
	default:
		return nil, nil, errSSHFields
	}

	dir, err := os.MkdirTemp("", "keyref-ssh-")
	if err != nil {
		releaseKey()
		return nil, nil, errSSHStaging
	}
	path := filepath.Join(dir, socket)
	listener, err := net.ListenUnix("unix", &net.UnixAddr{Name: path, Net: "unix"})
	if err != nil {
		_ = os.RemoveAll(dir)
		releaseKey()
		return nil, nil, errSSHStaging
	}
	stop := serveSSHConnections(listener, serve)
	cleanup := func() {
		stop()
		_ = os.RemoveAll(dir)
		releaseKey()
	}
	if err := os.Chmod(path, 0o600); err != nil {
		cleanup()
		return nil, nil, errSSHStaging
	}
	if rr.SSHAuth == "key" {
		return []string{"SSH_AUTH_SOCK=" + path}, cleanup, nil
	}

	shim := filepath.Join(dir, "askpass.sh")
	var script strings.Builder
	script.WriteString("#!/bin/sh\nexec")
	for _, arg := range askpass {
		script.WriteString(" '" + strings.ReplaceAll(arg, "'", "'\\''") + "'")
	}
	script.WriteString(" \"$@\"\n")
	if err := os.WriteFile(shim, []byte(script.String()), 0o700); err != nil {
		cleanup()
		return nil, nil, errSSHStaging
	}
	return append(env, "KEYREF_ASKPASS_SOCK="+path, "SSH_ASKPASS="+shim), cleanup, nil
}

func serveSSHConnections(listener *net.UnixListener, serve func(*net.UnixConn)) func() {
	var mu sync.Mutex
	active := make(map[*net.UnixConn]struct{})
	var workers sync.WaitGroup
	done := make(chan struct{})
	go func() {
		defer close(done)
		for {
			conn, err := listener.AcceptUnix()
			if err != nil {
				return
			}
			mu.Lock()
			active[conn] = struct{}{}
			mu.Unlock()
			workers.Go(func() {
				defer conn.Close()
				defer func() {
					mu.Lock()
					delete(active, conn)
					mu.Unlock()
				}()
				serve(conn)
			})
		}
	}()
	return func() {
		_ = listener.Close()
		<-done
		mu.Lock()
		for conn := range active {
			_ = conn.Close()
		}
		mu.Unlock()
		workers.Wait()
	}
}

// The upstream agent server can log malformed add-key requests. Only
// forward identity listing, signing and extension negotiation.
func serveSSHAgent(keyring agent.Agent, conn net.Conn) {
	const (
		requestIdentities = 11
		signRequest       = 13
		extensionRequest  = 27
		maxAgentFrame     = 256 << 10
	)
	var header [5]byte
	for {
		if _, err := io.ReadFull(conn, header[:]); err != nil {
			return
		}
		size := binary.BigEndian.Uint32(header[:4])
		if size == 0 || size > maxAgentFrame {
			return
		}
		body := &io.LimitedReader{R: conn, N: int64(size - 1)}
		switch header[4] {
		case requestIdentities, signRequest, extensionRequest:
			frame := io.MultiReader(bytes.NewReader(header[:]), body)
			if err := agent.ServeAgent(keyring, struct {
				io.Reader
				io.Writer
			}{frame, conn}); err != io.EOF {
				return
			}
		default:
			if _, err := io.Copy(io.Discard, body); err != nil || body.N != 0 {
				return
			}
			// One-byte SSH_AGENT_FAILURE response.
			if _, err := conn.Write([]byte{0, 0, 0, 1, 5}); err != nil {
				return
			}
		}
	}
}

func serveAskpass(conn net.Conn, token string, password []byte, served *atomic.Int32) {
	_ = conn.SetDeadline(time.Now().Add(askpassTimeout))
	var request [64 + 1 + maxAskPrompt + 1 + 1]byte
	defer clear(request[:])
	n, err := io.ReadFull(conn, request[:])
	if err != io.ErrUnexpectedEOF || n < 2 || request[n-1] != '\n' {
		return
	}
	provided, prompt, ok := bytes.Cut(request[:n-1], []byte("\n"))
	if !ok || subtle.ConstantTimeCompare(provided, []byte(token)) != 1 ||
		bytes.ContainsAny(prompt, "\r\n") || len(prompt) > maxAskPrompt {
		return
	}
	prompt = bytes.ToLower(prompt)
	defer clear(prompt)
	if bytes.Contains(prompt, []byte("are you sure you want to continue connecting")) ||
		bytes.Contains(prompt, []byte("host key verification")) ||
		(!bytes.Contains(prompt, []byte("password")) && !bytes.Contains(prompt, []byte("passphrase"))) {
		return
	}
	for {
		count := served.Load()
		if count >= askpassLimit {
			return
		}
		if served.CompareAndSwap(count, count+1) {
			break
		}
	}
	if _, err := conn.Write(password); err == nil {
		_, _ = conn.Write([]byte("\n"))
	}
}

// RunSSHAskpassClient sends a prompt to the broker and writes its response to stdout.
func RunSSHAskpassClient(stdout io.Writer, lookupEnv func(string) (string, bool), prompt string) error {
	if hint, _ := lookupEnv("SSH_ASKPASS_PROMPT"); hint == "confirm" || hint == "none" {
		return errSSHAskpass
	}
	path, hasPath := lookupEnv("KEYREF_ASKPASS_SOCK")
	token, hasToken := lookupEnv("KEYREF_ASKPASS_TOKEN")
	if !hasPath || path == "" || !hasToken || len(token) != 64 || strings.ContainsAny(token, "\r\n") {
		return errSSHAskpass
	}
	prompt = strings.NewReplacer("\r", "", "\n", "").Replace(prompt)
	if len(prompt) > maxAskPrompt {
		return errSSHAskpass
	}
	conn, err := net.DialTimeout("unix", path, askpassTimeout)
	if err != nil {
		return errSSHAskpass
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(askpassTimeout))
	if _, err := io.WriteString(conn, token+"\n"+prompt+"\n"); err != nil {
		return errSSHAskpass
	}
	if err := conn.(*net.UnixConn).CloseWrite(); err != nil {
		return errSSHAskpass
	}
	response := make([]byte, maxSSHSecret+2)
	n, err := io.ReadFull(conn, response)
	defer clear(response[:n])
	if err != io.ErrUnexpectedEOF || n < 2 || response[n-1] != '\n' {
		return errSSHAskpass
	}
	if nWritten, err := stdout.Write(response[:n]); err != nil || nWritten != n {
		return errSSHAskpass
	}
	return nil
}

func wipeSSHKey(key any) {
	wipeInt := func(i *big.Int) {
		if i != nil {
			clear(i.Bits())
		}
	}
	switch k := key.(type) {
	case *ed25519.PrivateKey:
		clear(*k)
	case ed25519.PrivateKey:
		clear(k)
	case *rsa.PrivateKey:
		wipeInt(k.D)
		for _, prime := range k.Primes {
			wipeInt(prime)
		}
		wipeInt(k.Precomputed.Dp)
		wipeInt(k.Precomputed.Dq)
		wipeInt(k.Precomputed.Qinv)
		for _, crt := range k.Precomputed.CRTValues {
			wipeInt(crt.Exp)
			wipeInt(crt.Coeff)
			wipeInt(crt.R)
		}
		*k = rsa.PrivateKey{}
	case *ecdsa.PrivateKey:
		wipeInt(k.D)
	case *dsa.PrivateKey:
		wipeInt(k.X)
	}
}
