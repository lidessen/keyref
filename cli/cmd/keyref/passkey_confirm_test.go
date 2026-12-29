package main

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/lidessen/keyref/cli/internal/config"
	"github.com/lidessen/keyref/lib/local"
	"github.com/lidessen/keyref/lib/localvault"
)

type stubPasskeyConfirmer struct {
	fn  func(ctx context.Context, prompt passkeyConfirmPrompt) (bool, error)
	err error
}

func (s stubPasskeyConfirmer) Confirm(ctx context.Context, prompt passkeyConfirmPrompt) (bool, error) {
	if s.fn != nil {
		return s.fn(ctx, prompt)
	}
	if s.err != nil {
		return false, s.err
	}
	return false, nil
}

func writeFakeZenity(t *testing.T, dir, body string) {
	t.Helper()
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "zenity"), []byte(body), 0o700); err != nil {
		t.Fatal(err)
	}
}

func confirmAlwaysGetRequest(t *testing.T, rpID string) []byte {
	t.Helper()
	req, err := json.Marshal(nativePasskeyRequest{
		Op:        "get",
		Origin:    "https://" + rpID,
		RPID:      rpID,
		Challenge: randomChallengeB64URL(t),
	})
	if err != nil {
		t.Fatal(err)
	}
	return req
}

func TestPasskeyHostConfirmApproveRejectTimeoutCancelLock(t *testing.T) {
	sshTestVault(t)
	p, err := config.Resolve()
	if err != nil {
		t.Fatal(err)
	}
	addTestPasskey(t, p, "confirm-pk", "confirm.example", local.PasskeyConfirmAlways)
	reqRaw := confirmAlwaysGetRequest(t, "confirm.example")
	home := p.Dir

	var sawPrompt passkeyConfirmPrompt
	approveResp := handlePasskeyNativePayloadForHomeWithOptions(context.Background(), reqRaw, home, os.LookupEnv, passkeyHostOptions{
		confirmer: stubPasskeyConfirmer{fn: func(_ context.Context, prompt passkeyConfirmPrompt) (bool, error) {
			sawPrompt = prompt
			return true, nil
		}},
		confirmTimeout: time.Second,
	})
	if !approveResp.OK || approveResp.Credential == nil {
		t.Fatalf("approved confirm get failed: %+v", approveResp)
	}
	if sawPrompt.RPID != "confirm.example" || sawPrompt.Origin != "https://confirm.example" || sawPrompt.UserName != "alice@confirm.example" {
		t.Fatalf("unexpected confirm prompt: %+v", sawPrompt)
	}

	rejectResp := handlePasskeyNativePayloadForHomeWithOptions(context.Background(), reqRaw, home, os.LookupEnv, passkeyHostOptions{
		confirmer:      stubPasskeyConfirmer{err: errPasskeyConfirmDenied},
		confirmTimeout: time.Second,
	})
	if rejectResp.OK || rejectResp.Fallback || rejectResp.Error != "NotAllowedError" || rejectResp.Reason != "confirm_denied" {
		t.Fatalf("rejected confirm got %+v, want fallback=false NotAllowedError", rejectResp)
	}

	timeoutResp := handlePasskeyNativePayloadForHomeWithOptions(context.Background(), reqRaw, home, os.LookupEnv, passkeyHostOptions{
		confirmer: stubPasskeyConfirmer{fn: func(ctx context.Context, _ passkeyConfirmPrompt) (bool, error) {
			<-ctx.Done()
			return false, ctx.Err()
		}},
		confirmTimeout: 25 * time.Millisecond,
	})
	if timeoutResp.OK || timeoutResp.Fallback || timeoutResp.Error != "NotAllowedError" || timeoutResp.Reason != "confirm_timeout" {
		t.Fatalf("timed out confirm got %+v, want fallback=false NotAllowedError timeout", timeoutResp)
	}

	ctx, cancel := context.WithCancel(context.Background())
	started := make(chan struct{})
	done := make(chan nativePasskeyResponse, 1)
	go func() {
		done <- handlePasskeyNativePayloadForHomeWithOptions(ctx, reqRaw, home, os.LookupEnv, passkeyHostOptions{
			confirmer: stubPasskeyConfirmer{fn: func(ctx context.Context, _ passkeyConfirmPrompt) (bool, error) {
				close(started)
				<-ctx.Done()
				return false, ctx.Err()
			}},
			confirmTimeout: 5 * time.Second,
		})
	}()
	<-started
	cancel()
	cancelResp := <-done
	if cancelResp.OK || cancelResp.Fallback || cancelResp.Error != "NotAllowedError" || cancelResp.Reason != "confirm_cancelled" {
		t.Fatalf("cancelled confirm got %+v, want fallback=false NotAllowedError cancelled", cancelResp)
	}

	lockResp := handlePasskeyNativePayloadForHomeWithOptions(context.Background(), reqRaw, home, os.LookupEnv, passkeyHostOptions{
		confirmer: stubPasskeyConfirmer{fn: func(_ context.Context, _ passkeyConfirmPrompt) (bool, error) {
			if err := os.WriteFile(filepath.Join(home, localvault.LockFileName), []byte("1\n"), 0o600); err != nil {
				t.Errorf("write lock: %v", err)
			}
			return true, nil
		}},
		confirmTimeout: time.Second,
	})
	if lockResp.OK || !lockResp.Fallback || lockResp.Reason != "locked" {
		t.Fatalf("locked-during-confirm got %+v, want locked fallback", lockResp)
	}
	if err := os.Remove(filepath.Join(home, localvault.LockFileName)); err != nil {
		t.Fatal(err)
	}
}

func parseFakeZenityPID(t *testing.T, path string, timeout time.Duration) int {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		raw, err := os.ReadFile(path)
		if err == nil {
			fields := strings.Fields(string(raw))
			if len(fields) > 0 {
				pid, perr := strconv.Atoi(fields[len(fields)-1])
				if perr == nil && pid > 0 {
					return pid
				}
			}
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatalf("fake zenity pid did not appear at %s", path)
	return 0
}

func processGone(pid int) bool {
	if err := syscall.Kill(pid, 0); err != nil {
		return true
	}
	// On Linux a killed grandchild may stay in zombie state (Z) until PID 1 reaps it.
	if stat, err := os.ReadFile("/proc/" + strconv.Itoa(pid) + "/stat"); err == nil {
		if idx := bytes.LastIndexByte(stat, ')'); idx >= 0 && idx+2 < len(stat) {
			state := stat[idx+2]
			if state == 'Z' || state == 'X' {
				return true
			}
		}
	}
	return false
}

func waitProcessGone(pid int, timeout time.Duration) bool {
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		if processGone(pid) {
			return true
		}
		time.Sleep(10 * time.Millisecond)
	}
	return processGone(pid)
}

func TestPasskeyHostNativeConfirmerProcessOutcomesAndNoOrphans(t *testing.T) {
	if _, err := exec.LookPath("sh"); err != nil {
		t.Skip("requires /bin/sh")
	}
	sshTestVault(t)
	p, err := config.Resolve()
	if err != nil {
		t.Fatal(err)
	}
	addTestPasskey(t, p, "native-pk", "native.example", local.PasskeyConfirmAlways)
	home := p.Dir
	reqRaw := confirmAlwaysGetRequest(t, "native.example")

	t.Run("approve", func(t *testing.T) {
		dir := t.TempDir()
		writeFakeZenity(t, dir, "#!/bin/sh\nexit 0\n")
		t.Setenv("PATH", dir+string(os.PathListSeparator)+os.Getenv("PATH"))
		resp := handlePasskeyNativePayloadForHomeWithOptions(context.Background(), reqRaw, home, os.LookupEnv, defaultPasskeyHostOptions())
		if !resp.OK || resp.Credential == nil {
			t.Fatalf("native approve got %+v", resp)
		}
	})

	t.Run("reject", func(t *testing.T) {
		dir := t.TempDir()
		writeFakeZenity(t, dir, "#!/bin/sh\nexit 1\n")
		t.Setenv("PATH", dir+string(os.PathListSeparator)+os.Getenv("PATH"))
		resp := handlePasskeyNativePayloadForHomeWithOptions(context.Background(), reqRaw, home, os.LookupEnv, defaultPasskeyHostOptions())
		if resp.OK || resp.Fallback || resp.Error != "NotAllowedError" || resp.Reason != "confirm_denied" {
			t.Fatalf("native reject got %+v", resp)
		}
	})

	t.Run("unavailable", func(t *testing.T) {
		dir := t.TempDir()
		t.Setenv("PATH", dir)
		resp := handlePasskeyNativePayloadForHomeWithOptions(context.Background(), reqRaw, home, os.LookupEnv, defaultPasskeyHostOptions())
		if resp.OK || resp.Fallback || resp.Error != "NotAllowedError" || resp.Reason != "confirm_unavailable" {
			t.Fatalf("native unavailable got %+v", resp)
		}
	})

	t.Run("timeout-kills-process", func(t *testing.T) {
		dir := t.TempDir()
		pidFile := filepath.Join(dir, "pid")
		writeFakeZenity(t, dir, "#!/bin/sh\necho $$ > \"$PASSKEY_TEST_PID_FILE\"\nexec sleep 30\n")
		t.Setenv("PATH", dir+string(os.PathListSeparator)+os.Getenv("PATH"))
		t.Setenv("PASSKEY_TEST_PID_FILE", pidFile)
		opts := defaultPasskeyHostOptions()
		opts.confirmTimeout = 120 * time.Millisecond
		resp := handlePasskeyNativePayloadForHomeWithOptions(context.Background(), reqRaw, home, os.LookupEnv, opts)
		if resp.OK || resp.Fallback || resp.Error != "NotAllowedError" || resp.Reason != "confirm_timeout" {
			t.Fatalf("native timeout got %+v", resp)
		}
		pid := parseFakeZenityPID(t, pidFile, time.Second)
		if !waitProcessGone(pid, 2*time.Second) {
			t.Fatalf("confirmation process %d still alive after timeout", pid)
		}
	})

	t.Run("stdin-eof-cancels-and-kills-process", func(t *testing.T) {
		dir := t.TempDir()
		pidFile := filepath.Join(dir, "pid")
		childPIDFile := filepath.Join(dir, "child_pid")
		writeFakeZenity(t, dir, "#!/bin/sh\nsleep 30 &\nchild=$!\necho \"$child\" > \"$PASSKEY_TEST_CHILD_PID_FILE\"\necho $$ > \"$PASSKEY_TEST_PID_FILE\"\nwait \"$child\"\n")
		t.Setenv("PATH", dir+string(os.PathListSeparator)+os.Getenv("PATH"))
		t.Setenv("PASSKEY_TEST_PID_FILE", pidFile)
		t.Setenv("PASSKEY_TEST_CHILD_PID_FILE", childPIDFile)

		r, w, err := os.Pipe()
		if err != nil {
			t.Fatal(err)
		}
		defer r.Close()
		if err := writeNativeMessage(w, json.RawMessage(reqRaw)); err != nil {
			t.Fatal(err)
		}
		var stdout bytes.Buffer
		done := make(chan int, 1)
		opts := defaultPasskeyHostOptions()
		opts.confirmTimeout = 10 * time.Second
		go func() {
			done <- runPasskeyNativeHostWithOptions(nil, r, &stdout, opts)
		}()

		pid := parseFakeZenityPID(t, pidFile, 3*time.Second)
		childPID := parseFakeZenityPID(t, childPIDFile, 3*time.Second)
		select {
		case code := <-done:
			t.Fatalf("host exited prematurely with %d while confirm pending", code)
		default:
		}
		if err := w.Close(); err != nil {
			t.Fatal(err)
		}
		select {
		case code := <-done:
			if code != 0 {
				t.Fatalf("host exit = %d, want 0 after stdin EOF", code)
			}
		case <-time.After(3 * time.Second):
			t.Fatal("host did not exit promptly after stdin EOF")
		}
		if stdout.Len() != 0 {
			t.Fatalf("host wrote response after client disconnect: %q", stdout.Bytes())
		}
		if !waitProcessGone(pid, 2*time.Second) {
			t.Fatalf("confirmation process %d leaked after stdin EOF", pid)
		}
		if !waitProcessGone(childPID, 2*time.Second) {
			t.Fatalf("confirmation descendant process %d leaked after stdin EOF", childPID)
		}
	})
}

func TestPasskeyDialogArgumentSafetyAndRuneTruncation(t *testing.T) {
	evil := passkeyConfirmPrompt{
		RPID:     `example.com" & do shell script "id" --evil`,
		RPName:   "Evil\nRP\x00\x1b[31m\"\\$(id)",
		Origin:   `https://example.com`,
		UserName: `-flag "--approved" '` + strings.Repeat("界", 250),
	}

	// macOS osascript uses a constant "on run argv" script with zero
	// interpolation and passes untrusted text strictly after "--".
	dArgs := darwinConfirmArgs(evil)
	if len(dArgs) != 4 || dArgs[0] != "-e" || dArgs[2] != "--" {
		t.Fatalf("unexpected darwinConfirmArgs shape: %q", dArgs)
	}
	if dArgs[1] != darwinConfirmScript {
		t.Fatalf("darwin script was modified dynamically: %q", dArgs[1])
	}
	if !strings.Contains(dArgs[1], "on run argv") || !strings.Contains(dArgs[1], "(item 1 of argv)") {
		t.Fatalf("darwin script must read prompt from argv: %q", dArgs[1])
	}
	if strings.Contains(dArgs[1], "do shell script") || strings.Contains(dArgs[1], "example.com") {
		t.Fatalf("darwin script interpolated untrusted input: %q", dArgs[1])
	}

	// Linux zenity and kdialog bind untrusted text safely via --opt=value.
	zArgs := zenityConfirmArgs(evil)
	if len(zArgs) != 5 || !strings.HasPrefix(zArgs[4], "--text=") {
		t.Fatalf("unexpected zenityConfirmArgs: %q", zArgs)
	}
	kArgs := kdialogConfirmArgs(evil)
	if len(kArgs) != 2 || !strings.HasPrefix(kArgs[1], "--yesno=") {
		t.Fatalf("unexpected kdialogConfirmArgs: %q", kArgs)
	}

	// Truncation preserves valid UTF-8 and strips control characters.
	text := passkeyDialogText(evil)
	if strings.ContainsAny(text, "\x00\r\n\x1b") {
		t.Fatalf("dialog text retained control characters: %q", text)
	}
	if !utf8.ValidString(text) {
		t.Fatalf("dialog text is not valid UTF-8: %q", text)
	}
	if len([]rune(text)) > maxPasskeyDialogRunes {
		t.Fatalf("dialog text exceeded rune limit: %d > %d", len([]rune(text)), maxPasskeyDialogRunes)
	}
}
