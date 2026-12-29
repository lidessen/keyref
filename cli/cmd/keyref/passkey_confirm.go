package main

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os/exec"
	"runtime"
	"strings"
	"time"
	"unicode"
)

const defaultPasskeyConfirmTimeout = 60 * time.Second

var (
	errPasskeyConfirmDenied      = errors.New("passkey confirmation denied")
	errPasskeyConfirmTimeout     = errors.New("passkey confirmation timed out")
	errPasskeyConfirmUnavailable = errors.New("passkey confirmation unavailable")
)

// passkeyConfirmPrompt carries the non-secret context shown in the OS dialog.
type passkeyConfirmPrompt struct {
	RPID     string
	RPName   string
	Origin   string
	UserName string
}

// passkeyConfirmer asks a human to approve one passkey assertion outside the
// browser DOM. Tests inject a fake implementation; production uses the
// operating system's native dialog.
type passkeyConfirmer interface {
	Confirm(ctx context.Context, prompt passkeyConfirmPrompt) (bool, error)
}

type osPasskeyConfirmer struct{}

// Confirm shows a native OS question dialog. It returns true only for an
// explicit approval; denial, cancellation and a missing dialog binary are
// reported as errors so callers can fail closed.
func (osPasskeyConfirmer) Confirm(ctx context.Context, prompt passkeyConfirmPrompt) (bool, error) {
	if err := ctx.Err(); err != nil {
		return false, err
	}
	switch runtime.GOOS {
	case "darwin":
		return confirmDarwin(ctx, prompt)
	case "windows":
		return false, errPasskeyConfirmUnavailable
	default:
		return confirmUnixDialog(ctx, prompt)
	}
}

func sanitizeDialogText(s string) string {
	var b strings.Builder
	for _, r := range s {
		if r == '\n' || r == '\t' {
			b.WriteByte(' ')
			continue
		}
		if r < 0x20 || r == 0x7f || !unicode.IsPrint(r) {
			continue
		}
		b.WriteRune(r)
	}
	return strings.TrimSpace(b.String())
}

func passkeyDialogText(prompt passkeyConfirmPrompt) string {
	rp := sanitizeDialogText(prompt.RPName)
	rpID := sanitizeDialogText(prompt.RPID)
	if rp == "" {
		rp = rpID
	} else if rpID != "" && !strings.EqualFold(rp, rpID) {
		rp = rp + " (" + rpID + ")"
	}
	origin := sanitizeDialogText(prompt.Origin)
	text := "Keyref passkey confirmation"
	if origin != "" && rp != "" {
		text = fmt.Sprintf("Allow %s to sign in to %s with this passkey?", origin, rp)
	}
	if user := sanitizeDialogText(prompt.UserName); user != "" {
		text += " Account: " + user + "."
	}
	if len(text) > 600 {
		text = text[:600]
	}
	return text
}

func confirmUnixDialog(ctx context.Context, prompt passkeyConfirmPrompt) (bool, error) {
	text := passkeyDialogText(prompt)
	if zenity, err := exec.LookPath("zenity"); err == nil {
		return runConfirmCommand(ctx, zenity,
			"--question",
			"--title=Keyref Passkey",
			"--no-markup",
			"--default-cancel",
			"--text="+text,
		)
	}
	if kdialog, err := exec.LookPath("kdialog"); err == nil {
		return runConfirmCommand(ctx, kdialog,
			"--title", "Keyref Passkey",
			"--yesno", text,
		)
	}
	return false, errPasskeyConfirmUnavailable
}

func runConfirmCommand(ctx context.Context, name string, args ...string) (bool, error) {
	cmd := exec.CommandContext(ctx, name, args...)
	cmd.Stdout = io.Discard
	cmd.Stderr = io.Discard
	cmd.WaitDelay = 2 * time.Second
	err := cmd.Run()
	if ctx.Err() != nil {
		return false, ctx.Err()
	}
	if err == nil {
		return true, nil
	}
	var exitErr *exec.ExitError
	if errors.As(err, &exitErr) {
		// zenity and kdialog both use exit status 1 for "No"/Cancel.
		return false, errPasskeyConfirmDenied
	}
	return false, errPasskeyConfirmUnavailable
}

func appleScriptString(s string) string {
	s = strings.ReplaceAll(s, "\\", "\\\\")
	s = strings.ReplaceAll(s, "\"", "\\\"")
	s = strings.ReplaceAll(s, "\n", " ")
	return "\"" + s + "\""
}

func confirmDarwin(ctx context.Context, prompt passkeyConfirmPrompt) (bool, error) {
	osascript, err := exec.LookPath("osascript")
	if err != nil {
		return false, errPasskeyConfirmUnavailable
	}
	script := "try\n" +
		"  display dialog " + appleScriptString(passkeyDialogText(prompt)) +
		" with title \"Keyref Passkey\" buttons {\"Deny\", \"Approve\"} default button \"Deny\" cancel button \"Deny\" with icon caution\n" +
		"  return \"approved\"\n" +
		"on error number -128\n" +
		"  return \"denied\"\n" +
		"end try\n"
	cmd := exec.CommandContext(ctx, osascript, "-e", script)
	var out bytes.Buffer
	cmd.Stdout = &out
	cmd.Stderr = io.Discard
	cmd.WaitDelay = 2 * time.Second
	err = cmd.Run()
	if ctx.Err() != nil {
		return false, ctx.Err()
	}
	if err != nil {
		var exitErr *exec.ExitError
		if errors.As(err, &exitErr) {
			return false, errPasskeyConfirmDenied
		}
		return false, errPasskeyConfirmUnavailable
	}
	return strings.TrimSpace(out.String()) == "approved", nil
}

func mergeContexts(parent, other context.Context) (context.Context, context.CancelFunc) {
	ctx, cancel := context.WithCancel(parent)
	stop := context.AfterFunc(other, cancel)
	return ctx, func() {
		stop()
		cancel()
	}
}

// askPasskeyConfirmation runs one confirmation with a bounded timeout and
// normalizes the outcomes. Cancellation of the parent context (for example
// after stdin EOF) is returned as context.Canceled so the host can exit
// without emitting a response.
func askPasskeyConfirmation(parent context.Context, confirmer passkeyConfirmer, timeout time.Duration, prompt passkeyConfirmPrompt) (bool, error) {
	if confirmer == nil {
		confirmer = osPasskeyConfirmer{}
	}
	if timeout <= 0 {
		timeout = defaultPasskeyConfirmTimeout
	}
	ctx, cancel := context.WithTimeout(parent, timeout)
	defer cancel()
	ok, err := confirmer.Confirm(ctx, prompt)
	if err != nil {
		if errors.Is(err, errPasskeyConfirmDenied) || errors.Is(err, errPasskeyConfirmUnavailable) {
			return false, err
		}
		if parent.Err() != nil {
			return false, parent.Err()
		}
		if errors.Is(err, context.DeadlineExceeded) || errors.Is(ctx.Err(), context.DeadlineExceeded) {
			return false, errPasskeyConfirmTimeout
		}
		if errors.Is(err, context.Canceled) || errors.Is(ctx.Err(), context.Canceled) {
			return false, context.Canceled
		}
		return false, err
	}
	if !ok {
		return false, errPasskeyConfirmDenied
	}
	return true, nil
}
