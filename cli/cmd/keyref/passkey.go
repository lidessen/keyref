package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"strings"

	"github.com/lidessen/keyref/cli/internal/config"
	"github.com/lidessen/keyref/cli/internal/meta"
	"github.com/lidessen/keyref/cli/internal/source"
	"github.com/lidessen/keyref/lib/exitcode"
	"github.com/lidessen/keyref/lib/local"
)

func passkeyRootHelp() commandHelp {
	return commandHelp{
		args:     "<list|get|policy|rename|delete|arm|install-host>",
		summary:  "Inspect and manage local passkey metadata and browser host. Private keys never leave the local vault.",
		examples: []string{"keyref passkey list", "keyref passkey get github-passkey --json", "keyref passkey policy github-passkey --confirm always", "keyref passkey arm --rp-id example.com", "keyref passkey install-host --browser chromium"},
	}
}

func cmdPasskey(args []string) int {
	if len(args) == 0 {
		return usageError("passkey", "missing command (expected list, get, policy, rename, delete, arm, or install-host)")
	}
	cmd, rest := args[0], args[1:]
	switch cmd {
	case "-h", "--help":
		fs := flag.NewFlagSet("passkey", flag.ContinueOnError)
		handleHelp(fs, passkeyRootHelp(), args[:1])
		return 0
	case "list":
		return cmdPasskeyList(rest)
	case "get":
		return cmdPasskeyGet(rest)
	case "policy":
		return cmdPasskeyPolicy(rest)
	case "rename":
		return cmdPasskeyRename(rest)
	case "delete":
		return cmdPasskeyDelete(rest)
	case "arm":
		return cmdPasskeyArm(rest)
	case "install-host":
		return cmdPasskeyInstallHost(rest)
	default:
		if strings.HasPrefix(cmd, "-") {
			return usageError("passkey", "unknown flag: %s", cmd)
		}
		return usageError("passkey", "unknown command %q (expected list, get, policy, rename, delete, arm, or install-host)", cmd)
	}
}

func resolveLocalPasskeyVault(command, sourceName string, readOnly bool) (config.Paths, source.Spec, int) {
	var p config.Paths
	var err error
	if readOnly {
		p, err = config.Locate()
	} else {
		p, err = config.Resolve()
	}
	if err != nil {
		return config.Paths{}, source.Spec{}, fatalf(1, "%v", err)
	}
	spec, err := source.Resolve(p, sourceName)
	if err != nil {
		return config.Paths{}, source.Spec{}, usageError(command, "%v", err)
	}
	if err := spec.CheckOperation("passkey"); err != nil {
		return config.Paths{}, source.Spec{}, usageError(command, "%v", err)
	}
	return p, spec, 0
}

func cmdPasskeyList(args []string) int {
	fs := flag.NewFlagSet("passkey list", flag.ContinueOnError)
	sourceName := fs.String("vault", "", "local vault to operate on")
	rpID := fs.String("rp-id", "", "filter by RP ID")
	jsonOut := fs.Bool("json", false, "output compact JSON")
	doc := commandHelp{
		args:    "[--vault NAME] [--rp-id RPID] [--json]",
		summary: "List passkey metadata in one local vault. Never decrypts private keys.",
		groups: []flagGroup{
			{"Filters", []string{"rp-id RPID"}},
			{"Vault", []string{"vault NAME"}},
			{"Output", []string{"json"}},
		},
		examples: []string{"keyref passkey list", "keyref passkey list --rp-id example.com --json"},
	}
	if handleHelp(fs, doc, args) {
		return 0
	}
	rest, err := parseArgs(fs, args)
	if err != nil {
		return parseError("passkey list", err)
	}
	if len(rest) != 0 {
		return usageError("passkey list", "unexpected argument %q", rest[0])
	}
	p, spec, code := resolveLocalPasskeyVault("passkey list", *sourceName, true)
	if code != 0 {
		return code
	}
	entries, code := localList(p, spec)
	if code != 0 {
		return code
	}
	filterRP := strings.ToLower(strings.TrimSpace(*rpID))
	var out []meta.Entry
	for _, e := range entries {
		if e.Type != "passkey" || e.Passkey == nil {
			continue
		}
		if filterRP != "" && !strings.EqualFold(e.Passkey.RPID, filterRP) {
			continue
		}
		out = append(out, e)
	}
	return printEntries(out, *jsonOut)
}

func cmdPasskeyGet(args []string) int {
	fs := flag.NewFlagSet("passkey get", flag.ContinueOnError)
	sourceName := fs.String("vault", "", "local vault to operate on")
	jsonOut := fs.Bool("json", false, "output compact JSON")
	doc := commandHelp{
		args:    "<ref> [--vault NAME] [--json]",
		summary: "Show a local passkey's metadata. Private keys cannot be revealed or exported.",
		groups: []flagGroup{
			{"Vault", []string{"vault NAME"}},
			{"Output", []string{"json"}},
		},
		examples: []string{"keyref passkey get github-passkey", "keyref passkey get github-passkey --json"},
	}
	if handleHelp(fs, doc, args) {
		return 0
	}
	rest, err := parseArgs(fs, args)
	if err != nil {
		return parseError("passkey get", err)
	}
	if len(rest) == 0 {
		return usageError("passkey get", "missing required argument <ref>")
	}
	if len(rest) > 1 {
		return usageError("passkey get", "unexpected argument %q", rest[1])
	}
	ref := rest[0]
	p, spec, code := resolveLocalPasskeyVault("passkey get", *sourceName, true)
	if code != 0 {
		return code
	}
	vault, err := openLocalReadOnly(p, spec)
	if err != nil {
		return localOpenError(err)
	}
	defer vault.Close()
	m, err := vault.Stat(context.Background(), ref)
	if errors.Is(err, local.ErrNotFound) {
		return fatalf(exitcode.UnknownRef, "unknown ref %q in source %q", ref, spec.Name)
	}
	if err != nil {
		return fatalf(1, "could not read %q: %v", ref, err)
	}
	if m.Type != "passkey" || m.Passkey == nil {
		return fatalf(exitcode.InjectionInvalid, "ref %q is not a passkey", ref)
	}
	e, err := localEntry(*m, spec.Name)
	if err != nil {
		return fatalf(1, "%v", err)
	}
	return printEntry(&e, *jsonOut)
}

type passkeyPolicyPrompt struct {
	Ref          string
	CredentialID string
	RPID         string
	UserName     string
	OldConfirm   string
	NewConfirm   string
}

func cmdPasskeyPolicy(args []string) int {
	return cmdPasskeyPolicyWithConfirm(args, confirmPasskeyPolicyChange)
}

func cmdPasskeyPolicyWithConfirm(args []string, confirmFn func(passkeyPolicyPrompt) error) int {
	fs := flag.NewFlagSet("passkey policy", flag.ContinueOnError)
	sourceName := fs.String("vault", "", "local vault to operate on")
	confirm := fs.String("confirm", "", "confirmation policy (always or never)")
	jsonOut := fs.Bool("json", false, "output compact JSON")
	doc := commandHelp{
		args:    "<ref> --confirm always|never [--vault NAME] [--json]",
		summary: "Change a local passkey's confirmation policy. Requires confirmation on the controlling terminal; the policy stays inside encrypted metadata.",
		groups: []flagGroup{
			{"Policy", []string{"confirm always|never"}},
			{"Vault", []string{"vault NAME"}},
			{"Output", []string{"json"}},
		},
		examples: []string{
			"keyref passkey policy github-passkey --confirm always",
			"keyref passkey policy github-passkey --confirm never",
		},
	}
	if handleHelp(fs, doc, args) {
		return 0
	}
	rest, err := parseArgs(fs, args)
	if err != nil {
		return parseError("passkey policy", err)
	}
	if len(rest) == 0 {
		return usageError("passkey policy", "missing required argument <ref>")
	}
	if len(rest) > 1 {
		return usageError("passkey policy", "unexpected argument %q", rest[1])
	}
	if *confirm != local.PasskeyConfirmAlways && *confirm != local.PasskeyConfirmNever {
		return usageError("passkey policy", "--confirm must be always or never")
	}
	ref := rest[0]
	p, spec, code := resolveLocalPasskeyVault("passkey policy", *sourceName, false)
	if code != 0 {
		return code
	}
	vault, err := openLocal(p, spec)
	if err != nil {
		return localOpenError(err)
	}
	defer vault.Close()
	m, err := vault.Stat(context.Background(), ref)
	if errors.Is(err, local.ErrNotFound) {
		return fatalf(exitcode.UnknownRef, "unknown ref %q in source %q", ref, spec.Name)
	}
	if err != nil {
		return fatalf(1, "could not read %q: %v", ref, err)
	}
	if m.Type != "passkey" || m.Passkey == nil {
		return fatalf(exitcode.InjectionInvalid, "ref %q is not a passkey", ref)
	}
	prompt := passkeyPolicyPrompt{
		Ref:          ref,
		CredentialID: m.Passkey.CredentialID,
		RPID:         m.Passkey.RPID,
		UserName:     m.Passkey.UserName,
		OldConfirm:   m.Passkey.Confirm,
		NewConfirm:   *confirm,
	}
	if err := confirmFn(prompt); err != nil {
		return fatalf(exitcode.PolicyRejection, "%v", err)
	}
	switch err := vault.UpdatePasskeyConfirm(context.Background(), ref, prompt.CredentialID, *confirm); {
	case errors.Is(err, local.ErrNotFound):
		return fatalf(exitcode.UnknownRef, "unknown ref %q in source %q", ref, spec.Name)
	case errors.Is(err, local.ErrNotPasskey):
		return fatalf(exitcode.InjectionInvalid, "ref %q is not a passkey", ref)
	case errors.Is(err, local.ErrPasskeyChanged):
		return fatalf(exitcode.PolicyRejection, "passkey %q changed during confirmation; policy update aborted", ref)
	case err != nil:
		return fatalf(1, "could not update passkey policy for %q: %v", ref, err)
	}
	if *jsonOut {
		out := struct {
			Action  string `json:"action"`
			Vault   string `json:"vault"`
			Ref     string `json:"ref"`
			Confirm string `json:"confirm"`
		}{Action: "policy", Vault: spec.Name, Ref: ref, Confirm: *confirm}
		enc := json.NewEncoder(os.Stdout)
		enc.SetEscapeHTML(false)
		if err := enc.Encode(out); err != nil {
			return fatalf(1, "%v", err)
		}
		return 0
	}
	fmt.Printf("Set passkey %s confirmation policy to %s\n", ref, *confirm)
	return 0
}

// confirmPasskeyPolicyChange requires an explicit yes on the controlling
// terminal before any passkey confirmation policy is modified. There is no
// flag or environment variable that skips it.
func confirmPasskeyPolicyChange(prompt passkeyPolicyPrompt) error {
	tty, err := os.OpenFile("/dev/tty", os.O_RDWR, 0)
	if err != nil {
		return fmt.Errorf("changing a passkey confirmation policy requires a controlling terminal to confirm: %v", err)
	}
	defer tty.Close()
	return confirmPasskeyPolicyWithIO(tty, tty, prompt)
}

func confirmPasskeyPolicyWithIO(w io.Writer, r io.Reader, prompt passkeyPolicyPrompt) error {
	identity := fmt.Sprintf("rpId=%s, credentialId=%s", prompt.RPID, prompt.CredentialID)
	if prompt.UserName != "" {
		identity += fmt.Sprintf(", user=%s", prompt.UserName)
	}
	detail := fmt.Sprintf("change confirmation policy for passkey %q (%s) from %s to %s", prompt.Ref, identity, prompt.OldConfirm, prompt.NewConfirm)
	if prompt.OldConfirm == local.PasskeyConfirmAlways && prompt.NewConfirm == local.PasskeyConfirmNever {
		detail += " (downgrade: assertions will no longer require OS confirmation)"
	}
	if _, err := fmt.Fprintf(w, "%s? [y/N] ", detail); err != nil {
		return fmt.Errorf("could not write the confirmation prompt: %v", err)
	}
	answer, err := readConfirmLine(r)
	if err != nil {
		return fmt.Errorf("could not read the confirmation: %v", err)
	}
	if !confirmed(answer) {
		return errors.New("passkey policy change cancelled: no confirmation on the controlling terminal")
	}
	return nil
}

func cmdPasskeyRename(args []string) int {
	fs := flag.NewFlagSet("passkey rename", flag.ContinueOnError)
	sourceName := fs.String("vault", "", "local vault to operate on")
	jsonOut := fs.Bool("json", false, "output compact JSON")
	doc := commandHelp{
		args:    "<old-ref> <new-ref> [--vault NAME] [--json]",
		summary: "Rename a local passkey entry while preserving and cross-validating its metadata and key binding.",
		groups: []flagGroup{
			{"Vault", []string{"vault NAME"}},
			{"Output", []string{"json"}},
		},
		examples: []string{"keyref passkey rename old-pk new-pk --vault local"},
	}
	if handleHelp(fs, doc, args) {
		return 0
	}
	rest, err := parseArgs(fs, args)
	if err != nil {
		return parseError("passkey rename", err)
	}
	if len(rest) < 2 {
		return usageError("passkey rename", "missing required argument <old-ref> <new-ref>")
	}
	if len(rest) > 2 {
		return usageError("passkey rename", "unexpected argument %q", rest[2])
	}
	oldRef, newRef := rest[0], rest[1]
	if !local.ValidRef(newRef) {
		return usageError("passkey rename", "invalid destination ref: use 1–64 lowercase letters, digits and hyphens, starting with a letter and ending with a letter or digit")
	}
	if oldRef == newRef {
		return usageError("passkey rename", "the source and destination refs must differ")
	}
	p, spec, code := resolveLocalPasskeyVault("passkey rename", *sourceName, false)
	if code != 0 {
		return code
	}
	vault, err := openLocal(p, spec)
	if err != nil {
		return localOpenError(err)
	}
	defer vault.Close()
	m, err := vault.Stat(context.Background(), oldRef)
	if errors.Is(err, local.ErrNotFound) {
		return fatalf(exitcode.UnknownRef, "unknown ref %q in source %q", oldRef, spec.Name)
	}
	if err != nil {
		return fatalf(1, "could not read %q: %v", oldRef, err)
	}
	if m.Type != "passkey" {
		return fatalf(exitcode.InjectionInvalid, "ref %q is not a passkey", oldRef)
	}
	switch err := vault.Rename(context.Background(), oldRef, newRef); {
	case errors.Is(err, local.ErrNotFound):
		return fatalf(exitcode.UnknownRef, "unknown ref %q in source %q", oldRef, spec.Name)
	case errors.Is(err, local.ErrEntryExists):
		return fatalf(1, "destination ref %q already exists in source %q", newRef, spec.Name)
	case errors.Is(err, local.ErrInvalidRef):
		return usageError("passkey rename", "invalid source ref")
	case err != nil:
		return fatalf(1, "%v", err)
	}
	return printReceipt(*jsonOut, writeReceipt{Action: "rename", Vault: spec.Name, Ref: oldRef, NewRef: newRef}, fmt.Sprintf("Renamed %s/%s to %s", spec.Name, oldRef, newRef))
}

func cmdPasskeyDelete(args []string) int {
	fs := flag.NewFlagSet("passkey delete", flag.ContinueOnError)
	sourceName := fs.String("vault", "", "local vault to operate on")
	jsonOut := fs.Bool("json", false, "output compact JSON")
	doc := commandHelp{
		args:    "<ref> [--vault NAME] [--json]",
		summary: "Delete a passkey entry from a local vault.",
		groups: []flagGroup{
			{"Vault", []string{"vault NAME"}},
			{"Output", []string{"json"}},
		},
		examples: []string{"keyref passkey delete old-pk --vault local"},
	}
	if handleHelp(fs, doc, args) {
		return 0
	}
	rest, err := parseArgs(fs, args)
	if err != nil {
		return parseError("passkey delete", err)
	}
	if len(rest) == 0 {
		return usageError("passkey delete", "missing required argument <ref>")
	}
	if len(rest) > 1 {
		return usageError("passkey delete", "unexpected argument %q", rest[1])
	}
	ref := rest[0]
	p, spec, code := resolveLocalPasskeyVault("passkey delete", *sourceName, false)
	if code != 0 {
		return code
	}
	vault, err := openLocal(p, spec)
	if err != nil {
		return localOpenError(err)
	}
	defer vault.Close()
	m, err := vault.Stat(context.Background(), ref)
	if errors.Is(err, local.ErrNotFound) {
		return fatalf(exitcode.UnknownRef, "unknown ref %q in source %q", ref, spec.Name)
	}
	if err != nil {
		return fatalf(1, "could not read %q: %v", ref, err)
	}
	if m.Type != "passkey" {
		return fatalf(exitcode.InjectionInvalid, "ref %q is not a passkey", ref)
	}
	if err := vault.Delete(context.Background(), ref); err != nil {
		if errors.Is(err, local.ErrNotFound) {
			return fatalf(exitcode.UnknownRef, "unknown ref %q in source %q", ref, spec.Name)
		}
		return fatalf(1, "could not delete %q: %v", ref, err)
	}
	return printReceipt(*jsonOut, writeReceipt{Action: "delete", Vault: spec.Name, Ref: ref}, fmt.Sprintf("Deleted %s/%s", spec.Name, ref))
}
