package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"net/http"
	"os"
	"slices"
	"strings"

	"github.com/lidessen/keyref/cli/internal/config"
	"github.com/lidessen/keyref/cli/internal/source"
	"github.com/lidessen/keyref/lib/exitcode"
	"github.com/lidessen/keyref/lib/local"
	"github.com/lidessen/keyref/proto/crypto"
	"github.com/lidessen/keyref/proto/remote"
)

// transferLocalVault resolves the local side of a push/pull. Without an
// explicit --from/--to it follows the same effective-vault chain as other
// commands: KEYREF_VAULT, the saved default, legacy paired inference, then
// the built-in local vault.
func transferLocalVault(p config.Paths, flagName, name string, explicit bool) (source.Spec, error) {
	if !explicit {
		name = ""
	}
	spec, err := source.Resolve(p, name)
	if err != nil {
		return source.Spec{}, err
	}
	if spec.Kind != source.KindLocal {
		return source.Spec{}, fmt.Errorf("--%s source %q must be a local vault", flagName, spec.Name)
	}
	return spec, nil
}

func cmdTransfer(command string, args []string) int {
	push := command == "push"
	sourceFlag := "to"
	if push {
		sourceFlag = "from"
	}
	fs := flag.NewFlagSet(command, flag.ContinueOnError)
	all := fs.Bool("all", false, "select all entries in the source vault")
	name := fs.String(sourceFlag, "", "name of the local vault (default: the effective vault)")
	overwrite := fs.Bool("overwrite", false, "replace existing destination entries")
	dryRun := fs.Bool("dry-run", false, "show the plan using metadata only")
	jsonOut := fs.Bool("json", false, "output compact JSON")
	helpSummary := "Copy entries from the signed-in remote vault to a local vault."
	if push {
		helpSummary = "Copy entries from a local vault to the signed-in remote vault."
	}
	doc := commandHelp{
		args:    "[flags] (--all | REF...)",
		summary: helpSummary,
		groups:  []flagGroup{{"Transfer", []string{"all", sourceFlag + " NAME", "overwrite", "dry-run"}}, {"Output", []string{"json"}}},
		examples: []string{
			"keyref " + command + " --" + sourceFlag + " local --dry-run github-token",
			"keyref " + command + " --" + sourceFlag + " local --all",
		},
	}
	if handleHelp(fs, doc, args) {
		return 0
	}
	refs, err := parseArgs(fs, args)
	if err != nil {
		return parseError(command, err)
	}
	if *all == (len(refs) > 0) {
		return usageError(command, "%s requires either --all or one or more refs", command)
	}
	for _, ref := range refs {
		if !local.ValidRef(ref) {
			return usageError(command, "invalid ref %q", ref)
		}
	}
	var explicitName bool
	fs.Visit(func(f *flag.Flag) {
		if f.Name == sourceFlag {
			explicitName = true
		}
	})
	if explicitName && strings.TrimSpace(*name) == "" {
		return usageError(command, "--%s requires a local source name", sourceFlag)
	}

	var p config.Paths
	if *dryRun {
		p, err = config.Locate()
		if err != nil {
			return fatalf(1, "%v", err)
		}
	} else {
		p = mustPaths()
	}
	spec, err := transferLocalVault(p, sourceFlag, *name, explicitName)
	if err != nil {
		return usageError(command, "%v", err)
	}
	var c *remoteClient
	if *dryRun {
		c, err = loadRemoteSourceReadOnly(p)
	} else {
		c, err = loadRemoteSource(p)
	}
	if err != nil {
		return remoteSessionError(err)
	}
	defer clear(c.session.VaultKey)
	var vault *local.Store
	if *dryRun {
		vault, err = openLocalReadOnly(p, spec)
	} else {
		vault, err = openLocal(p, spec)
	}
	if err != nil {
		return localOpenError(err)
	}
	defer vault.Close()

	ctx := context.Background()
	localEntries, err := vault.List(ctx)
	if err != nil {
		return fatalf(1, "list local entries: %v", err)
	}
	remoteEntries, err := c.listMetadata(ctx)
	if err != nil {
		return remoteFail(err)
	}
	localByRef := make(map[string]local.Meta, len(localEntries))
	for _, entry := range localEntries {
		localByRef[entry.Ref] = entry
		if *all && push {
			refs = append(refs, entry.Ref)
		}
	}
	remoteByRef := make(map[string]struct{}, len(remoteEntries))
	for _, entry := range remoteEntries {
		if *all && !push {
			refs = append(refs, entry.Ref)
		}
		remoteByRef[entry.Ref] = struct{}{}
	}
	if *all {
		slices.Sort(refs)
	}

	type action struct {
		ref, verb string
	}
	var plan []action
	var creates, overwrites, skips int
	seen := make(map[string]bool, len(refs))
	for _, ref := range refs {
		if seen[ref] {
			continue
		}
		seen[ref] = true
		_, inLocal := localByRef[ref]
		_, inRemote := remoteByRef[ref]
		origin := "remote"
		found, exists := inRemote, inLocal
		if push {
			origin = spec.Name
			found, exists = inLocal, inRemote
		}
		if !found {
			return fatalf(exitcode.UnknownRef, "ref %q not found in %q", ref, origin)
		}
		if push && localByRef[ref].Type == "passkey" {
			if !*all {
				return fatalf(exitcode.PolicyRejection, "passkey %q cannot be pushed; passkeys are local-only", ref)
			}
			plan = append(plan, action{ref, "skip"})
			skips++
			continue
		}
		if !push && inLocal && *overwrite && localByRef[ref].Type == "passkey" {
			return fatalf(exitcode.PolicyRejection, "cannot overwrite local passkey %q with a remote secret", ref)
		}
		switch {
		case exists && !*overwrite:
			plan = append(plan, action{ref, "skip"})
			skips++
			continue
		case exists:
			plan = append(plan, action{ref, "overwrite"})
			overwrites++
		default:
			plan = append(plan, action{ref, "create"})
			creates++
		}
	}
	if push {
		for _, item := range plan {
			if item.verb != "skip" && localByRef[item.ref].Bytes > remote.MaxSecret {
				return usageError(command, "ref %q exceeds the remote secret limit of %d bytes", item.ref, remote.MaxSecret)
			}
		}
	}
	fromName, toName := "remote", spec.Name
	if push {
		fromName, toName = spec.Name, "remote"
	}
	summary := fmt.Sprintf("create %d, overwrite %d, skip %d", creates, overwrites, skips)
	for _, item := range plan {
		if push && item.verb != "skip" {
			entry := localByRef[item.ref]
			if entry.Type == "login" || entry.Type == "ssh" || entry.Policy.AllowArgv ||
				len(entry.Policy.AllowedHosts) > 0 || len(entry.Policy.ExpectedCommands) > 0 {
				fmt.Fprintf(os.Stderr, "keyref: note: %q will transfer as a secret value and description only. The remote vault cannot preserve login fields, SSH metadata (including passphrases), or local execution policy.\n", item.ref)
			}
		}
	}
	if *dryRun {
		dry := true
		items := make([]batchItemReceipt, len(plan))
		for i, item := range plan {
			items[i] = batchItemReceipt{Ref: item.ref, Status: item.verb}
		}
		if *jsonOut {
			return printJSON(batchReceipt{
				Action:  command,
				From:    fromName,
				To:      toName,
				DryRun:  &dry,
				Items:   items,
				Summary: map[string]int{"create": creates, "overwrite": overwrites, "skip": skips},
			})
		}
		for _, item := range plan {
			fmt.Printf("%s %s\n", item.verb, item.ref)
		}
		fmt.Println(summary)
		return 0
	}
	if creates+overwrites == 0 {
		dry := false
		items := make([]batchItemReceipt, len(plan))
		for i, item := range plan {
			items[i] = batchItemReceipt{Ref: item.ref, Status: "skipped"}
		}
		if *jsonOut {
			return printJSON(batchReceipt{
				Action:  command,
				From:    fromName,
				To:      toName,
				DryRun:  &dry,
				Items:   items,
				Summary: map[string]int{"created": 0, "overwritten": 0, "skipped": skips, "failed": 0},
			})
		}
		fmt.Println(summary)
		return 0
	}

	route := fmt.Sprintf("%s to %q", c.origin, spec.Name)
	if push {
		route = fmt.Sprintf("%q to %s", spec.Name, c.origin)
	}
	if err := confirmTransfer(fmt.Sprintf("%s %d entries from %s (%s)? [y/N] ", command, creates+overwrites, route, summary)); err != nil {
		return fatalf(exitcode.PolicyRejection, "%v", err)
	}

	items := make([]batchItemReceipt, 0, len(plan))
	var doneCreated, doneOverwritten, doneSkipped, failed, firstCode int
	var firstMsg string
	for _, item := range plan {
		if item.verb == "skip" {
			items = append(items, batchItemReceipt{Ref: item.ref, Status: "skipped"})
			doneSkipped++
			continue
		}
		var code int
		var msg string
		if push {
			code, msg = pushEntryErr(ctx, c, localByRef[item.ref], vault)
		} else {
			code, msg = pullEntryErr(ctx, c, vault, item.ref)
		}
		if code != 0 {
			failed++
			if firstCode == 0 {
				firstCode = code
				firstMsg = msg
			}
			items = append(items, batchItemReceipt{Ref: item.ref, Status: "failed", Error: msg})
			continue
		}
		status := "created"
		if item.verb == "overwrite" {
			status = "overwritten"
			doneOverwritten++
		} else {
			doneCreated++
		}
		items = append(items, batchItemReceipt{Ref: item.ref, Status: status})
	}
	if len(plan) == 1 && failed == 1 {
		return fatalf(firstCode, "%s", firstMsg)
	}
	if *jsonOut {
		dry := false
		if err := writeJSON(os.Stdout, batchReceipt{
			Action:  command,
			From:    fromName,
			To:      toName,
			DryRun:  &dry,
			Items:   items,
			Summary: map[string]int{"created": doneCreated, "overwritten": doneOverwritten, "skipped": doneSkipped, "failed": failed},
		}); err != nil {
			return fatalf(1, "%v", err)
		}
		if failed > 0 {
			return fatalf(firstCode, "%s completed with %d failure(s)", command, failed)
		}
		return 0
	}
	if failed > 0 {
		for _, item := range items {
			if item.Error != "" {
				fmt.Printf("failed %s: %s\n", item.Ref, item.Error)
			} else {
				fmt.Printf("%s %s\n", item.Status, item.Ref)
			}
		}
		fmt.Printf("create %d, overwrite %d, skip %d, failed %d\n", doneCreated, doneOverwritten, doneSkipped, failed)
		return fatalf(firstCode, "%s completed with %d failure(s)", command, failed)
	}
	fmt.Println(summary)
	return 0
}

func confirmTransfer(prompt string) error {
	tty, err := os.OpenFile("/dev/tty", os.O_RDWR, 0)
	if err != nil {
		return errors.New("vault transfers require confirmation on a controlling terminal")
	}
	defer tty.Close()
	if _, err := fmt.Fprint(tty, prompt); err != nil {
		return fmt.Errorf("write transfer confirmation: %w", err)
	}
	answer, err := readConfirmLine(tty)
	if err != nil || !confirmed(answer) {
		return errors.New("vault transfer was not confirmed")
	}
	return nil
}

func pushEntry(ctx context.Context, c *remoteClient, vault *local.Store, entry local.Meta) int {
	code, msg := pushEntryErr(ctx, c, entry, vault)
	if code != 0 {
		return fatalf(code, "%s", msg)
	}
	return 0
}

func pushEntryErr(ctx context.Context, c *remoteClient, entry local.Meta, vault *local.Store) (int, string) {
	if entry.Type == "passkey" {
		return exitcode.PolicyRejection, fmt.Sprintf("passkey %q cannot be pushed; passkeys are local-only", entry.Ref)
	}
	var value []byte
	if err := vault.Use(ctx, entry.Ref, func(raw []byte) error {
		value = bytes.Clone(raw)
		return nil
	}); err != nil {
		if errors.Is(err, local.ErrNotFound) {
			return exitcode.UnknownRef, fmt.Sprintf("local ref %q no longer exists", entry.Ref)
		}
		if errors.Is(err, local.ErrPasskeyRefused) {
			return exitcode.PolicyRejection, fmt.Sprintf("passkey %q cannot be pushed; passkeys are local-only", entry.Ref)
		}
		return 1, fmt.Sprintf("read local ref %q: %v", entry.Ref, err)
	}
	defer clear(value)
	if len(value) > remote.MaxSecret {
		return 2, fmt.Sprintf("ref %q exceeds the remote secret limit of %d bytes", entry.Ref, remote.MaxSecret)
	}
	rawMeta, err := json.Marshal(remote.Metadata{
		Ref: entry.Ref, Mask: local.Mask(value), Size: len(value), Description: entry.Description,
	})
	defer clear(rawMeta)
	if err != nil || len(rawMeta) > remote.MaxMetadata {
		return 2, fmt.Sprintf("ref %q exceeds the remote metadata limit of %d bytes", entry.Ref, remote.MaxMetadata)
	}
	id := remote.ItemID(c.session.VaultKey, entry.Ref)
	key := remote.CipherKey(c.session.VaultKey)
	defer clear(key)
	meta, err := crypto.SealBlob(key, remote.ItemAAD(id, "meta"), rawMeta)
	if err != nil {
		return remoteFailCodeMsg(err)
	}
	sealed, err := crypto.SealBlob(key, remote.ItemAAD(id, "value"), value)
	if err != nil {
		return remoteFailCodeMsg(err)
	}
	if err := c.request(ctx, http.MethodPut, "items/"+id, remote.Item{ID: id, Metadata: meta, Value: sealed}, nil); err != nil {
		return remoteFailCodeMsg(err)
	}
	item, err := c.item(ctx, entry.Ref, true)
	if err != nil {
		return remoteFailCodeMsg(err)
	}
	m, err := c.metadata(item)
	if err != nil {
		return remoteFailCodeMsg(err)
	}
	if m.Ref != entry.Ref || m.Size != len(value) {
		return 1, fmt.Sprintf("remote metadata verification failed for ref %q", entry.Ref)
	}
	return 0, ""
}

func pullEntry(ctx context.Context, c *remoteClient, vault *local.Store, ref string) int {
	code, msg := pullEntryErr(ctx, c, vault, ref)
	if code != 0 {
		return fatalf(code, "%s", msg)
	}
	return 0
}

func pullEntryErr(ctx context.Context, c *remoteClient, vault *local.Store, ref string) (int, string) {
	item, err := c.item(ctx, ref, false)
	if err != nil {
		return remoteFailCodeMsg(err)
	}
	m, err := c.metadata(item)
	if err != nil {
		return remoteFailCodeMsg(err)
	}
	raw, err := c.openValue(item)
	defer clear(raw)
	if err != nil {
		return remoteFailCodeMsg(err)
	}
	if len(raw) != m.Size {
		return 1, fmt.Sprintf("remote value size did not match metadata for ref %q", ref)
	}
	if _, err := vault.Put(ctx, ref, raw, local.PutOptions{Description: m.Description}); err != nil {
		return 1, fmt.Sprintf("write local ref %q: %v", ref, err)
	}
	return 0, ""
}

func remoteFailCodeMsg(err error) (int, string) {
	var apiErr *remoteError
	if errors.As(err, &apiErr) {
		switch apiErr.status {
		case 401:
			return exitcode.SessionLocked, "sign in with keyref remote login"
		case 404:
			return exitcode.UnknownRef, "remote entry not found or remote vault unavailable"
		}
	}
	return 1, err.Error()
}
