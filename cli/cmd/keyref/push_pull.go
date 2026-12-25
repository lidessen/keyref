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

func cmdTransfer(command string, args []string) int {
	push := command == "push"
	sourceFlag := "to"
	if push {
		sourceFlag = "from"
	}
	fs := flag.NewFlagSet(command, flag.ContinueOnError)
	all := fs.Bool("all", false, "select all entries in the source vault")
	name := fs.String(sourceFlag, "local", "name of the local vault")
	overwrite := fs.Bool("overwrite", false, "replace existing destination entries")
	dryRun := fs.Bool("dry-run", false, "show the plan using metadata only")
	helpSummary := "Copy entries from the signed-in remote vault to a local vault."
	if push {
		helpSummary = "Copy entries from a local vault to the signed-in remote vault."
	}
	doc := commandHelp{
		args:    "[flags] (--all | REF...)",
		summary: helpSummary,
		groups:  []flagGroup{{"Transfer", []string{"all", sourceFlag + " NAME", "overwrite", "dry-run"}}},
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
	if strings.TrimSpace(*name) == "" {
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
	spec, err := source.Resolve(p, *name)
	if err != nil {
		return usageError(command, "%v", err)
	}
	if spec.Kind != source.KindLocal {
		return usageError(command, "--%s source %q must be a local vault", sourceFlag, spec.Name)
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
	summary := fmt.Sprintf("create %d, overwrite %d, skip %d", creates, overwrites, skips)
	for _, item := range plan {
		if *dryRun {
			fmt.Printf("%s %s\n", item.verb, item.ref)
		}
		if push && item.verb != "skip" {
			entry := localByRef[item.ref]
			if entry.Type == "login" || entry.Type == "ssh" || entry.Policy.AllowArgv ||
				len(entry.Policy.AllowedHosts) > 0 || len(entry.Policy.ExpectedCommands) > 0 {
				fmt.Fprintf(os.Stderr, "keyref: note: %q will transfer as a secret value and description only. The remote vault cannot preserve login fields, SSH metadata (including passphrases), or local execution policy.\n", item.ref)
			}
		}
	}
	if *dryRun || creates+overwrites == 0 {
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

	for _, item := range plan {
		if item.verb == "skip" {
			continue
		}
		var code int
		if push {
			code = pushEntry(ctx, c, vault, localByRef[item.ref])
		} else {
			code = pullEntry(ctx, c, vault, item.ref)
		}
		if code != 0 {
			return code
		}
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
	var value []byte
	if err := vault.Use(ctx, entry.Ref, func(raw []byte) error {
		value = bytes.Clone(raw)
		return nil
	}); err != nil {
		if errors.Is(err, local.ErrNotFound) {
			return fatalf(exitcode.UnknownRef, "local ref %q no longer exists", entry.Ref)
		}
		return fatalf(1, "read local ref %q: %v", entry.Ref, err)
	}
	defer clear(value)
	if len(value) > remote.MaxSecret {
		return usageError("push", "ref %q exceeds the remote secret limit of %d bytes", entry.Ref, remote.MaxSecret)
	}
	rawMeta, err := json.Marshal(remote.Metadata{
		Ref: entry.Ref, Mask: local.Mask(value), Size: len(value), Description: entry.Description,
	})
	defer clear(rawMeta)
	if err != nil || len(rawMeta) > remote.MaxMetadata {
		return usageError("push", "ref %q exceeds the remote metadata limit of %d bytes", entry.Ref, remote.MaxMetadata)
	}
	id := remote.ItemID(c.session.VaultKey, entry.Ref)
	key := remote.CipherKey(c.session.VaultKey)
	defer clear(key)
	meta, err := crypto.SealBlob(key, remote.ItemAAD(id, "meta"), rawMeta)
	if err != nil {
		return remoteFail(err)
	}
	sealed, err := crypto.SealBlob(key, remote.ItemAAD(id, "value"), value)
	if err != nil {
		return remoteFail(err)
	}
	if err := c.request(ctx, http.MethodPut, "items/"+id, remote.Item{ID: id, Metadata: meta, Value: sealed}, nil); err != nil {
		return remoteFail(err)
	}
	item, err := c.item(ctx, entry.Ref, true)
	if err != nil {
		return remoteFail(err)
	}
	m, err := c.metadata(item)
	if err != nil {
		return remoteFail(err)
	}
	if m.Ref != entry.Ref || m.Size != len(value) {
		return fatalf(1, "remote metadata verification failed for ref %q", entry.Ref)
	}
	return 0
}

func pullEntry(ctx context.Context, c *remoteClient, vault *local.Store, ref string) int {
	item, err := c.item(ctx, ref, false)
	if err != nil {
		return remoteFail(err)
	}
	m, err := c.metadata(item)
	if err != nil {
		return remoteFail(err)
	}
	raw, err := c.openValue(item)
	defer clear(raw)
	if err != nil {
		return remoteFail(err)
	}
	if len(raw) != m.Size {
		return fatalf(1, "remote value size did not match metadata for ref %q", ref)
	}
	if _, err := vault.Put(ctx, ref, raw, local.PutOptions{Description: m.Description}); err != nil {
		return fatalf(1, "write local ref %q: %v", ref, err)
	}
	return 0
}
