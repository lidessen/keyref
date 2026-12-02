//go:build e2e

package e2e

import (
	"strings"
	"testing"

	"github.com/lidessen/keyref/proto/wire"
)

const (
	itemBare     = "b00b0000b00b0000b00b0000b00b0000"
	refBare      = "bare-prod"
	secretBare   = "{{API_KEY_bare0001}}"
	itemLegacy   = "0bee00000bee00000bee00000bee0000"
	refLegacy    = "legacy-prod"
	secretLegacy = "{{API_KEY_open0002}}"
	itemNoGrant  = "a0a00000a0a00000a0a00000a0a00000"
	refNoGrant   = "nogrant-prod"
	secretNoGrnt = "{{API_KEY_nogr0003}}"
)

func TestPairedVaultUsesExistingGrantWithoutCommandNames(t *testing.T) {
	o := setupPairedVault(t)
	o.putItemPolicy(t, itemBare, refBare, "sk-****bbbb", secretBare, map[string]any{
		"sensitivity": "standard", "allowedHosts": []string{}, "allowArgv": false,
	})
	o.grantLater(t, itemBare, wire.GrantKindView)
	o.grantLater(t, itemBare, wire.GrantKindUse)
	if sync := runCLI(t, "sync"); sync.code != 0 {
		t.Fatalf("sync exit %d: %s", sync.code, sync.stderr)
	}

	ex := runCLI(t, "exec", "--env", "K="+refBare, "--", helperBin, "print-env")
	if ex.code != 0 || ex.stdout != "K=<redacted:"+refBare+">\n" {
		t.Fatalf("paired exec did not use the grant with redacted output (exit %d)", ex.code)
	}
	assertNotContains(t, "bare item exec", secretBare, ex.stdout, ex.stderr)

	var list wire.ApprovalListResponse
	o.do(t, "GET", "/v1/approvals?status=pending", nil, &list)
	if len(list.Approvals) != 0 {
		t.Fatalf("exec with an existing grant created %d pending approvals", len(list.Approvals))
	}
}

func TestPairedVaultIgnoresRetiredCommandNameFields(t *testing.T) {
	o := setupPairedVault(t)
	o.putItemPolicy(t, itemLegacy, refLegacy, "sk-****cccc", secretLegacy, map[string]any{
		"sensitivity": "standard", "commandPolicy": "deny-shells",
		"allowCommands": []string{"helper"}, "allowedHosts": []string{}, "allowArgv": false,
	})
	o.grantLater(t, itemLegacy, wire.GrantKindView)
	o.grantLater(t, itemLegacy, wire.GrantKindUse)
	if sync := runCLI(t, "sync"); sync.code != 0 {
		t.Fatalf("sync exit %d: %s", sync.code, sync.stderr)
	}

	ex := runCLI(t, "exec", "--env", "K="+refLegacy, "--", "/usr/bin/printenv", "K")
	if ex.code != 0 || ex.stdout != "<redacted:"+refLegacy+">\n" {
		t.Fatalf("legacy paired item did not run with redacted output (exit %d)", ex.code)
	}
	assertNotContains(t, "legacy paired exec", secretLegacy, ex.stdout, ex.stderr)
}

// TestStandardItemWithoutUseGrantRequiresApproval pins §I: an item whose
// meta says standard but for which this device holds no use grant takes
// the approval round. The decision delivers a one-time item key, the
// value is injected and redacted, and nothing is cached: a second exec
// with no responder times out with exit 13.
func TestStandardItemWithoutUseGrantRequiresApproval(t *testing.T) {
	o := setupPairedVault(t)
	o.putItemPolicy(t, itemNoGrant, refNoGrant, "sk-****dddd", secretNoGrnt, map[string]any{
		"sensitivity": "standard", "allowedHosts": []string{"api.example.com"},
		"allowArgv": false,
	})
	// View only: no long-lived item key, so exec must ask the phone.
	o.grantLater(t, itemNoGrant, wire.GrantKindView)
	if sync := runCLI(t, "sync"); sync.code != 0 {
		t.Fatalf("sync exit %d: %s", sync.code, sync.stderr)
	}

	done := o.serveOneApprovalFor(t, itemNoGrant, refNoGrant, decideApprove, nil)
	ex := runCLI(t, "exec", "--env", "K="+refNoGrant, "--", helperBin, "print-env")
	done.Wait()
	if ex.code != 0 {
		t.Fatalf("no-grant exec exit %d: %s %s", ex.code, ex.stdout, ex.stderr)
	}
	if !strings.Contains(ex.stdout, "K=<redacted:"+refNoGrant+">") {
		t.Fatalf("no-grant exec output not redacted:\n%s", ex.stdout)
	}
	assertNotContains(t, "no-grant exec", secretNoGrnt, ex.stdout, ex.stderr)
	if o.lastApprovalID == "" {
		t.Fatal("no approval request was recorded")
	}
	assertApprovalStatus(t, o, o.lastApprovalID, wire.ApprovalStatusConsumed)

	// The one-time key is not cached: with no responder the second exec
	// must ask again and time out.
	ex2 := runCLI(t, "exec", "--timeout", "3", "--env", "K="+refNoGrant, "--", helperBin, "print-env")
	if ex2.code != 13 {
		t.Fatalf("second no-grant exec exit %d, want 13\nstdout: %s\nstderr: %s", ex2.code, ex2.stdout, ex2.stderr)
	}
	assertNotContains(t, "second no-grant exec", secretNoGrnt, ex2.stdout, ex2.stderr)
}

// assertNotContains fails when any output carries the fixture secret.
func assertNotContains(t *testing.T, where, secret string, outputs ...string) {
	t.Helper()
	for _, out := range outputs {
		if strings.Contains(out, secret) {
			t.Fatalf("%s leaked its fixture secret: %.120q", where, out)
		}
	}
}
