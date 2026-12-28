package local

import (
	"os/exec"
	"strings"
	"testing"
)

// TestPackageHasNoKeyringOrCLIDependencies pins the pure lib/local
// boundary: the offline store package must not pull in keyring, D-Bus,
// wincred, lib/localvault or any cli package, directly or transitively.
func TestPackageHasNoKeyringOrCLIDependencies(t *testing.T) {
	out, err := exec.Command("go", "list", "-deps", ".").Output()
	if err != nil {
		t.Fatalf("go list -deps: %v", err)
	}
	forbidden := []string{
		"zalando/go-keyring",
		"godbus",
		"wincred",
		"github.com/lidessen/keyref/lib/localvault",
		"github.com/lidessen/keyref/cli",
	}
	for _, dep := range strings.Fields(string(out)) {
		for _, bad := range forbidden {
			if strings.Contains(dep, bad) {
				t.Errorf("lib/local depends on forbidden package %q (matched %q)", dep, bad)
			}
		}
	}
}
