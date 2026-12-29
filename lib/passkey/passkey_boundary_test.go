package passkey

import (
	"os/exec"
	"strings"
	"testing"
)

// TestPackageHasNoExternalProductionDependencies pins the pure-Go stdlib-only
// boundary of lib/passkey: production imports must contain no external modules
// and no other keyref packages.
func TestPackageHasNoExternalProductionDependencies(t *testing.T) {
	out, err := exec.Command("go", "list", "-deps", "-f", "{{if not .Standard}}{{.ImportPath}}{{end}}", ".").Output()
	if err != nil {
		t.Fatalf("go list -deps: %v", err)
	}
	for _, dep := range strings.Fields(string(out)) {
		if dep != "github.com/lidessen/keyref/lib/passkey" {
			t.Errorf("lib/passkey has external production dependency %q", dep)
		}
	}
}
