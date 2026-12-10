// Package compliance verifies FlowGate's strict clean-room & permissive-license
// dependency policy (Apache-2.0 / BSD-3-Clause / MIT only; zero GPL/AGPL code).
package compliance

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// directDependencyAllowlist enumerates every permitted direct module in core/go.mod
// alongside its audited OSI-approved permissive license.
var directDependencyAllowlist = map[string]string{
	"gvisor.dev/gvisor":   "Apache-2.0",
	"github.com/miekg/dns": "BSD-3-Clause",
	"golang.org/x/net":    "BSD-3-Clause",
	"golang.org/x/sync":   "BSD-3-Clause",
	"golang.org/x/sys":    "BSD-3-Clause",
}

// forbiddenModuleSubstrings blocks copyleft proxy/TUN ecosystems from ever entering go.mod.
var forbiddenModuleSubstrings = []string{
	"sing-box",
	"sing-tun",
	"sagernet",
	"mihomo",
	"metacubex",
	"dreamacro",
	"clash",
}

func TestLicenseComplianceGoModAndModuleGraph(t *testing.T) {
	coreDir, err := filepath.Abs(filepath.Join("..", ".."))
	if err != nil {
		t.Fatalf("resolve core dir: %v", err)
	}

	// 1. Parse direct requirements in go.mod and verify every direct dep is allowlisted.
	goModRaw, err := os.ReadFile(filepath.Join(coreDir, "go.mod"))
	if err != nil {
		t.Fatalf("read go.mod: %v", err)
	}
	inRequire := false
	for _, line := range strings.Split(string(goModRaw), "\n") {
		trimmed := strings.TrimSpace(line)
		if trimmed == "require (" {
			inRequire = true
			continue
		}
		if inRequire && trimmed == ")" {
			inRequire = false
			continue
		}
		if !inRequire && !strings.HasPrefix(trimmed, "require ") {
			continue
		}
		if strings.Contains(trimmed, "// indirect") {
			continue
		}
		cleaned := strings.TrimPrefix(trimmed, "require ")
		fields := strings.Fields(cleaned)
		if len(fields) < 2 {
			continue
		}
		modPath := fields[0]
		lic, allowed := directDependencyAllowlist[modPath]
		if !allowed {
			t.Errorf("direct dependency %q is not on the Apache-2.0/BSD-3-Clause/MIT allowlist", modPath)
		} else {
			t.Logf("direct dependency verified: %s (%s)", modPath, lic)
		}
	}

	// 2. Inspect full module graph via `go list -m -f '{{.Path}}\t{{.Dir}}' all`.
	cmd := exec.Command("go", "list", "-m", "-f", "{{.Path}}\t{{.Dir}}", "all")
	cmd.Dir = coreDir
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("go list -m all failed: %v\n%s", err, string(out))
	}

	for _, line := range strings.Split(strings.TrimSpace(string(out)), "\n") {
		if line == "" {
			continue
		}
		parts := strings.SplitN(line, "\t", 2)
		modPath := parts[0]
		modLower := strings.ToLower(modPath)
		for _, bad := range forbiddenModuleSubstrings {
			if strings.Contains(modLower, bad) {
				t.Errorf("forbidden copyleft/restricted module detected in dependency graph: %s", modPath)
			}
		}

		// 3. For every allowlisted direct module with a local directory, audit its LICENSE text.
		if _, isDirect := directDependencyAllowlist[modPath]; isDirect && len(parts) == 2 && parts[1] != "" {
			auditModuleLicenseFile(t, modPath, parts[1])
		}
	}
}

func auditModuleLicenseFile(t *testing.T, modPath, dir string) {
	t.Helper()
	candidates := []string{"LICENSE", "LICENSE.txt", "LICENSE.md", "COPYING"}
	var found string
	for _, name := range candidates {
		p := filepath.Join(dir, name)
		if data, err := os.ReadFile(p); err == nil {
			found = string(data)
			break
		}
	}
	if found == "" {
		t.Errorf("could not locate LICENSE file for direct dependency %s in %s", modPath, dir)
		return
	}
	upper := strings.ToUpper(found)
	if strings.Contains(upper, "GNU GENERAL PUBLIC LICENSE") ||
		strings.Contains(upper, "GNU AFFERO GENERAL PUBLIC LICENSE") {
		t.Errorf("GPL/AGPL license text detected in direct dependency %s", modPath)
	}
}
