// Package compliance verifies FlowGate's strict clean-room & permissive-license
// dependency policy (Apache-2.0 / BSD-3-Clause / MIT only; zero GPL/AGPL code)
// across both direct and indirect modules, plus THIRD_PARTY_NOTICES.md completeness.
package compliance

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// dependencyAllowlist enumerates every permitted direct AND indirect module in core/go.mod
// alongside its audited OSI-approved permissive license.
var dependencyAllowlist = map[string]string{
	// Direct dependencies
	"gvisor.dev/gvisor":             "Apache-2.0",
	"github.com/miekg/dns":          "BSD-3-Clause",
	"github.com/gorilla/websocket":  "BSD-2-Clause",
	"github.com/Microsoft/go-winio": "MIT",
	"golang.org/x/crypto":           "BSD-3-Clause",
	"golang.org/x/net":              "BSD-3-Clause",
	"golang.org/x/sync":             "BSD-3-Clause",
	"golang.org/x/sys":              "BSD-3-Clause",
	"gopkg.in/yaml.v3":              "MIT/Apache-2.0",
	// Indirect dependencies
	"github.com/google/btree": "Apache-2.0",
	"golang.org/x/exp":        "BSD-3-Clause",
	"golang.org/x/time":       "BSD-3-Clause",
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
	"v2ray-core",
	"xray-core",
}

func TestLicenseComplianceGoModAndFullModuleGraph(t *testing.T) {
	coreDir, err := filepath.Abs(filepath.Join("..", ".."))
	if err != nil {
		t.Fatalf("resolve core dir: %v", err)
	}
	repoRoot := filepath.Dir(coreDir)

	// 1. Parse ALL requirements (both direct and indirect) in core/go.mod and verify allowlist.
	goModRaw, err := os.ReadFile(filepath.Join(coreDir, "go.mod"))
	if err != nil {
		t.Fatalf("read go.mod: %v", err)
	}
	requiredModules := make(map[string]bool)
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
		cleaned := strings.TrimPrefix(trimmed, "require ")
		if idx := strings.Index(cleaned, "//"); idx >= 0 {
			cleaned = strings.TrimSpace(cleaned[:idx])
		}
		fields := strings.Fields(cleaned)
		if len(fields) < 2 {
			continue
		}
		modPath := fields[0]
		requiredModules[modPath] = true
		lic, allowed := dependencyAllowlist[modPath]
		if !allowed {
			t.Errorf("module %q in go.mod is not on the Apache-2.0/BSD-3-Clause/MIT allowlist", modPath)
		} else {
			t.Logf("go.mod dependency verified: %s (%s)", modPath, lic)
		}
	}
	if len(requiredModules) == 0 {
		t.Fatal("expected at least one required module in go.mod")
	}

	// 2. Verify THIRD_PARTY_NOTICES.md exists and documents every required direct & indirect module.
	noticesPath := filepath.Join(repoRoot, "THIRD_PARTY_NOTICES.md")
	noticesRaw, err := os.ReadFile(noticesPath)
	if err != nil {
		t.Fatalf("read THIRD_PARTY_NOTICES.md: %v", err)
	}
	noticesText := string(noticesRaw)
	for modPath := range requiredModules {
		if !strings.Contains(noticesText, modPath) {
			t.Errorf("THIRD_PARTY_NOTICES.md is missing attribution for module %q", modPath)
		}
	}

	// 3. Inspect full module graph via `go list -m -f '{{.Path}}\t{{.Dir}}' all`.
	// Modules required by go.mod but only imported under another GOOS (e.g.
	// windows-only github.com/Microsoft/go-winio on a darwin runner) are absent
	// from the local module cache, so `go list` reports an empty Dir and the
	// LICENSE audit silently skipped them whenever the runner's cache happened
	// to lack them. Download the full build list first so every required
	// module is audited on every platform.
	dl := exec.Command("go", "mod", "download")
	dl.Dir = coreDir
	if out, dlErr := dl.CombinedOutput(); dlErr != nil {
		t.Fatalf("go mod download failed: %v\n%s", dlErr, string(out))
	}
	cmd := exec.Command("go", "list", "-m", "-f", "{{.Path}}\t{{.Dir}}", "all")
	cmd.Dir = coreDir
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("go list -m all failed: %v\n%s", err, string(out))
	}

	auditedLocalCount := 0
	for _, line := range strings.Split(strings.TrimSpace(string(out)), "\n") {
		if line == "" {
			continue
		}
		parts := strings.SplitN(line, "\t", 2)
		modPath := parts[0]
		modDir := ""
		if len(parts) == 2 {
			modDir = strings.TrimSpace(parts[1])
		}
		if modPath == "flowgate.local/core" {
			continue
		}
		modLower := strings.ToLower(modPath)
		for _, bad := range forbiddenModuleSubstrings {
			if strings.Contains(modLower, bad) {
				t.Errorf("forbidden copyleft/restricted module detected in dependency graph: %s", modPath)
			}
		}

		// Audit LICENSE file for EVERY module downloaded locally (both direct and indirect!).
		if modDir != "" {
			auditedLocalCount++
			auditModuleLicenseFile(t, modPath, modDir)
		} else if requiredModules[modPath] {
			t.Errorf("required module %s has no local directory for LICENSE audit", modPath)
		}
	}
	if auditedLocalCount < len(requiredModules) {
		t.Errorf("expected to audit at least %d local modules, audited %d", len(requiredModules), auditedLocalCount)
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
		t.Errorf("could not locate LICENSE file for dependency %s in %s", modPath, dir)
		return
	}
	upper := strings.ToUpper(found)
	if strings.Contains(upper, "GNU GENERAL PUBLIC LICENSE") ||
		strings.Contains(upper, "GNU AFFERO GENERAL PUBLIC LICENSE") ||
		strings.Contains(upper, "GNU LESSER GENERAL PUBLIC LICENSE") {
		t.Errorf("GPL/AGPL/LGPL license text detected in dependency %s", modPath)
	}
}

func TestWintunBinaryComplianceAndNoCommittedDLL(t *testing.T) {
	coreDir, err := filepath.Abs(filepath.Join("..", ".."))
	if err != nil {
		t.Fatalf("resolve core dir: %v", err)
	}
	repoRoot := filepath.Dir(coreDir)

	noticesRaw, err := os.ReadFile(filepath.Join(repoRoot, "THIRD_PARTY_NOTICES.md"))
	if err != nil {
		t.Fatalf("read THIRD_PARTY_NOTICES.md: %v", err)
	}
	notices := string(noticesRaw)
	requiredTokens := []string{
		"https://www.wintun.net/builds/wintun-0.14.1.zip",
		"07c256185d6ee3652e09fa55c0b673e2624b565e02c4b9091c79ca7d2f24ef51",
		"e5da8447dc2c320edc0fc52fa01885c103de8c118481f683643cacc3220dafce",
		"f7ba89005544be9d85231a9e0d5f23b2d15b3311667e2dad0debd344918a3f80",
		"Prebuilt Binaries License",
	}
	for _, tok := range requiredTokens {
		if !strings.Contains(notices, tok) {
			t.Errorf("THIRD_PARTY_NOTICES.md is missing required Wintun attribution token %q", tok)
		}
	}

	// Ensure wintun.dll / wintun-*.zip binaries are never committed inside tracked repo paths
	// (ignoring gitignored build output directories like dist/ and .git/).
	err = filepath.WalkDir(repoRoot, func(path string, d os.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if d.IsDir() {
			name := d.Name()
			if name == ".git" || name == "dist" || name == "bin" || name == "obj" {
				return filepath.SkipDir
			}
			return nil
		}
		lower := strings.ToLower(d.Name())
		if lower == "wintun.dll" || (strings.HasPrefix(lower, "wintun-") && strings.HasSuffix(lower, ".zip")) {
			t.Errorf("Wintun binary artifact must not be committed to git: %s", path)
		}
		return nil
	})
	if err != nil {
		t.Fatalf("walk repo root: %v", err)
	}
}
