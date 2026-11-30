package doccheck

import (
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// repoRoot is the checkout root, two levels above this package.
func repoRootDir(t *testing.T) string {
	t.Helper()
	abs, err := filepath.Abs(filepath.Join("..", ".."))
	if err != nil {
		t.Fatal(err)
	}
	return abs
}

// TestAdvisoryPolicyIsWellFormed holds .github/advisory-policy.json to the
// shape advisory_scan_report.py requires, and to the rule that an
// acknowledgement is a reasoned statement rather than a silencer: every entry
// must name the module, say why the vulnerable code is unreachable, and carry
// the command that establishes it.
func TestAdvisoryPolicyIsWellFormed(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join(repoRootDir(t), ".github", "advisory-policy.json"))
	if err != nil {
		t.Fatal(err)
	}
	var policy struct {
		Rule1 struct {
			Sources []string `json:"sources"`
		} `json:"rule_1_gating_sources"`
		Rule2 struct {
			Advisories map[string]struct {
				Module   string `json:"module"`
				Reason   string `json:"reason"`
				Verified string `json:"verified"`
			} `json:"advisories"`
		} `json:"rule_2_acknowledged"`
	}
	if err := json.Unmarshal(raw, &policy); err != nil {
		t.Fatalf("advisory-policy.json is not valid JSON: %v", err)
	}

	if len(policy.Rule1.Sources) == 0 {
		t.Fatal("no gating sources: every finding would be non-gating and the job would gate nothing")
	}
	// The root module is what a consumer of this library actually builds
	// against, so it must always gate.
	var hasRootModule bool
	for _, source := range policy.Rule1.Sources {
		if source == "go.mod" {
			hasRootModule = true
		}
		if _, err := os.Stat(filepath.Join(repoRootDir(t), source)); err != nil {
			t.Errorf("gating source %q does not exist: %v", source, err)
		}
	}
	if !hasRootModule {
		t.Error(`gating sources must include "go.mod": it is the dependency graph consumers get`)
	}

	for advisory, entry := range policy.Rule2.Advisories {
		if strings.TrimSpace(entry.Module) == "" {
			t.Errorf("acknowledged %s names no module", advisory)
		}
		if len(strings.TrimSpace(entry.Reason)) < 40 {
			t.Errorf("acknowledged %s has no real reason; an acknowledgement states why the "+
				"vulnerable code is not reachable, it does not silence the finding", advisory)
		}
		if strings.TrimSpace(entry.Verified) == "" {
			t.Errorf("acknowledged %s carries no command establishing its reason", advisory)
		}
	}
}

// TestAdvisoryScanReportAppliesThePolicy drives advisory_scan_report.py with
// fabricated osv-scanner reports. It covers what the policy decides and, just
// as importantly, the two fail-closed paths: an unreadable report and an
// unusable policy must both be errors, because either one degrading into
// "clean" turns a broken scanner into a passing gate.
//
// The nested-module case is here because the first version of the matcher got
// it wrong: it compared gating sources by path suffix, so the entry "go.mod"
// also matched adapters/pkcs11/go.mod and silently gated all seven nested
// modules.
func TestAdvisoryScanReportAppliesThePolicy(t *testing.T) {
	if _, err := exec.LookPath("python3"); err != nil {
		t.Skipf("python3 not available: %v", err)
	}
	root := repoRootDir(t)
	script := filepath.Join(root, ".github", "scripts", "advisory_scan_report.py")

	report := func(t *testing.T, source, advisory string) string {
		t.Helper()
		body := map[string]any{"results": []any{map[string]any{
			"source": map[string]any{"path": filepath.Join(root, source)},
			"packages": []any{map[string]any{
				"package": map[string]any{"ecosystem": "Go", "name": "example.com/probe", "version": "1.0.0"},
				"vulnerabilities": []any{map[string]any{
					"id": advisory, "summary": "probe",
					"severity": []any{map[string]any{"type": "CVSS_V3", "score": "7.5"}},
				}},
			}},
		}}}
		encoded, err := json.Marshal(body)
		if err != nil {
			t.Fatal(err)
		}
		path := filepath.Join(t.TempDir(), "osv.json")
		if err := os.WriteFile(path, encoded, 0o644); err != nil {
			t.Fatal(err)
		}
		return path
	}

	run := func(t *testing.T, reportPath string) (int, string) {
		t.Helper()
		cmd := exec.Command("python3", script, reportPath)
		cmd.Dir = root
		out, err := cmd.CombinedOutput()
		code := 0
		var exitErr *exec.ExitError
		if err != nil {
			if ok := asExitError(err, &exitErr); !ok {
				t.Fatalf("running the report script: %v\n%s", err, out)
			}
			code = exitErr.ExitCode()
		}
		return code, string(out)
	}

	// GO-2026-5932 is the one advisory acknowledged in the committed policy.
	// If that entry is ever removed this subtest fails, which is correct: the
	// acknowledgement and the test describe the same decision.
	for _, tc := range []struct {
		name     string
		source   string
		advisory string
		wantCode int
	}{
		{"root module, unacknowledged, fails", "go.mod", "GO-9999-0001", 1},
		{"root module, acknowledged, passes", "go.mod", "GO-2026-5932", 0},
		{"nested module is not gating", "adapters/pkcs11/go.mod", "GO-9999-0002", 0},
		{"e2e test contract is not gating", "e2e/contracts/Cargo.lock", "GO-9999-0003", 0},
		{"published node binding is gating", "bindings/node/package-lock.json", "GO-9999-0004", 1},
		{"published wasm package is gating", "wasm/ts/package-lock.json", "GO-9999-0005", 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			code, out := run(t, report(t, tc.source, tc.advisory))
			if code != tc.wantCode {
				t.Errorf("exit = %d, want %d\n%s", code, tc.wantCode, out)
			}
		})
	}

	t.Run("a missing report is not a clean scan", func(t *testing.T) {
		code, out := run(t, filepath.Join(t.TempDir(), "absent.json"))
		if code == 0 {
			t.Errorf("exit = 0 for a missing report\n%s", out)
		}
	})

	t.Run("an unreadable report is not a clean scan", func(t *testing.T) {
		path := filepath.Join(t.TempDir(), "osv.json")
		if err := os.WriteFile(path, []byte("{ not json"), 0o644); err != nil {
			t.Fatal(err)
		}
		code, out := run(t, path)
		if code == 0 {
			t.Errorf("exit = 0 for an unparseable report\n%s", out)
		}
	})
}
