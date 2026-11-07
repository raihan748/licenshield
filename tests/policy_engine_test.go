package tests

import (
	"testing"

	"github.com/user/licenshield/pkg/manifest"
	"github.com/user/licenshield/pkg/policy"
)

func TestCommercialSafePolicy(t *testing.T) {
	cfg := policy.NewCommercialSafeConfig()
	engine := policy.NewEngine(cfg)

	deps := []manifest.PackageDependency{
		{Name: "permissive-pkg", Version: "1.0.0", Ecosystem: manifest.EcosystemNPM, LicenseRaw: "MIT", IsDirect: true},
		{Name: "weak-copyleft-pkg", Version: "2.1.0", Ecosystem: manifest.EcosystemCargo, LicenseRaw: "LGPL-2.1-only", IsDirect: true},
		{Name: "strong-copyleft-pkg", Version: "3.0.0", Ecosystem: manifest.EcosystemGo, LicenseRaw: "GPL-3.0-only", IsDirect: true},
		{Name: "network-viral-pkg", Version: "1.0.0", Ecosystem: manifest.EcosystemPython, LicenseRaw: "AGPL-3.0-only", IsDirect: true},
	}

	report := engine.Evaluate(deps)

	if report.Summary.TotalPackages != 4 {
		t.Fatalf("expected 4 packages, got %d", report.Summary.TotalPackages)
	}

	// In commercial-safe:
	// - MIT: passed
	// - LGPL-2.1: warning (allowed risk level, but generates compliance note)
	// - GPL-3.0: violation (denylist / exceeds threshold)
	// - AGPL-3.0: violation (denylist / critical risk)
	if report.Summary.ViolationCount != 2 {
		t.Errorf("expected 2 violations, got %d", report.Summary.ViolationCount)
	}
	if report.Summary.WarningCount != 1 {
		t.Errorf("expected 1 warning (LGPL), got %d", report.Summary.WarningCount)
	}
	if !report.Summary.ShouldFailBuild {
		t.Errorf("expected ShouldFailBuild to be true due to GPL and AGPL")
	}
}

func TestPermissiveOnlyPolicy(t *testing.T) {
	cfg := policy.NewPermissiveOnlyConfig()
	engine := policy.NewEngine(cfg)

	deps := []manifest.PackageDependency{
		{Name: "pkg-mit", Version: "1.0.0", LicenseRaw: "MIT"},
		{Name: "pkg-apache", Version: "2.0.0", LicenseRaw: "Apache-2.0"},
		{Name: "pkg-lgpl", Version: "3.0.0", LicenseRaw: "LGPL-3.0-only"},
	}

	report := engine.Evaluate(deps)

	// Under permissive-only, LGPL is a violation because only RiskLevelLow is allowed
	if report.Summary.ViolationCount != 1 {
		t.Errorf("expected 1 violation for LGPL under permissive-only, got %d", report.Summary.ViolationCount)
	}
	if report.Summary.PassedCount != 2 {
		t.Errorf("expected 2 passed packages, got %d", report.Summary.PassedCount)
	}
}

func TestOpenSourcePolicy(t *testing.T) {
	cfg := policy.NewOpenSourceConfig()
	engine := policy.NewEngine(cfg)

	deps := []manifest.PackageDependency{
		{Name: "pkg-gpl", Version: "1.0.0", LicenseRaw: "GPL-3.0-only"},
		{Name: "pkg-sspl", Version: "1.0.0", LicenseRaw: "SSPL-1.0"},
	}

	report := engine.Evaluate(deps)

	// Under open-source: GPL is allowed. SSPL is explicitly denied.
	if report.Summary.ViolationCount != 1 {
		t.Errorf("expected exactly 1 violation (SSPL), got %d", report.Summary.ViolationCount)
	}
}

func TestCustomAllowDenyList(t *testing.T) {
	cfg := policy.PolicyConfig{
		Profile:           policy.PolicyCustom,
		AllowedRiskLevels: []policy.RiskLevel{policy.RiskLevelLow, policy.RiskLevelMedium},
		Allowlist:         []string{"Custom-Approved-License"},
		Denylist:          []string{"Forbidden-License"},
		FailOnRisk:        policy.RiskLevelHigh,
	}

	engine := policy.NewEngine(cfg)

	deps := []manifest.PackageDependency{
		{Name: "pkg-approved", Version: "1.0.0", LicenseRaw: "Custom-Approved-License"},
		{Name: "pkg-forbidden", Version: "1.0.0", LicenseRaw: "Forbidden-License"},
	}

	report := engine.Evaluate(deps)

	for _, p := range report.Packages {
		if p.Package.Name == "pkg-approved" && p.IsViolation {
			t.Errorf("pkg-approved should not be a violation")
		}
		if p.Package.Name == "pkg-forbidden" && !p.IsViolation {
			t.Errorf("pkg-forbidden should be a violation")
		}
	}
}

func TestPolicyEngineViolationsAndRemediation(t *testing.T) {
	cfg := policy.NewCommercialSafeConfig()
	engine := policy.NewEngine(cfg)

	deps := []manifest.PackageDependency{
		{Name: "agpl-driver", Version: "0.4.1", LicenseRaw: "AGPL-3.0-only"},
	}

	report := engine.Evaluate(deps)

	if len(report.Packages) != 1 {
		t.Fatalf("expected 1 audited package, got %d", len(report.Packages))
	}

	ap := report.Packages[0]
	if !ap.IsViolation {
		t.Errorf("expected violation for AGPL driver")
	}
	if ap.RiskLevel != policy.RiskLevelCritical {
		t.Errorf("expected Critical risk level, got %s", ap.RiskLevel)
	}
	if ap.Remediation == "" {
		t.Errorf("expected non-empty actionable remediation guidance")
	}
	if report.Summary.ComplianceScore >= 100.0 {
		t.Errorf("expected penalty in compliance score, got %f", report.Summary.ComplianceScore)
	}
}
