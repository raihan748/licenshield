package tests

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/user/licenshield/pkg/manifest"
	"github.com/user/licenshield/pkg/policy"
	"github.com/user/licenshield/pkg/report"
)

func TestSPDX23SBOMGeneration(t *testing.T) {
	cfg := policy.NewCommercialSafeConfig()
	engine := policy.NewEngine(cfg)

	deps := []manifest.PackageDependency{
		{
			Name:       "tokio",
			Version:    "1.36.0",
			Ecosystem:  manifest.EcosystemCargo,
			LicenseRaw: "MIT",
			Checksum:   "sha256-abcdef123456",
			IsDirect:   true,
		},
		{
			Name:       "express",
			Version:    "4.18.2",
			Ecosystem:  manifest.EcosystemNPM,
			LicenseRaw: "MIT",
			Source:     "https://registry.npmjs.org/express/-/express-4.18.2.tgz",
			IsDirect:   true,
		},
	}

	auditReport := engine.Evaluate(deps)

	sbomBytes, err := report.GenerateSPDX23SBOM("test-project", auditReport)
	if err != nil {
		t.Fatalf("failed to generate SPDX 2.3 SBOM: %v", err)
	}

	var doc report.SPDX23Document
	if err := json.Unmarshal(sbomBytes, &doc); err != nil {
		t.Fatalf("failed to unmarshal generated SBOM JSON: %v", err)
	}

	if doc.SPDXVersion != "SPDX-2.3" {
		t.Errorf("expected SPDX-2.3, got %s", doc.SPDXVersion)
	}
	if doc.DataLicense != "CC0-1.0" {
		t.Errorf("expected CC0-1.0, got %s", doc.DataLicense)
	}
	if doc.SPDXID != "SPDXRef-DOCUMENT" {
		t.Errorf("expected SPDXRef-DOCUMENT, got %s", doc.SPDXID)
	}
	if len(doc.Packages) != 2 {
		t.Fatalf("expected 2 packages in SBOM, got %d", len(doc.Packages))
	}
	if len(doc.Relationships) != 2 {
		t.Errorf("expected 2 DESCRIBES relationships, got %d", len(doc.Relationships))
	}

	p0 := doc.Packages[0]
	if p0.Name != "tokio" || p0.LicenseConcluded != "MIT" {
		t.Errorf("expected tokio with concluded license MIT, got %s %s", p0.Name, p0.LicenseConcluded)
	}
	if len(p0.ExternalRefs) == 0 || p0.ExternalRefs[0].ReferenceLocator != "pkg:cargo/tokio@1.36.0" {
		t.Errorf("expected purl pkg:cargo/tokio@1.36.0, got %v", p0.ExternalRefs)
	}
}

func TestJSONReportGeneration(t *testing.T) {
	cfg := policy.NewCommercialSafeConfig()
	engine := policy.NewEngine(cfg)

	deps := []manifest.PackageDependency{
		{Name: "gin", Version: "v1.9.1", Ecosystem: manifest.EcosystemGo, LicenseRaw: "MIT"},
	}

	auditReport := engine.Evaluate(deps)

	jsonBytes, err := report.GenerateJSONReport(auditReport)
	if err != nil {
		t.Fatalf("failed to generate JSON report: %v", err)
	}

	var parsed policy.AuditReport
	if err := json.Unmarshal(jsonBytes, &parsed); err != nil {
		t.Fatalf("failed to unmarshal JSON report: %v", err)
	}

	if parsed.Summary.TotalPackages != 1 {
		t.Errorf("expected 1 package in parsed JSON, got %d", parsed.Summary.TotalPackages)
	}
}

func TestMarkdownReportGeneration(t *testing.T) {
	cfg := policy.NewCommercialSafeConfig()
	engine := policy.NewEngine(cfg)

	deps := []manifest.PackageDependency{
		{Name: "bad-pkg", Version: "1.0.0", Ecosystem: manifest.EcosystemNPM, LicenseRaw: "AGPL-3.0-only"},
		{Name: "good-pkg", Version: "2.0.0", Ecosystem: manifest.EcosystemGo, LicenseRaw: "Apache-2.0"},
	}

	auditReport := engine.Evaluate(deps)
	md := report.GenerateMarkdownReport("demo-app", auditReport)

	if !strings.Contains(md, "# License Compliance Audit — demo-app") {
		t.Errorf("expected markdown header")
	}
	if !strings.Contains(md, "Policy Violations (Action Required)") {
		t.Errorf("expected policy violations section in markdown")
	}
	if !strings.Contains(md, "bad-pkg") {
		t.Errorf("expected bad-pkg mentioned in markdown")
	}
}
