package main

import (
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/user/licenshield/pkg/manifest"
	"github.com/user/licenshield/pkg/policy"
	"github.com/user/licenshield/pkg/report"
)

const (
	AppName    = "licenshield"
	AppVersion = "0.1.0"
)

func main() {
	var (
		targetPath     string
		policyProfile  string
		outputFormat   string
		outputFile     string
		failOnRisk     string
		allowLicenses  string
		denyLicenses   string
		verbose        bool
		showVersion    bool
	)

	flag.StringVar(&targetPath, "path", ".", "Target file or directory to scan for dependencies")
	flag.StringVar(&targetPath, "p", ".", "Target file or directory (shorthand)")
	flag.StringVar(&policyProfile, "policy", "commercial-safe", "Compliance policy profile: commercial-safe, permissive-only, open-source")
	flag.StringVar(&outputFormat, "format", "table", "Output format: table, json, markdown, spdx")
	flag.StringVar(&outputFormat, "f", "table", "Output format (shorthand)")
	flag.StringVar(&outputFile, "output", "", "Optional file path to write report output")
	flag.StringVar(&outputFile, "o", "", "Output file path (shorthand)")
	flag.StringVar(&failOnRisk, "fail-on-risk", "high", "Fail build with exit code 1 if risk meets or exceeds: low, medium, high, critical")
	flag.StringVar(&allowLicenses, "allow", "", "Comma-separated list of extra allowed SPDX license IDs")
	flag.StringVar(&denyLicenses, "deny", "", "Comma-separated list of forbidden SPDX license IDs")
	flag.BoolVar(&verbose, "verbose", false, "Enable verbose output")
	flag.BoolVar(&verbose, "v", false, "Verbose output (shorthand)")
	flag.BoolVar(&showVersion, "version", false, "Print application version")

	flag.Usage = func() {
		fmt.Fprintf(os.Stderr, "Usage of %s (v%s):\n", AppName, AppVersion)
		fmt.Fprintf(os.Stderr, "  %s [flags]\n\nFlags:\n", AppName)
		flag.PrintDefaults()
		fmt.Fprintf(os.Stderr, "\nExamples:\n")
		fmt.Fprintf(os.Stderr, "  licenshield --path .\n")
		fmt.Fprintf(os.Stderr, "  licenshield --policy commercial-safe --fail-on-risk high\n")
		fmt.Fprintf(os.Stderr, "  licenshield --format spdx --output sbom.spdx.json\n")
		fmt.Fprintf(os.Stderr, "  licenshield --format markdown > compliance-report.md\n")
	}

	flag.Parse()

	if showVersion {
		fmt.Printf("%s v%s — Multi-Ecosystem Dependency License Auditor\n", AppName, AppVersion)
		os.Exit(0)
	}

	absPath, err := filepath.Abs(targetPath)
	if err != nil {
		fmt.Fprintf(os.Stderr, "Error resolving path %q: %v\n", targetPath, err)
		os.Exit(2)
	}

	// 1. Scan and parse dependencies
	deps, err := manifest.ScanAndParse(absPath)
	if err != nil {
		fmt.Fprintf(os.Stderr, "Error scanning dependencies in %q: %v\n", absPath, err)
		os.Exit(2)
	}

	// 2. Configure policy
	var policyCfg policy.PolicyConfig
	switch strings.ToLower(policyProfile) {
	case "permissive-only":
		policyCfg = policy.NewPermissiveOnlyConfig()
	case "open-source":
		policyCfg = policy.NewOpenSourceConfig()
	default:
		policyCfg = policy.NewCommercialSafeConfig()
	}

	if failOnRisk != "" {
		switch strings.ToLower(failOnRisk) {
		case "low":
			policyCfg.FailOnRisk = policy.RiskLevelLow
		case "medium":
			policyCfg.FailOnRisk = policy.RiskLevelMedium
		case "high":
			policyCfg.FailOnRisk = policy.RiskLevelHigh
		case "critical":
			policyCfg.FailOnRisk = policy.RiskLevelCritical
		}
	}

	if allowLicenses != "" {
		for _, lic := range strings.Split(allowLicenses, ",") {
			trimmed := strings.TrimSpace(lic)
			if trimmed != "" {
				policyCfg.Allowlist = append(policyCfg.Allowlist, trimmed)
			}
		}
	}

	if denyLicenses != "" {
		for _, lic := range strings.Split(denyLicenses, ",") {
			trimmed := strings.TrimSpace(lic)
			if trimmed != "" {
				policyCfg.Denylist = append(policyCfg.Denylist, trimmed)
			}
		}
	}

	// 3. Evaluate dependencies against policy
	engine := policy.NewEngine(policyCfg)
	auditReport := engine.Evaluate(deps)

	projectName := filepath.Base(absPath)

	// 4. Render output
	var outContent []byte
	switch strings.ToLower(outputFormat) {
	case "json":
		outContent, err = report.GenerateJSONReport(auditReport)
		if err != nil {
			fmt.Fprintf(os.Stderr, "Error generating JSON report: %v\n", err)
			os.Exit(2)
		}
	case "markdown", "md":
		md := report.GenerateMarkdownReport(projectName, auditReport)
		outContent = []byte(md)
	case "spdx", "sbom":
		outContent, err = report.GenerateSPDX23SBOM(projectName, auditReport)
		if err != nil {
			fmt.Fprintf(os.Stderr, "Error generating SPDX SBOM: %v\n", err)
			os.Exit(2)
		}
	default: // table
		if outputFile != "" {
			var sb strings.Builder
			report.RenderTerminalReport(&sb, projectName, auditReport, verbose)
			outContent = []byte(sb.String())
		} else {
			report.RenderTerminalReport(os.Stdout, projectName, auditReport, verbose)
		}
	}

	if outputFile != "" && len(outContent) > 0 {
		if err := os.WriteFile(outputFile, outContent, 0644); err != nil {
			fmt.Fprintf(os.Stderr, "Error writing output to %s: %v\n", outputFile, err)
			os.Exit(2)
		}
		if outputFormat != "table" {
			fmt.Printf("Wrote %s report to %s (%d bytes)\n", outputFormat, outputFile, len(outContent))
		}
	} else if outputFormat != "table" && len(outContent) > 0 {
		fmt.Println(string(outContent))
	}

	// 5. Exit code based on policy violations and fail-on-risk threshold
	if auditReport.Summary.ShouldFailBuild {
		os.Exit(1)
	}
}
