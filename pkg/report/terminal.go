package report

import (
	"fmt"
	"io"
	"strings"

	"github.com/user/licenshield/pkg/policy"
)

const (
	ansiReset   = "\033[0m"
	ansiBold    = "\033[1m"
	ansiRed     = "\033[31m"
	ansiGreen   = "\033[32m"
	ansiYellow  = "\033[33m"
	ansiBlue    = "\033[34m"
	ansiMagenta = "\033[35m"
	ansiCyan    = "\033[36m"
	ansiGray    = "\033[90m"
)

// RenderTerminalReport prints a colorized terminal compliance report.
func RenderTerminalReport(w io.Writer, projectName string, report *policy.AuditReport, verbose bool) {
	fmt.Fprintln(w, "")
	fmt.Fprintf(w, "%s%s================================================================================%s\n", ansiCyan, ansiBold, ansiReset)
	fmt.Fprintf(w, "%s%s  LICENSHIELD v0.1.0 — Open Source Legal & SPDX Compliance Auditor%s\n", ansiCyan, ansiBold, ansiReset)
	fmt.Fprintf(w, "%s%s================================================================================%s\n", ansiCyan, ansiBold, ansiReset)
	fmt.Fprintf(w, " Project Target: %s%s%s\n", ansiBold, projectName, ansiReset)
	fmt.Fprintf(w, " Policy Profile: %s%s%s\n", ansiYellow, report.Summary.PolicyProfile, ansiReset)
	fmt.Fprintf(w, " Total Packages: %s%d%s (Direct: %d, Transitive: %d)\n",
		ansiBold, report.Summary.TotalPackages, ansiReset, report.Summary.DirectPackages, report.Summary.IndirectPackages)

	// Score badge
	scoreColor := ansiGreen
	if report.Summary.ComplianceScore < 70.0 {
		scoreColor = ansiRed
	} else if report.Summary.ComplianceScore < 90.0 {
		scoreColor = ansiYellow
	}
	fmt.Fprintf(w, " Compliance Score: %s%s%.1f / 100%s\n", scoreColor, ansiBold, report.Summary.ComplianceScore, ansiReset)

	statusStr := fmt.Sprintf("%s%s[PASSED]%s", ansiGreen, ansiBold, ansiReset)
	if report.Summary.ShouldFailBuild {
		statusStr = fmt.Sprintf("%s%s[POLICY VIOLATION DETECTED]%s", ansiRed, ansiBold, ansiReset)
	}
	fmt.Fprintf(w, " Final Status:   %s\n", statusStr)
	fmt.Fprintln(w, "")

	// Risk breakdown
	fmt.Fprintf(w, "%s-- Risk Distribution --------------------------------------------------------%s\n", ansiGray, ansiReset)
	printRiskBar(w, "CRITICAL (Network Viral)", report.Summary.RiskDistribution[policy.RiskLevelCritical], ansiRed)
	printRiskBar(w, "HIGH (Strong Copyleft) ", report.Summary.RiskDistribution[policy.RiskLevelHigh], ansiRed)
	printRiskBar(w, "MEDIUM (Weak Copyleft) ", report.Summary.RiskDistribution[policy.RiskLevelMedium], ansiYellow)
	printRiskBar(w, "LOW (Permissive)       ", report.Summary.RiskDistribution[policy.RiskLevelLow], ansiGreen)
	printRiskBar(w, "UNKNOWN (Unclassified) ", report.Summary.RiskDistribution[policy.RiskLevelUnknown], ansiMagenta)
	fmt.Fprintln(w, "")

	// Violations section
	if report.Summary.ViolationCount > 0 {
		fmt.Fprintf(w, "%s%s-- POLICY VIOLATIONS (%d) -------------------------------------------------%s\n", ansiRed, ansiBold, report.Summary.ViolationCount, ansiReset)
		for i, ap := range report.Packages {
			if ap.IsViolation {
				fmt.Fprintf(w, "\n%s[%d] %s@%s (%s)%s\n", ansiBold, i+1, ap.Package.Name, ap.Package.Version, ap.Package.Ecosystem, ansiReset)
				fmt.Fprintf(w, "    License:   %s%s%s (Risk: %s%s%s)\n", ansiYellow, ap.Classification.NormalizedSPDX, ansiReset, ansiRed, ap.RiskLevel, ansiReset)
				fmt.Fprintf(w, "    Reason:    %s%s%s\n", ansiRed, ap.Reason, ansiReset)
				fmt.Fprintf(w, "    Guidance:  %s\n", ap.Remediation)
			}
		}
		fmt.Fprintln(w, "")
	}

	// Warnings section
	if report.Summary.WarningCount > 0 && verbose {
		fmt.Fprintf(w, "%s%s-- COMPLIANCE WARNINGS (%d) ----------------------------------------------%s\n", ansiYellow, ansiBold, report.Summary.WarningCount, ansiReset)
		for i, ap := range report.Packages {
			if ap.IsWarning {
				fmt.Fprintf(w, " [%d] %s@%s -> %s (%s)\n", i+1, ap.Package.Name, ap.Package.Version, ap.Classification.NormalizedSPDX, ap.Remediation)
			}
		}
		fmt.Fprintln(w, "")
	}

	// Package inventory table (in verbose mode or if requested)
	if verbose || report.Summary.TotalPackages <= 20 {
		fmt.Fprintf(w, "%s-- Package License Inventory -------------------------------------------------%s\n", ansiGray, ansiReset)
		fmt.Fprintf(w, "%-30s %-12s %-8s %-20s %-10s\n", "PACKAGE", "VERSION", "ECO", "LICENSE (SPDX)", "RISK")
		fmt.Fprintf(w, "%-30s %-12s %-8s %-20s %-10s\n", "-------", "-------", "---", "--------------", "----")
		for _, ap := range report.Packages {
			riskColor := getRiskColor(ap.RiskLevel)
			pkgName := truncateString(ap.Package.Name, 29)
			licName := truncateString(ap.Classification.NormalizedSPDX, 19)
			fmt.Fprintf(w, "%-30s %-12s %-8s %-20s %s%-10s%s\n",
				pkgName, ap.Package.Version, ap.Package.Ecosystem, licName, riskColor, ap.RiskLevel, ansiReset)
		}
		fmt.Fprintln(w, "")
	}

	fmt.Fprintf(w, "%s================================================================================%s\n", ansiCyan, ansiReset)
}

func printRiskBar(w io.Writer, label string, count int, color string) {
	barLen := count * 2
	if barLen > 30 {
		barLen = 30
	}
	bar := strings.Repeat("#", barLen)
	fmt.Fprintf(w, "  %-24s : %s%3d%s %s%s%s\n", label, ansiBold, count, ansiReset, color, bar, ansiReset)
}

func getRiskColor(risk policy.RiskLevel) string {
	switch risk {
	case policy.RiskLevelCritical, policy.RiskLevelHigh:
		return ansiRed
	case policy.RiskLevelMedium:
		return ansiYellow
	case policy.RiskLevelLow:
		return ansiGreen
	default:
		return ansiMagenta
	}
}

func truncateString(s string, max int) string {
	if len(s) > max {
		return s[:max-3] + "..."
	}
	return s
}
