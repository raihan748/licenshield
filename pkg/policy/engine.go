package policy

import (
	"fmt"
	"math"

	"github.com/user/licenshield/pkg/manifest"
	"github.com/user/licenshield/pkg/spdx"
)

// AuditedPackage contains audit findings and policy determination for a single package.
type AuditedPackage struct {
	Package        manifest.PackageDependency `json:"package"`
	Classification spdx.ClassificationResult  `json:"classification"`
	RiskLevel      RiskLevel                  `json:"risk_level"`
	IsViolation    bool                       `json:"is_violation"`
	IsWarning      bool                       `json:"is_warning"`
	Reason         string                     `json:"reason,omitempty"`
	Remediation    string                     `json:"remediation,omitempty"`
}

// EvaluationSummary aggregates audit metrics and compliance scores.
type EvaluationSummary struct {
	PolicyProfile       PolicyProfile     `json:"policy_profile"`
	TotalPackages       int               `json:"total_packages"`
	DirectPackages      int               `json:"direct_packages"`
	IndirectPackages    int               `json:"indirect_packages"`
	ViolationCount      int               `json:"violation_count"`
	WarningCount        int               `json:"warning_count"`
	PassedCount         int               `json:"passed_count"`
	ComplianceScore     float64           `json:"compliance_score"`
	ShouldFailBuild     bool              `json:"should_fail_build"`
	RiskDistribution    map[RiskLevel]int `json:"risk_distribution"`
	LicenseDistribution map[string]int    `json:"license_distribution"`
	EcosystemCount      map[string]int    `json:"ecosystem_count"`
}

// AuditReport is the full comprehensive evaluation result.
type AuditReport struct {
	Summary  EvaluationSummary `json:"summary"`
	Packages []AuditedPackage  `json:"packages"`
}

// Engine performs license audits against a configured policy.
type Engine struct {
	config     PolicyConfig
	classifier *spdx.Classifier
}

// NewEngine creates an initialized policy Engine.
func NewEngine(cfg PolicyConfig) *Engine {
	return &Engine{
		config:     cfg,
		classifier: spdx.NewClassifier(),
	}
}

// Evaluate audits a slice of discovered dependencies.
func (e *Engine) Evaluate(deps []manifest.PackageDependency) *AuditReport {
	audited := make([]AuditedPackage, 0, len(deps))
	riskDist := make(map[RiskLevel]int)
	licenseDist := make(map[string]int)
	ecoDist := make(map[string]int)

	var directCount, indirectCount, violationCount, warningCount, passedCount int
	totalPenalty := 0

	for _, dep := range deps {
		if dep.IsDirect {
			directCount++
		} else {
			indirectCount++
		}
		ecoDist[string(dep.Ecosystem)]++

		// Determine raw license candidate
		licCandidate := dep.LicenseRaw
		if licCandidate == "" {
			licCandidate = dep.LicenseSPDX
		}

		classRes := e.classifier.Classify(licCandidate)
		risk := TierToRiskLevel(classRes.RiskTier)

		riskDist[risk]++
		licenseDist[classRes.NormalizedSPDX]++

		allowed, reason := e.config.IsAllowed(classRes.NormalizedSPDX, risk, classRes.IsOSIApproved)

		isViolation := !allowed
		isWarning := false
		var remediation string

		if isViolation {
			violationCount++
			totalPenalty += RiskWeight(risk) * 2
			remediation = generateRemediation(dep, classRes.NormalizedSPDX, risk)
		} else {
			// Check if it's a warning level (e.g. Medium risk under commercial-safe, or Unknown)
			if risk == RiskLevelMedium || risk == RiskLevelUnknown {
				isWarning = true
				warningCount++
				totalPenalty += RiskWeight(risk)
				remediation = generateWarningNote(dep, classRes.NormalizedSPDX, risk)
			} else {
				passedCount++
			}
		}

		audited = append(audited, AuditedPackage{
			Package:        dep,
			Classification: classRes,
			RiskLevel:      risk,
			IsViolation:    isViolation,
			IsWarning:      isWarning,
			Reason:         reason,
			Remediation:    remediation,
		})
	}

	// Calculate 0-100 compliance score
	score := 100.0
	if len(deps) > 0 {
		penaltyRatio := float64(totalPenalty) / float64(len(deps)*50)
		score = math.Max(0.0, 100.0-(penaltyRatio*100.0))
		score = math.Round(score*10) / 10
	}

	// Determine if build should fail based on FailOnRisk threshold
	shouldFail := false
	for _, ap := range audited {
		if ap.IsViolation && riskRankLevel(ap.RiskLevel) >= riskRankLevel(e.config.FailOnRisk) {
			shouldFail = true
			break
		}
	}

	return &AuditReport{
		Summary: EvaluationSummary{
			PolicyProfile:       e.config.Profile,
			TotalPackages:       len(deps),
			DirectPackages:      directCount,
			IndirectPackages:    indirectCount,
			ViolationCount:      violationCount,
			WarningCount:        warningCount,
			PassedCount:         passedCount,
			ComplianceScore:     score,
			ShouldFailBuild:     shouldFail,
			RiskDistribution:    riskDist,
			LicenseDistribution: licenseDist,
			EcosystemCount:      ecoDist,
		},
		Packages: audited,
	}
}

func riskRankLevel(l RiskLevel) int {
	switch l {
	case RiskLevelLow:
		return 1
	case RiskLevelMedium:
		return 2
	case RiskLevelHigh:
		return 3
	case RiskLevelCritical:
		return 4
	default:
		return 2
	}
}

func generateRemediation(dep manifest.PackageDependency, spdxID string, risk RiskLevel) string {
	switch risk {
	case RiskLevelCritical:
		return fmt.Sprintf("CRITICAL COPYLEFT: %s is licensed under %s. Interacting over network/API forces backend source disclosure. Isolate behind an out-of-process RPC boundary or replace with a permissive alternative (e.g. Apache-2.0/MIT).", dep.Name, spdxID)
	case RiskLevelHigh:
		return fmt.Sprintf("STRONG COPYLEFT: %s (%s) requires distributing entire source code upon binary release. Replace with a permissive library or obtain a commercial dual license.", dep.Name, spdxID)
	default:
		return fmt.Sprintf("POLICY VIOLATION: %s (%s) is restricted by current policy rules. Review dependency usage.", dep.Name, spdxID)
	}
}

func generateWarningNote(dep manifest.PackageDependency, spdxID string, risk RiskLevel) string {
	if risk == RiskLevelMedium {
		return fmt.Sprintf("Weak copyleft: Ensure %s (%s) is dynamically linked or modifications to its source are contributed back.", dep.Name, spdxID)
	}
	return fmt.Sprintf("Unclassified license: Verify manual licensing terms for %s in upstream repository.", dep.Name)
}
