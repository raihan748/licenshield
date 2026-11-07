package policy

import (
	"strings"
)

// PolicyProfile represents a predefined compliance governance profile.
type PolicyProfile string

const (
	PolicyCommercialSafe PolicyProfile = "commercial-safe" // Standard proprietary backend/commercial SaaS
	PolicyPermissiveOnly PolicyProfile = "permissive-only" // Strictest: only MIT, Apache-2.0, BSD, ISC
	PolicyOpenSource     PolicyProfile = "open-source"     // General FOSS: allows GPL/LGPL, flags AGPL
	PolicyCustom         PolicyProfile = "custom"
)

// PolicyConfig contains rule parameters for evaluating package licenses.
type PolicyConfig struct {
	Profile            PolicyProfile `json:"profile"`
	AllowedRiskLevels  []RiskLevel   `json:"allowed_risk_levels"`
	Allowlist          []string      `json:"allowlist,omitempty"`
	Denylist           []string      `json:"denylist,omitempty"`
	FailOnRisk         RiskLevel     `json:"fail_on_risk"`
	RequireOSIApproved bool          `json:"require_osi_approved"`
}

// NewCommercialSafeConfig creates the default commercial SaaS policy.
// Denies AGPL, SSPL, and strong GPL copyleft. Warns on weak copyleft.
func NewCommercialSafeConfig() PolicyConfig {
	return PolicyConfig{
		Profile: PolicyCommercialSafe,
		AllowedRiskLevels: []RiskLevel{
			RiskLevelLow,
			RiskLevelMedium,
		},
		Denylist: []string{
			"AGPL-1.0-only",
			"AGPL-3.0-only",
			"AGPL-3.0-or-later",
			"SSPL-1.0",
			"GPL-2.0-only",
			"GPL-2.0-or-later",
			"GPL-3.0-only",
			"GPL-3.0-or-later",
			"EUPL-1.1",
			"EUPL-1.2",
			"OSL-3.0",
		},
		FailOnRisk:         RiskLevelHigh,
		RequireOSIApproved: false,
	}
}

// NewPermissiveOnlyConfig creates a strict policy permitting only permissive licenses.
func NewPermissiveOnlyConfig() PolicyConfig {
	return PolicyConfig{
		Profile: PolicyPermissiveOnly,
		AllowedRiskLevels: []RiskLevel{
			RiskLevelLow,
		},
		Allowlist: []string{
			"MIT",
			"Apache-2.0",
			"Apache-1.1",
			"BSD-2-Clause",
			"BSD-3-Clause",
			"0BSD",
			"ISC",
			"Unlicense",
			"CC0-1.0",
			"Zlib",
			"Python-2.0",
			"PostgreSQL",
			"BlueOak-1.0.0",
		},
		FailOnRisk:         RiskLevelMedium,
		RequireOSIApproved: false,
	}
}

// NewOpenSourceConfig creates a standard open source project policy.
func NewOpenSourceConfig() PolicyConfig {
	return PolicyConfig{
		Profile: PolicyOpenSource,
		AllowedRiskLevels: []RiskLevel{
			RiskLevelLow,
			RiskLevelMedium,
			RiskLevelHigh,
		},
		Denylist: []string{
			"SSPL-1.0",
		},
		FailOnRisk:         RiskLevelCritical,
		RequireOSIApproved: false,
	}
}

// IsAllowed checks if an evaluated license passes policy config rules.
func (c *PolicyConfig) IsAllowed(spdxID string, risk RiskLevel, isOSI bool) (bool, string) {
	// 1. Check explicit Denylist
	for _, denied := range c.Denylist {
		if strings.EqualFold(denied, spdxID) {
			return false, "License is explicitly blacklisted by policy denylist"
		}
	}

	// 2. Check explicit Allowlist
	if len(c.Allowlist) > 0 {
		for _, allowed := range c.Allowlist {
			if strings.EqualFold(allowed, spdxID) {
				return true, ""
			}
		}
		return false, "License is not present in policy allowlist"
	}

	// 3. Check OSI requirement
	if c.RequireOSIApproved && !isOSI {
		return false, "License is not OSI-approved"
	}

	// 4. Check Allowed Risk Levels
	for _, allowedRisk := range c.AllowedRiskLevels {
		if allowedRisk == risk {
			return true, ""
		}
	}

	return false, "Risk level " + string(risk) + " exceeds allowed policy threshold"
}
