package policy

import (
	"github.com/user/licenshield/pkg/spdx"
)

// RiskLevel represents the severity of a license compliance risk.
type RiskLevel string

const (
	RiskLevelLow      RiskLevel = "LOW"
	RiskLevelMedium   RiskLevel = "MEDIUM"
	RiskLevelHigh     RiskLevel = "HIGH"
	RiskLevelCritical RiskLevel = "CRITICAL"
	RiskLevelUnknown  RiskLevel = "UNKNOWN"
)

// TierToRiskLevel converts an SPDX RiskTier to a Policy RiskLevel.
func TierToRiskLevel(tier spdx.RiskTier) RiskLevel {
	switch tier {
	case spdx.RiskPermissive:
		return RiskLevelLow
	case spdx.RiskWeakCopyleft:
		return RiskLevelMedium
	case spdx.RiskStrongCopyleft:
		return RiskLevelHigh
	case spdx.RiskNetworkViralCopyleft:
		return RiskLevelCritical
	default:
		return RiskLevelUnknown
	}
}

// RiskDescription returns an actionable legal explanation for each risk level.
func RiskDescription(level RiskLevel) string {
	switch level {
	case RiskLevelLow:
		return "Permissive license: requires copyright notice and disclaimer in binary distribution. Minimal commercial risk."
	case RiskLevelMedium:
		return "Weak copyleft license: modifications to this library must remain open source. Dynamic linking is permitted without virality."
	case RiskLevelHigh:
		return "Strong copyleft license: distributing software linked (statically or dynamically) with this dependency mandates open-sourcing the entire derivative codebase."
	case RiskLevelCritical:
		return "Network viral copyleft (AGPL/SSPL): interacting with this software over a network/API triggers complete source code disclosure mandates for backend services."
	default:
		return "Unlicensed or unclassified: ambiguous legal terms; distribution poses potential copyright infringement risks."
	}
}

// RiskWeight returns numerical penalty for compliance scoring.
func RiskWeight(level RiskLevel) int {
	switch level {
	case RiskLevelLow:
		return 0
	case RiskLevelMedium:
		return 5
	case RiskLevelHigh:
		return 25
	case RiskLevelCritical:
		return 50
	default:
		return 15
	}
}
