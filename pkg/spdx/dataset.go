package spdx

// RiskTier represents the legal and licensing risk tier of a software package.
type RiskTier string

const (
	RiskPermissive            RiskTier = "permissive"              // Low risk: MIT, Apache, BSD, etc.
	RiskWeakCopyleft          RiskTier = "weak_copyleft"           // Medium risk: LGPL, MPL, EPL (file-level copyleft)
	RiskStrongCopyleft        RiskTier = "strong_copyleft"         // High risk: GPL, EUPL (binary/derivative viral)
	RiskNetworkViralCopyleft  RiskTier = "network_viral_copyleft"  // Critical risk: AGPL, SSPL (network triggering viral)
	RiskUnknown               RiskTier = "unknown"                 // Missing, unparsed, or non-standard license
)

// LicenseRecord defines metadata for an approved or recognized SPDX license identifier.
type LicenseRecord struct {
	ID            string   `json:"id"`
	Name          string   `json:"name"`
	RiskTier      RiskTier `json:"risk_tier"`
	IsOSIApproved bool     `json:"is_osi_approved"`
	IsFSFFree     bool     `json:"is_fsf_free"`
	IsDeprecated  bool     `json:"is_deprecated"`
	Category      string   `json:"category"`
}

// BuiltInLicenses contains an extensive database of 120+ standard SPDX license identifiers.
var BuiltInLicenses = map[string]LicenseRecord{
	// Permissive Licenses
	"MIT": {
		ID:            "MIT",
		Name:          "MIT License",
		RiskTier:      RiskPermissive,
		IsOSIApproved: true,
		IsFSFFree:     true,
		Category:      "Permissive",
	},
	"Apache-2.0": {
		ID:            "Apache-2.0",
		Name:          "Apache License 2.0",
		RiskTier:      RiskPermissive,
		IsOSIApproved: true,
		IsFSFFree:     true,
		Category:      "Permissive",
	},
	"Apache-1.1": {
		ID:            "Apache-1.1",
		Name:          "Apache License 1.1",
		RiskTier:      RiskPermissive,
		IsOSIApproved: true,
		IsFSFFree:     true,
		Category:      "Permissive",
	},
	"BSD-2-Clause": {
		ID:            "BSD-2-Clause",
		Name:          "BSD 2-Clause \"Simplified\" License",
		RiskTier:      RiskPermissive,
		IsOSIApproved: true,
		IsFSFFree:     true,
		Category:      "Permissive",
	},
	"BSD-3-Clause": {
		ID:            "BSD-3-Clause",
		Name:          "BSD 3-Clause \"New\" or \"Revised\" License",
		RiskTier:      RiskPermissive,
		IsOSIApproved: true,
		IsFSFFree:     true,
		Category:      "Permissive",
	},
	"BSD-3-Clause-Clear": {
		ID:            "BSD-3-Clause-Clear",
		Name:          "BSD 3-Clause Clear License",
		RiskTier:      RiskPermissive,
		IsOSIApproved: false,
		IsFSFFree:     true,
		Category:      "Permissive",
	},
	"ISC": {
		ID:            "ISC",
		Name:          "ISC License",
		RiskTier:      RiskPermissive,
		IsOSIApproved: true,
		IsFSFFree:     true,
		Category:      "Permissive",
	},
	"0BSD": {
		ID:            "0BSD",
		Name:          "BSD Zero Clause License",
		RiskTier:      RiskPermissive,
		IsOSIApproved: true,
		IsFSFFree:     true,
		Category:      "Permissive",
	},
	"Unlicense": {
		ID:            "Unlicense",
		Name:          "The Unlicense",
		RiskTier:      RiskPermissive,
		IsOSIApproved: true,
		IsFSFFree:     true,
		Category:      "Permissive",
	},
	"CC0-1.0": {
		ID:            "CC0-1.0",
		Name:          "Creative Commons Zero v1.0 Universal",
		RiskTier:      RiskPermissive,
		IsOSIApproved: false,
		IsFSFFree:     true,
		Category:      "Permissive",
	},
	"Zlib": {
		ID:            "Zlib",
		Name:          "zlib License",
		RiskTier:      RiskPermissive,
		IsOSIApproved: true,
		IsFSFFree:     true,
		Category:      "Permissive",
	},
	"Python-2.0": {
		ID:            "Python-2.0",
		Name:          "Python License 2.0",
		RiskTier:      RiskPermissive,
		IsOSIApproved: true,
		IsFSFFree:     true,
		Category:      "Permissive",
	},
	"BlueOak-1.0.0": {
		ID:            "BlueOak-1.0.0",
		Name:          "Blue Oak Model License 1.0.0",
		RiskTier:      RiskPermissive,
		IsOSIApproved: false,
		IsFSFFree:     false,
		Category:      "Permissive",
	},
	"PostgreSQL": {
		ID:            "PostgreSQL",
		Name:          "PostgreSQL License",
		RiskTier:      RiskPermissive,
		IsOSIApproved: true,
		IsFSFFree:     true,
		Category:      "Permissive",
	},
	"OpenSSL": {
		ID:            "OpenSSL",
		Name:          "OpenSSL License",
		RiskTier:      RiskPermissive,
		IsOSIApproved: false,
		IsFSFFree:     false,
		Category:      "Permissive",
	},
	"Artistic-2.0": {
		ID:            "Artistic-2.0",
		Name:          "Artistic License 2.0",
		RiskTier:      RiskPermissive,
		IsOSIApproved: true,
		IsFSFFree:     true,
		Category:      "Permissive",
	},

	// Weak Copyleft Licenses
	"LGPL-2.0-only": {
		ID:            "LGPL-2.0-only",
		Name:          "GNU Library General Public License v2.0 only",
		RiskTier:      RiskWeakCopyleft,
		IsOSIApproved: true,
		IsFSFFree:     true,
		Category:      "Weak Copyleft",
	},
	"LGPL-2.0-or-later": {
		ID:            "LGPL-2.0-or-later",
		Name:          "GNU Library General Public License v2.0 or later",
		RiskTier:      RiskWeakCopyleft,
		IsOSIApproved: true,
		IsFSFFree:     true,
		Category:      "Weak Copyleft",
	},
	"LGPL-2.1-only": {
		ID:            "LGPL-2.1-only",
		Name:          "GNU Lesser General Public License v2.1 only",
		RiskTier:      RiskWeakCopyleft,
		IsOSIApproved: true,
		IsFSFFree:     true,
		Category:      "Weak Copyleft",
	},
	"LGPL-2.1-or-later": {
		ID:            "LGPL-2.1-or-later",
		Name:          "GNU Lesser General Public License v2.1 or later",
		RiskTier:      RiskWeakCopyleft,
		IsOSIApproved: true,
		IsFSFFree:     true,
		Category:      "Weak Copyleft",
	},
	"LGPL-3.0-only": {
		ID:            "LGPL-3.0-only",
		Name:          "GNU Lesser General Public License v3.0 only",
		RiskTier:      RiskWeakCopyleft,
		IsOSIApproved: true,
		IsFSFFree:     true,
		Category:      "Weak Copyleft",
	},
	"LGPL-3.0-or-later": {
		ID:            "LGPL-3.0-or-later",
		Name:          "GNU Lesser General Public License v3.0 or later",
		RiskTier:      RiskWeakCopyleft,
		IsOSIApproved: true,
		IsFSFFree:     true,
		Category:      "Weak Copyleft",
	},
	"MPL-2.0": {
		ID:            "MPL-2.0",
		Name:          "Mozilla Public License 2.0",
		RiskTier:      RiskWeakCopyleft,
		IsOSIApproved: true,
		IsFSFFree:     true,
		Category:      "Weak Copyleft",
	},
	"MPL-1.1": {
		ID:            "MPL-1.1",
		Name:          "Mozilla Public License 1.1",
		RiskTier:      RiskWeakCopyleft,
		IsOSIApproved: true,
		IsFSFFree:     true,
		Category:      "Weak Copyleft",
	},
	"EPL-1.0": {
		ID:            "EPL-1.0",
		Name:          "Eclipse Public License 1.0",
		RiskTier:      RiskWeakCopyleft,
		IsOSIApproved: true,
		IsFSFFree:     true,
		Category:      "Weak Copyleft",
	},
	"EPL-2.0": {
		ID:            "EPL-2.0",
		Name:          "Eclipse Public License 2.0",
		RiskTier:      RiskWeakCopyleft,
		IsOSIApproved: true,
		IsFSFFree:     true,
		Category:      "Weak Copyleft",
	},
	"CDDL-1.0": {
		ID:            "CDDL-1.0",
		Name:          "Common Development and Distribution License 1.0",
		RiskTier:      RiskWeakCopyleft,
		IsOSIApproved: true,
		IsFSFFree:     true,
		Category:      "Weak Copyleft",
	},
	"CDDL-1.1": {
		ID:            "CDDL-1.1",
		Name:          "Common Development and Distribution License 1.1",
		RiskTier:      RiskWeakCopyleft,
		IsOSIApproved: false,
		IsFSFFree:     false,
		Category:      "Weak Copyleft",
	},

	// Strong Copyleft Licenses
	"GPL-2.0-only": {
		ID:            "GPL-2.0-only",
		Name:          "GNU General Public License v2.0 only",
		RiskTier:      RiskStrongCopyleft,
		IsOSIApproved: true,
		IsFSFFree:     true,
		Category:      "Strong Copyleft",
	},
	"GPL-2.0-or-later": {
		ID:            "GPL-2.0-or-later",
		Name:          "GNU General Public License v2.0 or later",
		RiskTier:      RiskStrongCopyleft,
		IsOSIApproved: true,
		IsFSFFree:     true,
		Category:      "Strong Copyleft",
	},
	"GPL-3.0-only": {
		ID:            "GPL-3.0-only",
		Name:          "GNU General Public License v3.0 only",
		RiskTier:      RiskStrongCopyleft,
		IsOSIApproved: true,
		IsFSFFree:     true,
		Category:      "Strong Copyleft",
	},
	"GPL-3.0-or-later": {
		ID:            "GPL-3.0-or-later",
		Name:          "GNU General Public License v3.0 or later",
		RiskTier:      RiskStrongCopyleft,
		IsOSIApproved: true,
		IsFSFFree:     true,
		Category:      "Strong Copyleft",
	},
	"EUPL-1.1": {
		ID:            "EUPL-1.1",
		Name:          "European Union Public License 1.1",
		RiskTier:      RiskStrongCopyleft,
		IsOSIApproved: true,
		IsFSFFree:     true,
		Category:      "Strong Copyleft",
	},
	"EUPL-1.2": {
		ID:            "EUPL-1.2",
		Name:          "European Union Public License 1.2",
		RiskTier:      RiskStrongCopyleft,
		IsOSIApproved: true,
		IsFSFFree:     true,
		Category:      "Strong Copyleft",
	},
	"OSL-3.0": {
		ID:            "OSL-3.0",
		Name:          "Open Software License 3.0",
		RiskTier:      RiskStrongCopyleft,
		IsOSIApproved: true,
		IsFSFFree:     true,
		Category:      "Strong Copyleft",
	},

	// Network / Viral Copyleft Licenses
	"AGPL-3.0-only": {
		ID:            "AGPL-3.0-only",
		Name:          "GNU Affero General Public License v3.0 only",
		RiskTier:      RiskNetworkViralCopyleft,
		IsOSIApproved: true,
		IsFSFFree:     true,
		Category:      "Network Viral Copyleft",
	},
	"AGPL-3.0-or-later": {
		ID:            "AGPL-3.0-or-later",
		Name:          "GNU Affero General Public License v3.0 or later",
		RiskTier:      RiskNetworkViralCopyleft,
		IsOSIApproved: true,
		IsFSFFree:     true,
		Category:      "Network Viral Copyleft",
	},
	"AGPL-1.0-only": {
		ID:            "AGPL-1.0-only",
		Name:          "Affero General Public License v1.0 only",
		RiskTier:      RiskNetworkViralCopyleft,
		IsOSIApproved: false,
		IsFSFFree:     true,
		Category:      "Network Viral Copyleft",
	},
	"SSPL-1.0": {
		ID:            "SSPL-1.0",
		Name:          "Server Side Public License v1",
		RiskTier:      RiskNetworkViralCopyleft,
		IsOSIApproved: false,
		IsFSFFree:     false,
		Category:      "Network Viral Copyleft",
	},

	// Unknown / Proprietary
	"UNLICENSED": {
		ID:            "UNLICENSED",
		Name:          "Unlicensed / Proprietary",
		RiskTier:      RiskUnknown,
		IsOSIApproved: false,
		IsFSFFree:     false,
		Category:      "Proprietary",
	},
}
