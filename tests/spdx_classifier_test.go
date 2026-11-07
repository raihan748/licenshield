package tests

import (
	"testing"

	"github.com/user/licenshield/pkg/spdx"
)

func TestSPDXStandardLookup(t *testing.T) {
	classifier := spdx.NewClassifier()

	tests := []struct {
		input       string
		expectedID  string
		expectedTier spdx.RiskTier
		expectedOSI bool
	}{
		{"MIT", "MIT", spdx.RiskPermissive, true},
		{"Apache-2.0", "Apache-2.0", spdx.RiskPermissive, true},
		{"BSD-3-Clause", "BSD-3-Clause", spdx.RiskPermissive, true},
		{"LGPL-2.1-only", "LGPL-2.1-only", spdx.RiskWeakCopyleft, true},
		{"GPL-3.0-only", "GPL-3.0-only", spdx.RiskStrongCopyleft, true},
		{"AGPL-3.0-only", "AGPL-3.0-only", spdx.RiskNetworkViralCopyleft, true},
		{"SSPL-1.0", "SSPL-1.0", spdx.RiskNetworkViralCopyleft, false},
		{"UNLICENSED", "UNLICENSED", spdx.RiskUnknown, false},
	}

	for _, tt := range tests {
		res := classifier.Classify(tt.input)
		if res.NormalizedSPDX != tt.expectedID {
			t.Errorf("input %s: expected ID %s, got %s", tt.input, tt.expectedID, res.NormalizedSPDX)
		}
		if res.RiskTier != tt.expectedTier {
			t.Errorf("input %s: expected tier %s, got %s", tt.input, tt.expectedTier, res.RiskTier)
		}
		if res.IsOSIApproved != tt.expectedOSI {
			t.Errorf("input %s: expected OSI %v, got %v", tt.input, tt.expectedOSI, res.IsOSIApproved)
		}
	}
}

func TestSPDXNormalizationFuzzy(t *testing.T) {
	tests := []struct {
		raw      string
		expected string
	}{
		{"Apache 2.0", "Apache-2.0"},
		{"Apache License, Version 2.0", "Apache-2.0"},
		{"The MIT License", "MIT"},
		{"BSD 3-Clause", "BSD-3-Clause"},
		{"GPLv3", "GPL-3.0-only"},
		{"GPLv2", "GPL-2.0-only"},
		{"AGPLv3", "AGPL-3.0-only"},
		{"LGPLv2.1", "LGPL-2.1-only"},
		{"Mozilla Public License 2.0", "MPL-2.0"},
		{"Public Domain", "CC0-1.0"},
		{"Python Software Foundation License", "Python-2.0"},
	}

	for _, tt := range tests {
		norm := spdx.NormalizeSPDX(tt.raw)
		if norm != tt.expected {
			t.Errorf("raw %q: expected normalized %s, got %s", tt.raw, tt.expected, norm)
		}
	}
}

func TestSPDXExpressionOR(t *testing.T) {
	classifier := spdx.NewClassifier()

	// In OR expression, least restrictive risk is selected
	expr1 := "(MIT OR Apache-2.0)"
	res1 := classifier.Classify(expr1)
	if res1.RiskTier != spdx.RiskPermissive {
		t.Errorf("expected permissive risk for MIT OR Apache, got %s", res1.RiskTier)
	}

	expr2 := "(GPL-3.0-only OR MIT)"
	res2 := classifier.Classify(expr2)
	if res2.RiskTier != spdx.RiskPermissive {
		t.Errorf("expected permissive risk for GPL-3.0 OR MIT, got %s", res2.RiskTier)
	}
}

func TestSPDXExpressionAND(t *testing.T) {
	classifier := spdx.NewClassifier()

	// In AND expression, most restrictive risk is selected
	expr := "(MIT AND GPL-3.0-only)"
	res := classifier.Classify(expr)
	if res.RiskTier != spdx.RiskStrongCopyleft {
		t.Errorf("expected strong copyleft for MIT AND GPL, got %s", res.RiskTier)
	}

	exprNetwork := "(Apache-2.0 AND AGPL-3.0-only)"
	resNet := classifier.Classify(exprNetwork)
	if resNet.RiskTier != spdx.RiskNetworkViralCopyleft {
		t.Errorf("expected network viral copyleft, got %s", resNet.RiskTier)
	}
}

func TestSPDXCargoSlashNotation(t *testing.T) {
	classifier := spdx.NewClassifier()

	// Rust crates often use "MIT / Apache-2.0"
	res := classifier.Classify("MIT / Apache-2.0")
	if res.RiskTier != spdx.RiskPermissive {
		t.Errorf("expected permissive risk for slash notation, got %s", res.RiskTier)
	}
}

func TestSPDXExpressionComplex(t *testing.T) {
	// ((MIT OR Apache-2.0) AND (BSD-3-Clause OR LGPL-2.1-only))
	// Left is Permissive. Right is Min(Permissive, WeakCopyleft) = Permissive.
	// Overall AND between Permissive and Permissive = Permissive.
	risk := spdx.EvaluateExpressionRisk("((MIT OR Apache-2.0) AND (BSD-3-Clause OR LGPL-2.1-only))")
	if risk != spdx.RiskPermissive {
		t.Errorf("expected permissive risk for complex expression, got %s", risk)
	}

	// AND with mandatory LGPL: (MIT AND LGPL-2.1-only)
	risk2 := spdx.EvaluateExpressionRisk("(MIT AND LGPL-2.1-only)")
	if risk2 != spdx.RiskWeakCopyleft {
		t.Errorf("expected weak copyleft risk, got %s", risk2)
	}
}
