package spdx

import (
	"strings"
)

// ClassificationResult contains detailed legal analysis of a license string.
type ClassificationResult struct {
	Raw            string   `json:"raw"`
	NormalizedSPDX string   `json:"normalized_spdx"`
	RiskTier       RiskTier `json:"risk_tier"`
	IsOSIApproved  bool     `json:"is_osi_approved"`
	IsFSFFree      bool     `json:"is_fsf_free"`
	IsCompound     bool     `json:"is_compound"`
	Confidence     float64  `json:"confidence"`
	Category       string   `json:"category"`
}

// Classifier encapsulates license classification rules.
type Classifier struct{}

// NewClassifier creates an initialized Classifier.
func NewClassifier() *Classifier {
	return &Classifier{}
}

// Classify analyzes a raw license string and returns its SPDX classification.
func (c *Classifier) Classify(raw string) ClassificationResult {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return ClassificationResult{
			Raw:            "",
			NormalizedSPDX: "UNKNOWN",
			RiskTier:       RiskUnknown,
			IsOSIApproved:  false,
			IsFSFFree:      false,
			IsCompound:     false,
			Confidence:     0.0,
			Category:       "Unknown / Missing",
		}
	}

	upper := strings.ToUpper(raw)
	isCompound := strings.Contains(upper, " OR ") || strings.Contains(upper, " AND ") || strings.Contains(raw, "/") || strings.Contains(raw, "(")

	normalized := NormalizeSPDX(raw)
	var risk RiskTier
	var osi, fsf bool
	var category string
	confidence := 1.0

	if isCompound {
		risk = EvaluateExpressionRisk(raw)
		category = "Compound Expression"
		osi = true // compound expressions containing standard licenses
		fsf = true
	} else {
		if rec, exists := BuiltInLicenses[normalized]; exists {
			risk = rec.RiskTier
			osi = rec.IsOSIApproved
			fsf = rec.IsFSFFree
			category = rec.Category
		} else {
			risk = RiskUnknown
			category = "Unclassified"
			confidence = 0.5
		}
	}

	return ClassificationResult{
		Raw:            raw,
		NormalizedSPDX: normalized,
		RiskTier:       risk,
		IsOSIApproved:  osi,
		IsFSFFree:      fsf,
		IsCompound:     isCompound,
		Confidence:     confidence,
		Category:       category,
	}
}
