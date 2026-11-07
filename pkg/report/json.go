package report

import (
	"encoding/json"

	"github.com/user/licenshield/pkg/policy"
)

// GenerateJSONReport serializes an audit report to formatted JSON bytes.
func GenerateJSONReport(report *policy.AuditReport) ([]byte, error) {
	return json.MarshalIndent(report, "", "  ")
}
