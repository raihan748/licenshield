package report

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"strings"
	"time"

	"github.com/user/licenshield/pkg/manifest"
	"github.com/user/licenshield/pkg/policy"
)

// SPDX23Document represents a standard SPDX 2.3 JSON SBOM document.
type SPDX23Document struct {
	SPDXVersion       string              `json:"spdxVersion"`
	DataLicense       string              `json:"dataLicense"`
	SPDXID            string              `json:"SPDXID"`
	Name              string              `json:"name"`
	DocumentNamespace string              `json:"documentNamespace"`
	CreationInfo      SPDXCreationInfo    `json:"creationInfo"`
	Packages          []SPDXPackage       `json:"packages"`
	Relationships     []SPDXRelationship  `json:"relationships"`
}

type SPDXCreationInfo struct {
	Created            string   `json:"created"`
	Creators           []string `json:"creators"`
	LicenseListVersion string   `json:"licenseListVersion"`
}

type SPDXChecksum struct {
	Algorithm     string `json:"algorithm"`
	ChecksumValue string `json:"checksumValue"`
}

type SPDXExternalRef struct {
	ReferenceCategory string `json:"referenceCategory"`
	ReferenceType     string `json:"referenceType"`
	ReferenceLocator  string `json:"referenceLocator"`
}

type SPDXPackage struct {
	SPDXID           string            `json:"SPDXID"`
	Name             string            `json:"name"`
	VersionInfo      string            `json:"versionInfo"`
	DownloadLocation string            `json:"downloadLocation"`
	FilesAnalyzed    bool              `json:"filesAnalyzed"`
	LicenseConcluded string            `json:"licenseConcluded"`
	LicenseDeclared  string            `json:"licenseDeclared"`
	CopyrightText    string            `json:"copyrightText"`
	Checksums        []SPDXChecksum    `json:"checksums,omitempty"`
	ExternalRefs     []SPDXExternalRef `json:"externalRefs,omitempty"`
}

type SPDXRelationship struct {
	SPDXElementID      string `json:"spdxElementId"`
	RelatedSPDXElement string `json:"relatedSpdxElement"`
	RelationshipType   string `json:"relationshipType"`
}

// GenerateSPDX23SBOM transforms an audit report into a compliant SPDX 2.3 JSON document.
func GenerateSPDX23SBOM(projectName string, report *policy.AuditReport) ([]byte, error) {
	if projectName == "" {
		projectName = "audited-project"
	}

	docUUID := generateDeterministicUUID(projectName, report.Summary.TotalPackages)
	docNamespace := fmt.Sprintf("https://spdx.org/spdxdocs/%s-%s", cleanIdentifier(projectName), docUUID)

	now := time.Now().UTC().Format(time.RFC3339)

	doc := SPDX23Document{
		SPDXVersion:       "SPDX-2.3",
		DataLicense:       "CC0-1.0",
		SPDXID:            "SPDXRef-DOCUMENT",
		Name:              projectName,
		DocumentNamespace: docNamespace,
		CreationInfo: SPDXCreationInfo{
			Created:            now,
			Creators:           []string{"Tool: licenshield-0.1.0", "Organization: SMK Telkom Developer"},
			LicenseListVersion: "3.23",
		},
		Packages:      make([]SPDXPackage, 0, len(report.Packages)),
		Relationships: make([]SPDXRelationship, 0, len(report.Packages)),
	}

	for i, ap := range report.Packages {
		pkg := ap.Package
		cleanName := cleanIdentifier(pkg.Name)
		spdxID := fmt.Sprintf("SPDXRef-Package-%d-%s", i+1, cleanName)

		downloadLoc := pkg.Source
		if downloadLoc == "" {
			downloadLoc = "NOASSERTION"
		}

		licConcluded := ap.Classification.NormalizedSPDX
		if licConcluded == "" || licConcluded == "UNKNOWN" {
			licConcluded = "NOASSERTION"
		}

		licDeclared := pkg.LicenseRaw
		if licDeclared == "" {
			licDeclared = licConcluded
		}

		purl := generatePURL(pkg)
		var extRefs []SPDXExternalRef
		if purl != "" {
			extRefs = append(extRefs, SPDXExternalRef{
				ReferenceCategory: "PACKAGE-MANAGER",
				ReferenceType:     "purl",
				ReferenceLocator:  purl,
			})
		}

		var checksums []SPDXChecksum
		if pkg.Checksum != "" {
			algo := "SHA256"
			if strings.HasPrefix(pkg.Checksum, "sha512-") || strings.HasPrefix(pkg.Checksum, "sha256-") || strings.HasPrefix(pkg.Checksum, "sha1-") {
				parts := strings.SplitN(pkg.Checksum, "-", 2)
				algo = strings.ToUpper(parts[0])
			} else if strings.HasPrefix(pkg.Checksum, "h1:") {
				algo = "SHA256"
			}
			checksums = append(checksums, SPDXChecksum{
				Algorithm:     algo,
				ChecksumValue: pkg.Checksum,
			})
		}

		doc.Packages = append(doc.Packages, SPDXPackage{
			SPDXID:           spdxID,
			Name:             pkg.Name,
			VersionInfo:      pkg.Version,
			DownloadLocation: downloadLoc,
			FilesAnalyzed:    false,
			LicenseConcluded: licConcluded,
			LicenseDeclared:  licDeclared,
			CopyrightText:    "NOASSERTION",
			Checksums:        checksums,
			ExternalRefs:     extRefs,
		})

		doc.Relationships = append(doc.Relationships, SPDXRelationship{
			SPDXElementID:      "SPDXRef-DOCUMENT",
			RelatedSPDXElement: spdxID,
			RelationshipType:   "DESCRIBES",
		})
	}

	return json.MarshalIndent(doc, "", "  ")
}

func generatePURL(pkg manifest.PackageDependency) string {
	switch pkg.Ecosystem {
	case manifest.EcosystemCargo:
		return fmt.Sprintf("pkg:cargo/%s@%s", pkg.Name, pkg.Version)
	case manifest.EcosystemGo:
		return fmt.Sprintf("pkg:golang/%s@%s", pkg.Name, pkg.Version)
	case manifest.EcosystemNPM:
		return fmt.Sprintf("pkg:npm/%s@%s", pkg.Name, pkg.Version)
	case manifest.EcosystemPython:
		return fmt.Sprintf("pkg:pypi/%s@%s", pkg.Name, pkg.Version)
	default:
		return fmt.Sprintf("pkg:generic/%s@%s", pkg.Name, pkg.Version)
	}
}

func cleanIdentifier(s string) string {
	var sb strings.Builder
	for _, r := range s {
		if (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || r == '-' || r == '.' {
			sb.WriteRune(r)
		} else {
			sb.WriteRune('-')
		}
	}
	res := strings.Trim(sb.String(), "-")
	if res == "" {
		return "pkg"
	}
	return res
}

func generateDeterministicUUID(name string, count int) string {
	h := sha256.New()
	h.Write([]byte(fmt.Sprintf("%s:%d", name, count)))
	sum := hex.EncodeToString(h.Sum(nil))
	return fmt.Sprintf("%s-%s-%s-%s-%s", sum[0:8], sum[8:12], sum[12:16], sum[16:20], sum[20:32])
}
