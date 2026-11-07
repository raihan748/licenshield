package manifest

// Ecosystem represents the target dependency package manager ecosystem.
type Ecosystem string

const (
	EcosystemCargo   Ecosystem = "cargo"
	EcosystemGo      Ecosystem = "go"
	EcosystemNPM     Ecosystem = "npm"
	EcosystemPython  Ecosystem = "python"
	EcosystemUnknown Ecosystem = "unknown"
)

// PackageDependency represents a normalized third-party software dependency
// parsed from any supported lockfile or manifest.
type PackageDependency struct {
	Name         string            `json:"name"`
	Version      string            `json:"version"`
	Ecosystem    Ecosystem         `json:"ecosystem"`
	LicenseRaw   string            `json:"license_raw,omitempty"`
	LicenseSPDX  string            `json:"license_spdx,omitempty"`
	IsDirect     bool              `json:"is_direct"`
	Checksum     string            `json:"checksum,omitempty"`
	Source       string            `json:"source,omitempty"`
	Dependencies []string          `json:"dependencies,omitempty"`
	FilePath     string            `json:"file_path,omitempty"`
	Metadata     map[string]string `json:"metadata,omitempty"`
}

// ManifestParser defines the uniform interface for reading package manifests.
type ManifestParser interface {
	Ecosystem() Ecosystem
	CanParse(filename string) bool
	ParseFile(filePath string) ([]PackageDependency, error)
	ParseBytes(content []byte, sourcePath string) ([]PackageDependency, error)
}
