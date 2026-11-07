package manifest

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/pelletier/go-toml/v2"
)

// CargoLockFile represents the top-level structure of a Cargo.lock file.
type CargoLockFile struct {
	Version int            `toml:"version"`
	Package []CargoPackage `toml:"package"`
}

// CargoPackage represents an individual [[package]] entry in Cargo.lock.
type CargoPackage struct {
	Name         string   `toml:"name"`
	Version      string   `toml:"version"`
	Source       string   `toml:"source"`
	Checksum     string   `toml:"checksum"`
	Dependencies []string `toml:"dependencies"`
}

// CargoTomlFile represents the basic schema of Cargo.toml for extracting metadata.
type CargoTomlFile struct {
	Package struct {
		Name        string `toml:"name"`
		Version     string `toml:"version"`
		License     string `toml:"license"`
		LicenseFile string `toml:"license-file"`
		Description string `toml:"description"`
	} `toml:"package"`
	Dependencies    map[string]any `toml:"dependencies"`
	DevDependencies map[string]any `toml:"dev-dependencies"`
}

// CargoParser parses Rust Cargo manifest and lockfiles.
type CargoParser struct{}

// NewCargoParser creates an initialized CargoParser.
func NewCargoParser() *CargoParser {
	return &CargoParser{}
}

func (p *CargoParser) Ecosystem() Ecosystem {
	return EcosystemCargo
}

func (p *CargoParser) CanParse(filename string) bool {
	base := filepath.Base(filename)
	return base == "Cargo.lock" || base == "Cargo.toml"
}

// ParseFile reads and parses a Cargo.lock or Cargo.toml file from disk.
func (p *CargoParser) ParseFile(filePath string) ([]PackageDependency, error) {
	data, err := os.ReadFile(filePath)
	if err != nil {
		return nil, fmt.Errorf("cargo parser: read file %q: %w", filePath, err)
	}
	return p.ParseBytes(data, filePath)
}

// ParseBytes parses in-memory content of Cargo.lock or Cargo.toml.
func (p *CargoParser) ParseBytes(content []byte, sourcePath string) ([]PackageDependency, error) {
	base := filepath.Base(sourcePath)
	if base == "Cargo.toml" {
		return p.parseCargoToml(content, sourcePath)
	}
	return p.parseCargoLock(content, sourcePath)
}

func (p *CargoParser) parseCargoLock(content []byte, sourcePath string) ([]PackageDependency, error) {
	var lock CargoLockFile
	if err := toml.Unmarshal(content, &lock); err != nil {
		return nil, fmt.Errorf("failed to unmarshal Cargo.lock: %w", err)
	}

	// Try to find accompanying Cargo.toml in the same directory to mark direct dependencies
	directDeps := make(map[string]bool)
	dir := filepath.Dir(sourcePath)
	cargoTomlPath := filepath.Join(dir, "Cargo.toml")
	if tomlData, err := os.ReadFile(cargoTomlPath); err == nil {
		var tomlFile CargoTomlFile
		if err := toml.Unmarshal(tomlData, &tomlFile); err == nil {
			for depName := range tomlFile.Dependencies {
				directDeps[depName] = true
			}
			for depName := range tomlFile.DevDependencies {
				directDeps[depName] = true
			}
		}
	}

	results := make([]PackageDependency, 0, len(lock.Package))
	for _, pkg := range lock.Package {
		cleanDeps := make([]string, 0, len(pkg.Dependencies))
		for _, dep := range pkg.Dependencies {
			parts := strings.Fields(dep)
			if len(parts) > 0 {
				cleanDeps = append(cleanDeps, parts[0])
			}
		}

		isDirect := directDeps[pkg.Name]
		if len(directDeps) == 0 && pkg.Source == "" {
			// In Cargo workspaces or root crates without source, this might be the root crate itself
			isDirect = true
		}

		meta := make(map[string]string)
		if pkg.Source != "" {
			meta["source"] = pkg.Source
		}

		results = append(results, PackageDependency{
			Name:         pkg.Name,
			Version:      pkg.Version,
			Ecosystem:    EcosystemCargo,
			IsDirect:     isDirect,
			Checksum:     pkg.Checksum,
			Source:       pkg.Source,
			Dependencies: cleanDeps,
			FilePath:     sourcePath,
			Metadata:     meta,
		})
	}

	return results, nil
}

func (p *CargoParser) parseCargoToml(content []byte, sourcePath string) ([]PackageDependency, error) {
	var manifest CargoTomlFile
	if err := toml.Unmarshal(content, &manifest); err != nil {
		return nil, fmt.Errorf("failed to unmarshal Cargo.toml: %w", err)
	}

	results := make([]PackageDependency, 0)
	for depName, val := range manifest.Dependencies {
		ver := extractVersionFromCargoTomlValue(val)
		results = append(results, PackageDependency{
			Name:        depName,
			Version:     ver,
			Ecosystem:   EcosystemCargo,
			IsDirect:    true,
			LicenseRaw:  manifest.Package.License,
			FilePath:    sourcePath,
		})
	}

	return results, nil
}

func extractVersionFromCargoTomlValue(val any) string {
	switch v := val.(type) {
	case string:
		return v
	case map[string]any:
		if ver, ok := v["version"].(string); ok {
			return ver
		}
	}
	return "*"
}
