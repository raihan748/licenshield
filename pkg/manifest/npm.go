package manifest

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

// PackageJSON represents the basic structure of a Node.js package.json file.
type PackageJSON struct {
	Name                 string            `json:"name"`
	Version              string            `json:"version"`
	License              any               `json:"license"`
	Dependencies         map[string]string `json:"dependencies"`
	DevDependencies      map[string]string `json:"devDependencies"`
	PeerDependencies     map[string]string `json:"peerDependencies"`
	OptionalDependencies map[string]string `json:"optionalDependencies"`
}

// PackageLockV1 represents npm lockfile version 1 schema.
type PackageLockV1 struct {
	Name            string                       `json:"name"`
	Version         string                       `json:"version"`
	LockfileVersion int                          `json:"lockfileVersion"`
	Dependencies    map[string]PackageLockV1Item `json:"dependencies"`
	Packages        map[string]PackageLockV2Item `json:"packages"`
}

type PackageLockV1Item struct {
	Version      string                       `json:"version"`
	Resolved     string                       `json:"resolved"`
	Integrity    string                       `json:"integrity"`
	Dev          bool                         `json:"dev"`
	Requires     map[string]string            `json:"requires"`
	Dependencies map[string]PackageLockV1Item `json:"dependencies"`
}

type PackageLockV2Item struct {
	Version      string            `json:"version"`
	Resolved     string            `json:"resolved"`
	Integrity    string            `json:"integrity"`
	Dev          bool              `json:"dev"`
	License      any               `json:"license"`
	Dependencies map[string]string `json:"dependencies"`
}

// NPMParser parses npm package.json and package-lock.json manifests.
type NPMParser struct{}

// NewNPMParser creates an initialized NPMParser.
func NewNPMParser() *NPMParser {
	return &NPMParser{}
}

func (p *NPMParser) Ecosystem() Ecosystem {
	return EcosystemNPM
}

func (p *NPMParser) CanParse(filename string) bool {
	base := filepath.Base(filename)
	return base == "package.json" || base == "package-lock.json"
}

// ParseFile reads and parses a package.json or package-lock.json file from disk.
func (p *NPMParser) ParseFile(filePath string) ([]PackageDependency, error) {
	data, err := os.ReadFile(filePath)
	if err != nil {
		return nil, fmt.Errorf("npm parser: read file %q: %w", filePath, err)
	}
	return p.ParseBytes(data, filePath)
}

// ParseBytes parses in-memory JSON of package.json or package-lock.json.
func (p *NPMParser) ParseBytes(content []byte, sourcePath string) ([]PackageDependency, error) {
	base := filepath.Base(sourcePath)
	if base == "package.json" {
		return p.parsePackageJSON(content, sourcePath)
	}
	return p.parsePackageLock(content, sourcePath)
}

func (p *NPMParser) parsePackageJSON(content []byte, sourcePath string) ([]PackageDependency, error) {
	var pkg PackageJSON
	if err := json.Unmarshal(content, &pkg); err != nil {
		return nil, fmt.Errorf("failed to parse package.json: %w", err)
	}

	results := make([]PackageDependency, 0)
	for name, ver := range pkg.Dependencies {
		results = append(results, PackageDependency{
			Name:      name,
			Version:   ver,
			Ecosystem: EcosystemNPM,
			IsDirect:  true,
			FilePath:  sourcePath,
		})
	}
	for name, ver := range pkg.DevDependencies {
		results = append(results, PackageDependency{
			Name:      name,
			Version:   ver,
			Ecosystem: EcosystemNPM,
			IsDirect:  true,
			FilePath:  sourcePath,
			Metadata:  map[string]string{"type": "dev"},
		})
	}

	return results, nil
}

func (p *NPMParser) parsePackageLock(content []byte, sourcePath string) ([]PackageDependency, error) {
	var lock PackageLockV1
	if err := json.Unmarshal(content, &lock); err != nil {
		return nil, fmt.Errorf("failed to parse package-lock.json: %w", err)
	}

	// Try reading accompanying package.json to identify direct dependencies
	directDeps := make(map[string]bool)
	dir := filepath.Dir(sourcePath)
	pkgJSONPath := filepath.Join(dir, "package.json")
	if pkgData, err := os.ReadFile(pkgJSONPath); err == nil {
		var pj PackageJSON
		if err := json.Unmarshal(pkgData, &pj); err == nil {
			for name := range pj.Dependencies {
				directDeps[name] = true
			}
			for name := range pj.DevDependencies {
				directDeps[name] = true
			}
		}
	}

	results := make([]PackageDependency, 0)

	// Format v2 / v3: lock.Packages is populated
	if len(lock.Packages) > 0 {
		for key, item := range lock.Packages {
			if key == "" {
				// Root project
				continue
			}

			// Clean package name from path "node_modules/@scope/pkg" or "node_modules/pkg"
			pkgName := cleanNPMKeyName(key)
			if pkgName == "" {
				continue
			}

			lic := extractLicenseString(item.License)
			isDirect := directDeps[pkgName]
			if len(directDeps) == 0 && !strings.Contains(key, "node_modules/") {
				isDirect = true
			}

			meta := make(map[string]string)
			if item.Dev {
				meta["dev"] = "true"
			}

			depList := make([]string, 0, len(item.Dependencies))
			for dep := range item.Dependencies {
				depList = append(depList, dep)
			}

			results = append(results, PackageDependency{
				Name:         pkgName,
				Version:      item.Version,
				Ecosystem:    EcosystemNPM,
				LicenseRaw:   lic,
				IsDirect:     isDirect,
				Checksum:     item.Integrity,
				Source:       item.Resolved,
				Dependencies: depList,
				FilePath:     sourcePath,
				Metadata:     meta,
			})
		}
		return results, nil
	}

	// Format v1: recursive lock.Dependencies
	var walkV1Deps func(deps map[string]PackageLockV1Item, isRoot bool)
	walkV1Deps = func(deps map[string]PackageLockV1Item, isRoot bool) {
		for name, item := range deps {
			isDirect := isRoot && directDeps[name]
			if isRoot && len(directDeps) == 0 {
				isDirect = true
			}

			meta := make(map[string]string)
			if item.Dev {
				meta["dev"] = "true"
			}

			depList := make([]string, 0, len(item.Requires))
			for req := range item.Requires {
				depList = append(depList, req)
			}

			results = append(results, PackageDependency{
				Name:         name,
				Version:      item.Version,
				Ecosystem:    EcosystemNPM,
				IsDirect:     isDirect,
				Checksum:     item.Integrity,
				Source:       item.Resolved,
				Dependencies: depList,
				FilePath:     sourcePath,
				Metadata:     meta,
			})

			if len(item.Dependencies) > 0 {
				walkV1Deps(item.Dependencies, false)
			}
		}
	}

	walkV1Deps(lock.Dependencies, true)
	return results, nil
}

func cleanNPMKeyName(key string) string {
	const nm = "node_modules/"
	idx := strings.LastIndex(key, nm)
	if idx >= 0 {
		return key[idx+len(nm):]
	}
	return key
}

func extractLicenseString(lic any) string {
	switch v := lic.(type) {
	case string:
		return v
	case map[string]any:
		if t, ok := v["type"].(string); ok {
			return t
		}
	}
	return ""
}
