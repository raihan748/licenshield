package manifest

import (
	"fmt"
	"os"
	"path/filepath"
	"sort"
)

// DefaultParsers returns all registered manifest parsers.
func DefaultParsers() []ManifestParser {
	return []ManifestParser{
		NewCargoParser(),
		NewGoModParser(),
		NewNPMParser(),
		NewPythonParser(),
	}
}

// FindParserForFile returns the appropriate parser for a specific manifest file.
func FindParserForFile(filePath string) ManifestParser {
	base := filepath.Base(filePath)
	for _, parser := range DefaultParsers() {
		if parser.CanParse(base) {
			return parser
		}
	}
	return nil
}

// DetectEcosystems scans a directory and identifies present ecosystems.
func DetectEcosystems(dirPath string) ([]Ecosystem, error) {
	entries, err := os.ReadDir(dirPath)
	if err != nil {
		return nil, fmt.Errorf("detect ecosystems in %q: %w", dirPath, err)
	}

	ecosystemSet := make(map[Ecosystem]bool)
	for _, entry := range entries {
		if entry.IsDir() {
			continue
		}
		for _, parser := range DefaultParsers() {
			if parser.CanParse(entry.Name()) {
				ecosystemSet[parser.Ecosystem()] = true
			}
		}
	}

	ecosystems := make([]Ecosystem, 0, len(ecosystemSet))
	for eco := range ecosystemSet {
		ecosystems = append(ecosystems, eco)
	}
	sort.Slice(ecosystems, func(i, j int) bool {
		return ecosystems[i] < ecosystems[j]
	})

	return ecosystems, nil
}

// ScanAndParse inspects a path (file or directory) and parses all dependencies.
func ScanAndParse(targetPath string) ([]PackageDependency, error) {
	fi, err := os.Stat(targetPath)
	if err != nil {
		return nil, fmt.Errorf("cannot stat path %q: %w", targetPath, err)
	}

	if !fi.IsDir() {
		parser := FindParserForFile(targetPath)
		if parser == nil {
			return nil, fmt.Errorf("unsupported manifest file: %s", filepath.Base(targetPath))
		}
		return parser.ParseFile(targetPath)
	}

	// Target is a directory. Discover manifest files.
	// Prefer lockfiles over loose declaration files when both exist
	manifestPriority := []string{
		"Cargo.lock",
		"Cargo.toml",
		"go.mod",
		"go.sum",
		"package-lock.json",
		"package.json",
		"poetry.lock",
		"pyproject.toml",
		"requirements.txt",
	}

	seenEcosystem := make(map[Ecosystem]bool)
	allDeps := make([]PackageDependency, 0)

	for _, filename := range manifestPriority {
		fullPath := filepath.Join(targetPath, filename)
		if _, err := os.Stat(fullPath); err == nil {
			parser := FindParserForFile(fullPath)
			if parser == nil {
				continue
			}

			// If we already parsed a lockfile for this ecosystem, skip the loose manifest
			eco := parser.Ecosystem()
			if seenEcosystem[eco] && (filename == "Cargo.toml" || filename == "package.json" || filename == "pyproject.toml" || filename == "go.sum") {
				continue
			}

			deps, err := parser.ParseFile(fullPath)
			if err != nil {
				return nil, fmt.Errorf("failed parsing %s: %w", fullPath, err)
			}
			allDeps = append(allDeps, deps...)
			seenEcosystem[eco] = true
		}
	}

	return DeduplicateDependencies(allDeps), nil
}

// DeduplicateDependencies merges duplicate dependencies by (ecosystem, name, version).
func DeduplicateDependencies(deps []PackageDependency) []PackageDependency {
	type depKey struct {
		Ecosystem Ecosystem
		Name      string
		Version   string
	}

	seen := make(map[depKey]*PackageDependency)
	order := make([]depKey, 0)

	for i := range deps {
		d := &deps[i]
		k := depKey{Ecosystem: d.Ecosystem, Name: d.Name, Version: d.Version}
		if existing, ok := seen[k]; ok {
			if d.IsDirect {
				existing.IsDirect = true
			}
			if existing.LicenseRaw == "" && d.LicenseRaw != "" {
				existing.LicenseRaw = d.LicenseRaw
			}
			if existing.Checksum == "" && d.Checksum != "" {
				existing.Checksum = d.Checksum
			}
			if existing.Source == "" && d.Source != "" {
				existing.Source = d.Source
			}
		} else {
			seen[k] = d
			order = append(order, k)
		}
	}

	results := make([]PackageDependency, 0, len(order))
	for _, k := range order {
		results = append(results, *seen[k])
	}
	return results
}
