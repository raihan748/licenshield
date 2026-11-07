package manifest

import (
	"bufio"
	"bytes"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/pelletier/go-toml/v2"
)

// PoetryLockFile represents the top-level structure of poetry.lock.
type PoetryLockFile struct {
	Package []PoetryPackage `toml:"package"`
}

type PoetryPackage struct {
	Name         string            `toml:"name"`
	Version      string            `toml:"version"`
	Description  string            `toml:"description"`
	Category     string            `toml:"category"`
	Optional     bool              `toml:"optional"`
	Dependencies map[string]any    `toml:"dependencies"`
}

// PyprojectTomlFile represents pyproject.toml configuration.
type PyprojectTomlFile struct {
	Project struct {
		Name         string   `toml:"name"`
		Version      string   `toml:"version"`
		License      any      `toml:"license"`
		Dependencies []string `toml:"dependencies"`
	} `toml:"project"`
	Tool struct {
		Poetry struct {
			Dependencies    map[string]any `toml:"dependencies"`
			DevDependencies map[string]any `toml:"dev-dependencies"`
		} `toml:"poetry"`
	} `toml:"tool"`
}

// PythonParser parses Python package dependencies from poetry.lock, pyproject.toml, and requirements.txt.
type PythonParser struct{}

// NewPythonParser creates an initialized PythonParser.
func NewPythonParser() *PythonParser {
	return &PythonParser{}
}

func (p *PythonParser) Ecosystem() Ecosystem {
	return EcosystemPython
}

func (p *PythonParser) CanParse(filename string) bool {
	base := filepath.Base(filename)
	return base == "poetry.lock" || base == "pyproject.toml" || base == "requirements.txt" || strings.HasSuffix(base, "-requirements.txt")
}

// ParseFile reads and parses a python dependency manifest from disk.
func (p *PythonParser) ParseFile(filePath string) ([]PackageDependency, error) {
	data, err := os.ReadFile(filePath)
	if err != nil {
		return nil, fmt.Errorf("python parser: read file %q: %w", filePath, err)
	}
	return p.ParseBytes(data, filePath)
}

// ParseBytes parses in-memory content of poetry.lock, pyproject.toml, or requirements.txt.
func (p *PythonParser) ParseBytes(content []byte, sourcePath string) ([]PackageDependency, error) {
	base := filepath.Base(sourcePath)
	if base == "poetry.lock" {
		return p.parsePoetryLock(content, sourcePath)
	}
	if base == "pyproject.toml" {
		return p.parsePyprojectToml(content, sourcePath)
	}
	return p.parseRequirementsTxt(content, sourcePath)
}

func (p *PythonParser) parsePoetryLock(content []byte, sourcePath string) ([]PackageDependency, error) {
	var lock PoetryLockFile
	if err := toml.Unmarshal(content, &lock); err != nil {
		return nil, fmt.Errorf("failed to parse poetry.lock: %w", err)
	}

	results := make([]PackageDependency, 0, len(lock.Package))
	for _, pkg := range lock.Package {
		depList := make([]string, 0, len(pkg.Dependencies))
		for dep := range pkg.Dependencies {
			depList = append(depList, dep)
		}

		meta := make(map[string]string)
		if pkg.Category != "" {
			meta["category"] = pkg.Category
		}
		if pkg.Description != "" {
			meta["description"] = pkg.Description
		}

		results = append(results, PackageDependency{
			Name:         pkg.Name,
			Version:      pkg.Version,
			Ecosystem:    EcosystemPython,
			IsDirect:     pkg.Category == "main" || pkg.Category == "",
			Dependencies: depList,
			Source:       "https://pypi.org/project/" + pkg.Name,
			FilePath:     sourcePath,
			Metadata:     meta,
		})
	}

	return results, nil
}

func (p *PythonParser) parsePyprojectToml(content []byte, sourcePath string) ([]PackageDependency, error) {
	var manifest PyprojectTomlFile
	if err := toml.Unmarshal(content, &manifest); err != nil {
		return nil, fmt.Errorf("failed to parse pyproject.toml: %w", err)
	}

	results := make([]PackageDependency, 0)

	// PEP 621 dependencies
	for _, depStr := range manifest.Project.Dependencies {
		name, ver := parsePipSpecifier(depStr)
		if name != "" {
			results = append(results, PackageDependency{
				Name:      name,
				Version:   ver,
				Ecosystem: EcosystemPython,
				IsDirect:  true,
				FilePath:  sourcePath,
			})
		}
	}

	// Poetry dependencies
	for depName, val := range manifest.Tool.Poetry.Dependencies {
		if depName == "python" {
			continue
		}
		ver := extractVersionFromCargoTomlValue(val)
		results = append(results, PackageDependency{
			Name:      depName,
			Version:   ver,
			Ecosystem: EcosystemPython,
			IsDirect:  true,
			FilePath:  sourcePath,
		})
	}

	return results, nil
}

func (p *PythonParser) parseRequirementsTxt(content []byte, sourcePath string) ([]PackageDependency, error) {
	scanner := bufio.NewScanner(bytes.NewReader(content))
	results := make([]PackageDependency, 0)

	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" || strings.HasPrefix(line, "#") || strings.HasPrefix(line, "-r") || strings.HasPrefix(line, "-f") {
			continue
		}

		// Handle -e editable
		if strings.HasPrefix(line, "-e ") {
			line = strings.TrimSpace(strings.TrimPrefix(line, "-e "))
		}

		// Strip inline comments
		if idx := strings.Index(line, "#"); idx >= 0 {
			line = strings.TrimSpace(line[:idx])
		}

		// Strip environment markers: "requests >= 2.0; python_version >= '3.8'"
		if idx := strings.Index(line, ";"); idx >= 0 {
			line = strings.TrimSpace(line[:idx])
		}

		name, ver := parsePipSpecifier(line)
		if name != "" {
			results = append(results, PackageDependency{
				Name:      name,
				Version:   ver,
				Ecosystem: EcosystemPython,
				IsDirect:  true,
				Source:    "https://pypi.org/project/" + name,
				FilePath:  sourcePath,
			})
		}
	}

	if err := scanner.Err(); err != nil {
		return nil, fmt.Errorf("error reading requirements.txt: %w", err)
	}

	return results, nil
}

func parsePipSpecifier(spec string) (string, string) {
	spec = strings.TrimSpace(spec)
	for _, sep := range []string{"==", ">=", "<=", "~=", "!=", ">", "<"} {
		if idx := strings.Index(spec, sep); idx >= 0 {
			name := strings.TrimSpace(spec[:idx])
			ver := strings.TrimSpace(spec[idx+len(sep):])
			return name, ver
		}
	}
	return spec, "*"
}
