package manifest

import (
	"bufio"
	"bytes"
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

// GoModParser parses Go module manifests (go.mod) and checksum files (go.sum).
type GoModParser struct{}

// NewGoModParser creates an initialized GoModParser.
func NewGoModParser() *GoModParser {
	return &GoModParser{}
}

func (p *GoModParser) Ecosystem() Ecosystem {
	return EcosystemGo
}

func (p *GoModParser) CanParse(filename string) bool {
	base := filepath.Base(filename)
	return base == "go.mod" || base == "go.sum"
}

// ParseFile reads and parses a go.mod or go.sum file.
func (p *GoModParser) ParseFile(filePath string) ([]PackageDependency, error) {
	data, err := os.ReadFile(filePath)
	if err != nil {
		return nil, fmt.Errorf("gomod parser: read file %q: %w", filePath, err)
	}
	return p.ParseBytes(data, filePath)
}

// ParseBytes parses in-memory content of go.mod or go.sum.
func (p *GoModParser) ParseBytes(content []byte, sourcePath string) ([]PackageDependency, error) {
	base := filepath.Base(sourcePath)
	if base == "go.sum" {
		return p.parseGoSum(content, sourcePath)
	}
	return p.parseGoMod(content, sourcePath)
}

func (p *GoModParser) parseGoMod(content []byte, sourcePath string) ([]PackageDependency, error) {
	// Pre-load go.sum checksums if available in the same directory
	checksums := make(map[string]string)
	dir := filepath.Dir(sourcePath)
	goSumPath := filepath.Join(dir, "go.sum")
	if sumData, err := os.ReadFile(goSumPath); err == nil {
		checksums = extractGoSumChecksums(sumData)
	}

	scanner := bufio.NewScanner(bytes.NewReader(content))
	var inRequireBlock bool
	var inReplaceBlock bool
	results := make([]PackageDependency, 0)

	replaces := make(map[string]string)

	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" || strings.HasPrefix(line, "//") {
			continue
		}

		if line == "require (" {
			inRequireBlock = true
			continue
		}
		if inRequireBlock {
			if line == ")" {
				inRequireBlock = false
				continue
			}
			dep := parseGoRequireLine(line, sourcePath, checksums)
			if dep != nil {
				results = append(results, *dep)
			}
			continue
		}

		if line == "replace (" {
			inReplaceBlock = true
			continue
		}
		if inReplaceBlock {
			if line == ")" {
				inReplaceBlock = false
				continue
			}
			orig, repl := parseGoReplaceLine(line)
			if orig != "" {
				replaces[orig] = repl
			}
			continue
		}

		if strings.HasPrefix(line, "require ") {
			reqContent := strings.TrimPrefix(line, "require ")
			dep := parseGoRequireLine(reqContent, sourcePath, checksums)
			if dep != nil {
				results = append(results, *dep)
			}
			continue
		}

		if strings.HasPrefix(line, "replace ") {
			replContent := strings.TrimPrefix(line, "replace ")
			orig, repl := parseGoReplaceLine(replContent)
			if orig != "" {
				replaces[orig] = repl
			}
			continue
		}
	}

	if err := scanner.Err(); err != nil {
		return nil, fmt.Errorf("error scanning go.mod: %w", err)
	}

	// Apply replace directives if any
	if len(replaces) > 0 {
		for i := range results {
			if repl, ok := replaces[results[i].Name]; ok {
				if results[i].Metadata == nil {
					results[i].Metadata = make(map[string]string)
				}
				results[i].Metadata["replacement"] = repl
			}
		}
	}

	return results, nil
}

func parseGoRequireLine(line string, sourcePath string, checksums map[string]string) *PackageDependency {
	isIndirect := strings.Contains(line, "// indirect")

	// Strip inline comment
	idx := strings.Index(line, "//")
	cleanLine := line
	if idx >= 0 {
		cleanLine = strings.TrimSpace(line[:idx])
	}

	parts := strings.Fields(cleanLine)
	if len(parts) < 2 {
		return nil
	}

	modPath := parts[0]
	version := parts[1]

	key := fmt.Sprintf("%s@%s", modPath, version)
	chk := checksums[key]

	return &PackageDependency{
		Name:      modPath,
		Version:   version,
		Ecosystem: EcosystemGo,
		IsDirect:  !isIndirect,
		Checksum:  chk,
		Source:    "https://proxy.golang.org/" + modPath,
		FilePath:  sourcePath,
	}
}

func parseGoReplaceLine(line string) (string, string) {
	// e.g. "golang.org/x/crypto => github.com/golang/crypto v0.0.0-..."
	idx := strings.Index(line, "//")
	if idx >= 0 {
		line = strings.TrimSpace(line[:idx])
	}
	parts := strings.Split(line, "=>")
	if len(parts) != 2 {
		return "", ""
	}
	origFields := strings.Fields(parts[0])
	if len(origFields) == 0 {
		return "", ""
	}
	return origFields[0], strings.TrimSpace(parts[1])
}

func (p *GoModParser) parseGoSum(content []byte, sourcePath string) ([]PackageDependency, error) {
	scanner := bufio.NewScanner(bytes.NewReader(content))
	seen := make(map[string]*PackageDependency)

	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" || strings.HasPrefix(line, "//") {
			continue
		}

		parts := strings.Fields(line)
		if len(parts) < 3 {
			continue
		}

		modPath := parts[0]
		rawVer := parts[1]
		checksum := parts[2]

		isModFile := strings.HasSuffix(rawVer, "/go.mod")
		ver := strings.TrimSuffix(rawVer, "/go.mod")

		key := fmt.Sprintf("%s@%s", modPath, ver)
		if existing, exists := seen[key]; exists {
			if !isModFile && existing.Checksum == "" {
				existing.Checksum = checksum
			}
		} else {
			dep := &PackageDependency{
				Name:      modPath,
				Version:   ver,
				Ecosystem: EcosystemGo,
				IsDirect:  false, // Cannot determine directly solely from go.sum
				Checksum:  checksum,
				Source:    "https://proxy.golang.org/" + modPath,
				FilePath:  sourcePath,
			}
			seen[key] = dep
		}
	}

	if err := scanner.Err(); err != nil {
		return nil, fmt.Errorf("error scanning go.sum: %w", err)
	}

	results := make([]PackageDependency, 0, len(seen))
	for _, dep := range seen {
		results = append(results, *dep)
	}
	return results, nil
}

func extractGoSumChecksums(content []byte) map[string]string {
	result := make(map[string]string)
	scanner := bufio.NewScanner(bytes.NewReader(content))
	for scanner.Scan() {
		parts := strings.Fields(scanner.Text())
		if len(parts) >= 3 {
			modPath := parts[0]
			ver := strings.TrimSuffix(parts[1], "/go.mod")
			key := fmt.Sprintf("%s@%s", modPath, ver)
			if !strings.HasSuffix(parts[1], "/go.mod") || result[key] == "" {
				result[key] = parts[2]
			}
		}
	}
	return result
}
