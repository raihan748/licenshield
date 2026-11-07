package tests

import (
	"testing"

	"github.com/user/licenshield/pkg/manifest"
)

func TestPoetryLockParsing(t *testing.T) {
	sample := []byte(`
[[package]]
name = "requests"
version = "2.31.0"
description = "Python HTTP for Humans."
optional = false
category = "main"

[package.dependencies]
certifi = ">=2017.4.17"
charset-normalizer = ">=2,<4"
idna = ">=2.5,<4"
urllib3 = ">=1.21.1,<3"

[[package]]
name = "pytest"
version = "8.0.0"
description = "pytest: simple powerful testing with Python"
optional = false
category = "dev"
`)

	parser := manifest.NewPythonParser()
	if !parser.CanParse("poetry.lock") {
		t.Fatal("expected PythonParser to handle poetry.lock")
	}

	deps, err := parser.ParseBytes(sample, "poetry.lock")
	if err != nil {
		t.Fatalf("unexpected error parsing poetry.lock: %v", err)
	}

	if len(deps) != 2 {
		t.Fatalf("expected 2 packages, got %d", len(deps))
	}

	depMap := make(map[string]manifest.PackageDependency)
	for _, d := range deps {
		depMap[d.Name] = d
	}

	req, ok := depMap["requests"]
	if !ok || req.Version != "2.31.0" || !req.IsDirect {
		t.Errorf("expected direct requests dependency 2.31.0, got %v", req)
	}
	if len(req.Dependencies) != 4 {
		t.Errorf("expected 4 dependencies for requests, got %d", len(req.Dependencies))
	}

	pytest, ok := depMap["pytest"]
	if !ok || pytest.Metadata["category"] != "dev" {
		t.Errorf("expected pytest with dev category, got %v", pytest)
	}
}

func TestPyprojectTomlParsing(t *testing.T) {
	sample := []byte(`
[project]
name = "my-service"
version = "0.1.0"
dependencies = [
    "fastapi>=0.109.0",
    "uvicorn[standard]==0.27.0",
]

[tool.poetry.dependencies]
python = "^3.11"
pydantic = "^2.6.0"
`)

	parser := manifest.NewPythonParser()
	deps, err := parser.ParseBytes(sample, "pyproject.toml")
	if err != nil {
		t.Fatalf("unexpected error parsing pyproject.toml: %v", err)
	}

	if len(deps) < 2 {
		t.Fatalf("expected at least 2 dependencies, got %d", len(deps))
	}

	depMap := make(map[string]manifest.PackageDependency)
	for _, d := range deps {
		depMap[d.Name] = d
	}

	if d, ok := depMap["fastapi"]; !ok || d.Version != "0.109.0" {
		t.Errorf("expected fastapi 0.109.0, got %v", d)
	}
	if d, ok := depMap["pydantic"]; !ok || d.Version != "^2.6.0" {
		t.Errorf("expected pydantic ^2.6.0, got %v", d)
	}
}

func TestRequirementsTxtParsing(t *testing.T) {
	sample := []byte(`
# Primary web dependencies
Flask==3.0.0
gunicorn>=21.2.0
celery~=5.3.6

# Commented out
# redis==5.0.1

-e git+https://github.com/example/custom.git#egg=custom-lib
cryptography>=42.0.0; python_version >= '3.8'
`)

	parser := manifest.NewPythonParser()
	if !parser.CanParse("requirements.txt") {
		t.Fatal("expected PythonParser to handle requirements.txt")
	}

	deps, err := parser.ParseBytes(sample, "requirements.txt")
	if err != nil {
		t.Fatalf("unexpected error parsing requirements.txt: %v", err)
	}

	if len(deps) != 5 {
		t.Fatalf("expected 5 valid dependencies parsed, got %d", len(deps))
	}

	depMap := make(map[string]manifest.PackageDependency)
	for _, d := range deps {
		depMap[d.Name] = d
	}

	if d, ok := depMap["Flask"]; !ok || d.Version != "3.0.0" {
		t.Errorf("expected Flask 3.0.0, got %v", d)
	}
	if d, ok := depMap["cryptography"]; !ok || d.Version != "42.0.0" {
		t.Errorf("expected cryptography 42.0.0, got %v", d)
	}
}
