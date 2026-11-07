package tests

import (
	"testing"

	"github.com/user/licenshield/pkg/manifest"
)

func TestGoModDirectAndIndirect(t *testing.T) {
	sample := []byte(`
module github.com/example/app

go 1.22

require (
	github.com/gin-gonic/gin v1.9.1
	github.com/stretchr/testify v1.8.4 // indirect
	golang.org/x/sync v0.6.0
)

require github.com/pelletier/go-toml/v2 v2.2.0 // indirect
require github.com/google/uuid v1.6.0
`)

	parser := manifest.NewGoModParser()
	if !parser.CanParse("go.mod") {
		t.Fatal("expected GoModParser to handle go.mod")
	}

	deps, err := parser.ParseBytes(sample, "go.mod")
	if err != nil {
		t.Fatalf("unexpected error parsing go.mod: %v", err)
	}

	if len(deps) != 5 {
		t.Fatalf("expected 5 dependencies, got %d", len(deps))
	}

	depMap := make(map[string]manifest.PackageDependency)
	for _, d := range deps {
		depMap[d.Name] = d
	}

	ginDep, exists := depMap["github.com/gin-gonic/gin"]
	if !exists {
		t.Fatal("missing github.com/gin-gonic/gin")
	}
	if !ginDep.IsDirect {
		t.Errorf("expected gin to be direct dependency")
	}
	if ginDep.Version != "v1.9.1" {
		t.Errorf("expected v1.9.1, got %s", ginDep.Version)
	}

	testifyDep, exists := depMap["github.com/stretchr/testify"]
	if !exists {
		t.Fatal("missing github.com/stretchr/testify")
	}
	if testifyDep.IsDirect {
		t.Errorf("expected testify to be marked indirect")
	}

	tomlDep, exists := depMap["github.com/pelletier/go-toml/v2"]
	if !exists {
		t.Fatal("missing github.com/pelletier/go-toml/v2")
	}
	if tomlDep.IsDirect {
		t.Errorf("expected toml to be marked indirect")
	}
}

func TestGoModReplaceDirectives(t *testing.T) {
	sample := []byte(`
module github.com/example/app

go 1.22

require (
	golang.org/x/crypto v0.19.0
)

replace golang.org/x/crypto => github.com/fork/crypto v0.19.1-fork
`)

	parser := manifest.NewGoModParser()
	deps, err := parser.ParseBytes(sample, "go.mod")
	if err != nil {
		t.Fatalf("unexpected error parsing replace directive: %v", err)
	}

	if len(deps) != 1 {
		t.Fatalf("expected 1 dependency, got %d", len(deps))
	}

	d := deps[0]
	if d.Metadata["replacement"] != "github.com/fork/crypto v0.19.1-fork" {
		t.Errorf("expected replacement recorded, got %v", d.Metadata)
	}
}

func TestGoSumParsing(t *testing.T) {
	sample := []byte(`
github.com/gin-gonic/gin v1.9.1 h1:4+fr/el88TOO3ewCmqr8cx/DCnZStx1W30QPU0Z/AU8=
github.com/gin-gonic/gin v1.9.1/go.mod h1:hChLiEgYTrUaxUE6NGu1Hs+QzxAPeySAyZC5YXXwfmo=
github.com/google/uuid v1.6.0 h1:NIvaJDKgkqdJNYsmith1bTjK8aE6gE=
github.com/google/uuid v1.6.0/go.mod h1:TIyPZe4MgqvF=
`)

	parser := manifest.NewGoModParser()
	if !parser.CanParse("go.sum") {
		t.Fatal("expected GoModParser to handle go.sum")
	}

	deps, err := parser.ParseBytes(sample, "go.sum")
	if err != nil {
		t.Fatalf("unexpected error parsing go.sum: %v", err)
	}

	if len(deps) != 2 {
		t.Fatalf("expected 2 unique modules from go.sum, got %d", len(deps))
	}

	for _, d := range deps {
		if d.Checksum == "" {
			t.Errorf("expected non-empty checksum for %s", d.Name)
		}
	}
}

func TestGoModEmptyOrComments(t *testing.T) {
	sample := []byte(`
// Single line comment
// Another comment
module github.com/example/empty
go 1.22
`)
	parser := manifest.NewGoModParser()
	deps, err := parser.ParseBytes(sample, "go.mod")
	if err != nil {
		t.Fatalf("unexpected error on empty go.mod: %v", err)
	}
	if len(deps) != 0 {
		t.Errorf("expected 0 dependencies, got %d", len(deps))
	}
}
