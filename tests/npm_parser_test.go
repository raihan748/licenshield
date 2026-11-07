package tests

import (
	"testing"

	"github.com/user/licenshield/pkg/manifest"
)

func TestPackageJSONParsing(t *testing.T) {
	sample := []byte(`{
  "name": "my-express-service",
  "version": "1.0.0",
  "license": "MIT",
  "dependencies": {
    "express": "^4.18.2",
    "cors": "^2.8.5"
  },
  "devDependencies": {
    "typescript": "^5.3.3",
    "@types/node": "^20.11.0"
  }
}`)

	parser := manifest.NewNPMParser()
	if !parser.CanParse("package.json") {
		t.Fatal("expected NPMParser to handle package.json")
	}

	deps, err := parser.ParseBytes(sample, "package.json")
	if err != nil {
		t.Fatalf("unexpected error parsing package.json: %v", err)
	}

	if len(deps) != 4 {
		t.Fatalf("expected 4 total dependencies, got %d", len(deps))
	}

	depMap := make(map[string]manifest.PackageDependency)
	for _, d := range deps {
		depMap[d.Name] = d
	}

	if d, ok := depMap["express"]; !ok || d.Version != "^4.18.2" {
		t.Errorf("expected express ^4.18.2, got %v", d)
	}
	if d, ok := depMap["typescript"]; !ok || d.Metadata["type"] != "dev" {
		t.Errorf("expected typescript marked as dev, got %v", d)
	}
}

func TestPackageLockV1(t *testing.T) {
	sample := []byte(`{
  "name": "legacy-app",
  "version": "1.0.0",
  "lockfileVersion": 1,
  "dependencies": {
    "debug": {
      "version": "4.3.4",
      "resolved": "https://registry.npmjs.org/debug/-/debug-4.3.4.tgz",
      "integrity": "sha512-PRWFHuSU3eDtQJPgk7Id+NeZm1vmz8R0y5xmzd62tFP4vhtCLV1U35tucU27De7AZO44G17932cb41b8a514bQ==",
      "requires": {
        "ms": "2.1.2"
      },
      "dependencies": {
        "ms": {
          "version": "2.1.2",
          "resolved": "https://registry.npmjs.org/ms/-/ms-2.1.2.tgz",
          "integrity": "sha512-sGkPx+VjMtmA6MX27oA4FBFELFCZZ4S4XqeGOXCv68tT+jb3vk/RyaKWP0PTKyWtmLSM0b+44ep1P04ULP592g=="
        }
      }
    }
  }
}`)

	parser := manifest.NewNPMParser()
	deps, err := parser.ParseBytes(sample, "package-lock.json")
	if err != nil {
		t.Fatalf("unexpected error parsing lockfile v1: %v", err)
	}

	if len(deps) != 2 {
		t.Fatalf("expected 2 dependencies (debug + ms), got %d", len(deps))
	}

	depMap := make(map[string]manifest.PackageDependency)
	for _, d := range deps {
		depMap[d.Name] = d
	}

	if d, ok := depMap["debug"]; !ok || d.Version != "4.3.4" || !d.IsDirect {
		t.Errorf("expected direct debug dependency, got %v", d)
	}
	if d, ok := depMap["ms"]; !ok || d.Version != "2.1.2" || d.IsDirect {
		t.Errorf("expected indirect ms dependency, got %v", d)
	}
}

func TestPackageLockV2V3(t *testing.T) {
	sample := []byte(`{
  "name": "modern-node-app",
  "version": "1.0.0",
  "lockfileVersion": 3,
  "packages": {
    "": {
      "name": "modern-node-app",
      "version": "1.0.0",
      "dependencies": {
        "express": "^4.18.2"
      }
    },
    "node_modules/express": {
      "version": "4.18.2",
      "resolved": "https://registry.npmjs.org/express/-/express-4.18.2.tgz",
      "integrity": "sha512-5/PsL6iVEG498VVD8ETx84z93guCe20PHrTDhtWW4N1XmAIGSRG50+UHGMWPHG18eobZapEuS6RzW9a249u42A==",
      "license": "MIT",
      "dependencies": {
        "accepts": "~1.3.8"
      }
    },
    "node_modules/@types/node": {
      "version": "20.11.0",
      "resolved": "https://registry.npmjs.org/@types/node/-/node-20.11.0.tgz",
      "integrity": "sha512-o+/dnQmRAAWQOQst8bplPMmG33e4m8U54fCE3t8Wv8j3m+mPzPjK3zRjK9zU8t/V9B/==",
      "license": "MIT",
      "dev": true
    }
  }
}`)

	parser := manifest.NewNPMParser()
	deps, err := parser.ParseBytes(sample, "package-lock.json")
	if err != nil {
		t.Fatalf("unexpected error parsing lockfile v3: %v", err)
	}

	if len(deps) != 2 {
		t.Fatalf("expected 2 packages, got %d", len(deps))
	}

	depMap := make(map[string]manifest.PackageDependency)
	for _, d := range deps {
		depMap[d.Name] = d
	}

	express, exists := depMap["express"]
	if !exists {
		t.Fatal("missing express")
	}
	if express.LicenseRaw != "MIT" {
		t.Errorf("expected license MIT, got %s", express.LicenseRaw)
	}
	if len(express.Dependencies) != 1 || express.Dependencies[0] != "accepts" {
		t.Errorf("expected dependency accepts, got %v", express.Dependencies)
	}

	typesNode, exists := depMap["@types/node"]
	if !exists {
		t.Fatal("missing @types/node")
	}
	if typesNode.Metadata["dev"] != "true" {
		t.Errorf("expected dev metadata true, got %v", typesNode.Metadata)
	}
}

func TestNPMCorruptedJSON(t *testing.T) {
	sample := []byte(`{ "invalid": json `)
	parser := manifest.NewNPMParser()
	_, err := parser.ParseBytes(sample, "package-lock.json")
	if err == nil {
		t.Fatal("expected error on invalid json, got nil")
	}
}
