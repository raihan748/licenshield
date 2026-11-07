package tests

import (
	"testing"

	"github.com/user/licenshield/pkg/manifest"
)

func TestCargoLockBasic(t *testing.T) {
	sample := []byte(`
version = 3

[[package]]
name = "serde"
version = "1.0.197"
source = "registry+https://github.com/rust-lang/crates.io-index"
checksum = "3fb1c873e1b9b056a4dc4c0c198b24c3ffa059243875552b2bd0933b1aee4ce2"
dependencies = [
 "serde_derive",
]

[[package]]
name = "serde_derive"
version = "1.0.197"
source = "registry+https://github.com/rust-lang/crates.io-index"
checksum = "7eb0b34b42edc17f6b7cac84a52a1c5f0e1bb2227e997ca9011ea3dd34e8610b"
`)

	parser := manifest.NewCargoParser()
	if !parser.CanParse("Cargo.lock") {
		t.Fatal("expected parser to handle Cargo.lock")
	}

	deps, err := parser.ParseBytes(sample, "Cargo.lock")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	if len(deps) != 2 {
		t.Fatalf("expected 2 packages, got %d", len(deps))
	}

	serde := deps[0]
	if serde.Name != "serde" || serde.Version != "1.0.197" {
		t.Errorf("expected serde 1.0.197, got %s %s", serde.Name, serde.Version)
	}
	if serde.Ecosystem != manifest.EcosystemCargo {
		t.Errorf("expected cargo ecosystem, got %s", serde.Ecosystem)
	}
	if len(serde.Dependencies) != 1 || serde.Dependencies[0] != "serde_derive" {
		t.Errorf("expected dependency serde_derive, got %v", serde.Dependencies)
	}
	if serde.Checksum != "3fb1c873e1b9b056a4dc4c0c198b24c3ffa059243875552b2bd0933b1aee4ce2" {
		t.Errorf("checksum mismatch: got %s", serde.Checksum)
	}
}

func TestCargoLockTransitive(t *testing.T) {
	sample := []byte(`
version = 3

[[package]]
name = "my-app"
version = "0.1.0"
dependencies = [
 "clap",
]

[[package]]
name = "clap"
version = "4.5.1"
source = "registry+https://github.com/rust-lang/crates.io-index"
checksum = "c0807b47c417843060ea807882200aa3b5317937c75c070eec323234e81da662"
dependencies = [
 "clap_builder",
]

[[package]]
name = "clap_builder"
version = "4.5.1"
source = "registry+https://github.com/rust-lang/crates.io-index"
checksum = "5f382329abdf2b59bc4e22e3dc303c5a5310993739568666539a21945086b7b8"
`)

	parser := manifest.NewCargoParser()
	deps, err := parser.ParseBytes(sample, "Cargo.lock")
	if err != nil {
		t.Fatalf("parse failed: %v", err)
	}

	if len(deps) != 3 {
		t.Fatalf("expected 3 packages, got %d", len(deps))
	}
	// Root app has no source, isDirect defaults to true
	if !deps[0].IsDirect {
		t.Errorf("expected root crate to be marked direct")
	}
}

func TestCargoTomlParsing(t *testing.T) {
	sample := []byte(`
[package]
name = "demo-lib"
version = "0.2.0"
license = "MIT OR Apache-2.0"

[dependencies]
tokio = "1.36.0"
serde = { version = "1.0", features = ["derive"] }

[dev-dependencies]
tempfile = "3.10"
`)

	parser := manifest.NewCargoParser()
	deps, err := parser.ParseBytes(sample, "Cargo.toml")
	if err != nil {
		t.Fatalf("unexpected error parsing Cargo.toml: %v", err)
	}

	if len(deps) != 2 {
		t.Fatalf("expected 2 dependencies from Cargo.toml, got %d", len(deps))
	}

	foundTokio := false
	for _, d := range deps {
		if d.Name == "tokio" && d.Version == "1.36.0" {
			foundTokio = true
		}
		if d.LicenseRaw != "MIT OR Apache-2.0" {
			t.Errorf("expected package license propagated, got %s", d.LicenseRaw)
		}
	}
	if !foundTokio {
		t.Errorf("tokio dependency was not parsed properly")
	}
}

func TestCargoLockCorruptError(t *testing.T) {
	sample := []byte(`this is invalid [[ [ toml`)
	parser := manifest.NewCargoParser()
	_, err := parser.ParseBytes(sample, "Cargo.lock")
	if err == nil {
		t.Fatal("expected error on malformed TOML input, got nil")
	}
}
