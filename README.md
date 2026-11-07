# licenshield

[![Go Version](https://img.shields.io/badge/go-1.22%2B-blue.svg)](https://golang.org)
[![Build Status](https://img.shields.io/badge/build-passing-brightgreen.svg)]()
[![Tests](https://img.shields.io/badge/tests-29%2F29%20passed-brightgreen.svg)]()
[![SPDX Compliance](https://img.shields.io/badge/SPDX-2.3%20JSON-blueviolet.svg)](https://spdx.dev)
[![License](https://img.shields.io/badge/license-MIT%20OR%20Apache--2.0-blue.svg)](LICENSE)

**licenshield** is a high-performance multi-ecosystem dependency license auditor and open source legal governance CLI. It statically inspects project lockfiles, normalizes license declarations against canonical **SPDX 3.0 / 2.3** identifiers, classifies viral copyleft legal risks (**GPL / AGPL / SSPL**), enforces corporate compliance policies with configurable exit codes, and exports standardized **SPDX 2.3 Software Bill of Materials (SBOM)** documents.

---

## Key Capabilities

- **Multi-Ecosystem Lockfile Ingestion**: Native zero-configuration parsing for Rust (`Cargo.lock`, `Cargo.toml`), Go (`go.mod`, `go.sum`), Node.js (`package-lock.json` v1/v2/v3, `package.json`), and Python (`poetry.lock`, `pyproject.toml`, `requirements.txt`).
- **Viral Copyleft Detection**: Detects strong copyleft (GPL) and network-triggered viral copyleft (AGPL, SSPL) that threaten proprietary codebases and SaaS APIs.
- **SPDX Normalization & Compound Expression Parsing**: Resolves 120+ standard SPDX licenses, colloquial aliases, and compound boolean expressions (e.g. `(MIT OR Apache-2.0)` and `(MIT AND GPL-3.0-only)`).
- **Turnkey Policy Profiles**: Includes ready-to-use governance profiles: `commercial-safe` (default for proprietary SaaS), `permissive-only` (strictly permissive), and `open-source`.
- **SPDX 2.3 SBOM Exporter**: Generates fully compliant SPDX 2.3 JSON documents with deterministic UUIDs, PURLs (`pkg:npm/express@4.18.2`), package checksums, and document relationships.
- **CI/CD Build-Gating**: Returns exit code `1` when violations meet or exceed configurable risk thresholds (`--fail-on-risk high`).

---

## Legal Risk Classification Framework

| Risk Tier | Typical SPDX Licenses | Legal Obligation & Viral Exposure |
| :--- | :--- | :--- |
| **`CRITICAL`**<br>*(Network Viral Copyleft)* | `AGPL-3.0-only`, `AGPL-3.0-or-later`, `SSPL-1.0`, `OSL-3.0` | **Severe SaaS Risk**: Providing network access to the software triggers mandatory disclosure of complete backend source code under AGPL Section 13. |
| **`HIGH`**<br>*(Strong Copyleft)* | `GPL-2.0-only`, `GPL-3.0-only`, `GPL-3.0-or-later`, `EUPL-1.2` | Distributing binary releases linked statically or dynamically requires distributing all proprietary derivative code under GPL. |
| **`MEDIUM`**<br>*(Weak Copyleft)* | `LGPL-2.1-only`, `LGPL-3.0-only`, `MPL-2.0`, `EPL-2.0`, `CDDL-1.0` | File-level copyleft: changes to library source must be shared, but dynamic linking from proprietary applications is permitted. |
| **`LOW`**<br>*(Permissive)* | `MIT`, `Apache-2.0`, `BSD-2-Clause`, `BSD-3-Clause`, `ISC`, `0BSD`, `Unlicense`, `CC0-1.0`, `Python-2.0` | Commercial safe: requires only copyright notice and warranty disclaimer in downstream binary distributions. |
| **`UNKNOWN`**<br>*(Unclassified)* | `UNLICENSED`, Non-standard, Missing | High ambiguity: absence of license grants no redistribution rights under standard international copyright law. |

---

## Architecture Overview

```
                 +--------------------------------------------------+
                 |            Multi-Ecosystem Lockfiles             |
                 | Cargo.lock | go.mod | package-lock.json | poetry |
                 +--------------------------------------------------+
                                          |
                                          v
                 +--------------------------------------------------+
                 |              pkg/manifest (Parsers)              |
                 |      Extract: Name, Version, Direct/Transitive   |
                 +--------------------------------------------------+
                                          |
                                          v
                 +--------------------------------------------------+
                 |                 pkg/spdx Engine                  |
                 |   Dataset (120+ IDs) | Normalizer | Expr Solver  |
                 +--------------------------------------------------+
                                          |
                                          v
                 +--------------------------------------------------+
                 |               pkg/policy (Engine)                |
                 | commercial-safe | permissive-only | open-source  |
                 +--------------------------------------------------+
                                          |
                                          v
                 +--------------------------------------------------+
                 |               pkg/report (Exporters)             |
                 |   Terminal ANSI | JSON | Markdown PR | SPDX 2.3  |
                 +--------------------------------------------------+
```

---

## Installation & Build

### Prerequisites
- Go 1.22 or higher

### Building from Source
```bash
git clone https://github.com/user/licenshield.git
cd licenshield

# Build standalone binary
go build -o bin/licenshield.exe ./cmd/licenshield

# Run full test suite
go test -v ./...
```

---

## CLI Usage Guide

### Basic Scan
Audit the current working directory using the default `commercial-safe` policy:
```bash
./bin/licenshield.exe
```

### Scan Specific Directory or Manifest File
```bash
# Scan a specific repository
./bin/licenshield.exe --path /path/to/my-repo

# Scan a single lockfile
./bin/licenshield.exe --path /path/to/Cargo.lock
```

### Select Governance Policy Profile
```bash
# Strictly enforce permissive licenses (rejection on any copyleft)
./bin/licenshield.exe --policy permissive-only

# Standard open-source project compliance
./bin/licenshield.exe --policy open-source
```

### Export SPDX 2.3 SBOM
Export a machine-readable Software Bill of Materials in compliant SPDX 2.3 JSON:
```bash
./bin/licenshield.exe --format spdx --output sbom.spdx.json
```

### Export Markdown for CI Pull Request Comments
```bash
./bin/licenshield.exe --format markdown --output audit-summary.md
```

### Export Structured JSON
```bash
./bin/licenshield.exe --format json --output report.json
```

### Custom Allowlist & Denylist Overrides
```bash
./bin/licenshield.exe \
  --policy commercial-safe \
  --deny "MPL-2.0,LGPL-3.0-only" \
  --allow "Custom-Approved-License" \
  --fail-on-risk high
```

---

## Command Flags Reference

| Flag | Shorthand | Default | Description |
| :--- | :--- | :--- | :--- |
| `--path` | `-p` | `.` | Target directory or specific lockfile to audit |
| `--policy` | | `commercial-safe` | Policy profile: `commercial-safe`, `permissive-only`, `open-source` |
| `--format` | `-f` | `table` | Output format: `table`, `json`, `markdown`, `spdx` |
| `--output` | `-o` | *(stdout)* | Destination file path for report |
| `--fail-on-risk` | | `high` | Minimum risk level triggering non-zero exit code: `low`, `medium`, `high`, `critical` |
| `--allow` | | `""` | Comma-separated list of additional approved SPDX identifiers |
| `--deny` | | `""` | Comma-separated list of prohibited SPDX identifiers |
| `--verbose` | `-v` | `false` | Display detailed package inventory and warnings |
| `--version` | | `false` | Print application version |

---

## GitHub Actions CI/CD Integration

Block pull requests that introduce unauthorized viral copyleft dependencies:

```yaml
name: License Compliance Audit

on:
  pull_request:
    branches: [ main ]
  push:
    branches: [ main ]

jobs:
  license-audit:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4

      - name: Set up Go
        uses: actions/setup-go@v5
        with:
          go-version: '1.22'

      - name: Install licenshield
        run: go install github.com/user/licenshield/cmd/licenshield@latest

      - name: Run Commercial Safety Audit
        run: |
          licenshield --policy commercial-safe --fail-on-risk high --format table

      - name: Generate SPDX 2.3 SBOM Artifact
        if: always()
        run: |
          licenshield --format spdx --output sbom.spdx.json

      - name: Upload SBOM
        uses: actions/upload-artifact@v4
        with:
          name: spdx-sbom
          path: sbom.spdx.json
```

---

## License

This project is licensed under either of:

- Apache License, Version 2.0 ([LICENSE-APACHE](http://www.apache.org/licenses/LICENSE-2.0))
- MIT license ([LICENSE-MIT](http://opensource.org/licenses/MIT))

at your option.

---

## Author

Crafted by **SMK Telkom Developer** (`dev@smktelkom-mks.sch.id`).
