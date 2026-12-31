# sbom-license-gate

[![CI](https://github.com/Kairin666/sbom-license-gate/actions/workflows/ci.yml/badge.svg)](https://github.com/Kairin666/sbom-license-gate/actions/workflows/ci.yml)
[![Python 3.10+](https://img.shields.io/badge/python-3.10%2B-0f766e.svg)](https://www.python.org/)
[![Dependencies: None](https://img.shields.io/badge/dependencies-zero-2563eb.svg)](#quickstart)
[![License: MIT](https://img.shields.io/badge/license-MIT-green.svg)](LICENSE)

Zero-dependency **per-path license attribution scanner** and **CycloneDX SBOM compliance gate** for multi-repository security datasets, benchmark archives, and monorepos.

[中文文档](README.zh-CN.md)

## Why?

A top-level `MIT` or `Apache-2.0` license does **not** guarantee every subdirectory or third-party dataset inside an archive shares that license. `sbom-license-gate` flags subdirectory overrides, missing licenses, unpinned versions, and restricted SPDX identifiers before ingestion or redistribution.

## Quickstart

```bash
pip install -e .

# Audit subdirectory license overrides and export CSV ledger
license-gate scan-dir ./archive --depth 3 --format csv --out license-audit.csv --strict

# Audit a CycloneDX JSON SBOM against a deny list
license-gate check-sbom examples/sample-sbom.json --deny CC-BY-NC-ND-4.0,GPL-3.0,AGPL-3.0
```

## License

MIT — see [LICENSE](LICENSE).
