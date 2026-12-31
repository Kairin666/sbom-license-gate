<p align="center">
  <img src="assets/banner.svg" alt="sbom-license-gate banner" width="100%">
</p>

<p align="center">
  <a href="https://github.com/Kairin666/sbom-license-gate/actions/workflows/ci.yml"><img src="https://github.com/Kairin666/sbom-license-gate/actions/workflows/ci.yml/badge.svg" alt="CI"></a>
  <a href="https://github.com/Kairin666/sbom-license-gate/releases/tag/v0.3.0"><img src="https://img.shields.io/badge/release-v0.3.0-0f766e.svg" alt="Release"></a>
  <img src="https://img.shields.io/badge/SBOM-CycloneDX-4f46e5.svg" alt="CycloneDX">
  <img src="https://img.shields.io/badge/SPDX-Boolean%20Parser-2563eb.svg" alt="SPDX">
  <img src="https://img.shields.io/badge/dependencies-zero-16a34a.svg" alt="Zero Deps">
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-MIT-slate.svg" alt="MIT"></a>
</p>

<p align="center">
  <b>Per-path license attribution scanner, recursive-descent SPDX boolean expression evaluator, and CycloneDX SBOM compliance gate.</b><br>
  <a href="README.zh-CN.md">简体中文</a> · <a href="ROADMAP.md">Roadmap</a> · <a href="CONTRIBUTING.md">Contributing</a>
</p>

---

## Why This Exists

A root `MIT` or `Apache-2.0` `LICENSE` file does **not** guarantee every subdirectory in a multi-repo benchmark or security archive shares that license. Restricted subdirectories (`CC-BY-NC-ND-4.0`, `GPL-3.0`, `AGPL-3.0`), missing licenses, or unpinned SBOM components silently introduce legal and supply-chain risk.

`sbom-license-gate` audits **every subdirectory separately**, evaluates complex boolean **SPDX expressions**, and gates **CycloneDX JSON SBOMs** in CI with zero external dependencies.

## Architecture

```mermaid
flowchart LR
    A["Archive Directory Tree"] --> B["Per-Path LICENSE Scanner"]
    C["CycloneDX JSON SBOM"] --> D["Version & License Auditor"]
    B & D --> E["SPDX Boolean Expression Evaluator (AND/OR/WITH/Parens)"]
    E --> F["Policy Gate (--deny / --strict)"]
    F --> G["CLI / CSV / JSON Audit Ledger"]
```

## Drop-in GitHub Action

```yaml
- uses: Kairin666/sbom-license-gate@v0.3.0
  with:
    mode: check-sbom # or scan-dir
    target: examples/sample-sbom.json
    deny: CC-BY-NC-ND-4.0,GPL-3.0-only,AGPL-3.0-only
```

## Quickstart & Python API

```bash
pip install -e .

# 1. Audit per-path license overrides & export CSV ledger
license-gate scan-dir ./archive --depth 3 --format csv --out license-audit.csv --strict

# 2. Validate a CycloneDX SBOM against a deny list
license-gate check-sbom examples/sample-sbom.json --deny CC-BY-NC-ND-4.0,GPL-3.0,AGPL-3.0
```

```python
from sbom_license_gate import evaluate_spdx_expression

deny = {"GPL-3.0-only", "AGPL-3.0-only"}
allowed = lambda lic: lic not in deny

assert evaluate_spdx_expression("MIT OR GPL-3.0-only", allowed) is True
assert evaluate_spdx_expression("MIT AND GPL-3.0-only", allowed) is False
assert evaluate_spdx_expression("(GPL-3.0-only OR BSD-3-Clause) AND Apache-2.0", allowed) is True
assert evaluate_spdx_expression("Apache-2.0 WITH LLVM-exception", allowed) is True
```

## Real Example Output

```json
{
  "bom_format": "CycloneDX",
  "spec_version": "1.5",
  "components_checked": 3,
  "unpinned_components": [],
  "missing_license_components": [],
  "denied_licenses": [],
  "passed": true
}
```

## Supported License Fingerprints

`MIT`, `Apache-2.0`, `BSD-2-Clause`, `BSD-3-Clause`, `ISC`, `MPL-2.0`, `CC0-1.0`, `CC-BY-4.0`, `CC-BY-SA-4.0`, `CC-BY-NC-4.0`, `CC-BY-NC-ND-4.0`, `GPL-3.0`, `AGPL-3.0`, `Proprietary`.

## Part of the Open Security & Agent Tooling Suite

**[trace-boundary-eval](https://github.com/Kairin666/trace-boundary-eval)** · **[ctf-compose-hardener](https://github.com/Kairin666/ctf-compose-hardener)** · **[sbom-license-gate](https://github.com/Kairin666/sbom-license-gate)** · **[ctf-workflow-spec](https://github.com/Kairin666/ctf-workflow-spec)** · **[semgrep-ctf-owasp2025](https://github.com/Kairin666/semgrep-ctf-owasp2025)** · **[redacted-secret-fixtures](https://github.com/Kairin666/redacted-secret-fixtures)**

## License

MIT — see [LICENSE](LICENSE).
