<p align="center">
  <img src="assets/banner.svg" alt="sbom-license-gate" width="100%">
</p>

# sbom-license-gate（简体中文文档）

面向多仓库数据集、评测归档与 Monorepo 的零依赖 **逐路径许可证扫描 + SPDX 布尔表达式解析器 + CycloneDX SBOM 合规门禁**。

[English README](README.md) · [路线图](ROADMAP.md) · [贡献指南](CONTRIBUTING.md)

## 核心能力

- 区分**仓库顶层许可**与**子目录覆写/缺失/受限许可**（`ok` / `inherited` / `override` / `missing` / `denied`）
- 内置递归下降 **SPDX 布尔表达式评估器**（支持 `AND` / `OR` / `WITH` / 括号嵌套优先级）
- 内置 **可复用 GitHub Action（`action.yml`）**，可直接拦截未固定版本或黑名单许可证
- 支持导出 CSV / JSON 审计台账

```bash
pip install -e .
license-gate scan-dir ./archive --depth 3 --format csv --out license-audit.csv --strict
license-gate check-sbom examples/sample-sbom.json
```

## 开源许可

MIT
