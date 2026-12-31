# sbom-license-gate（中文文档）

面向多仓库安全数据集、评测归档与 Monorepo 的零依赖 **逐路径许可证扫描 + CycloneDX SBOM 合规门禁**。

[English README](README.md)

```bash
pip install -e .
license-gate scan-dir ./archive --depth 3 --format csv --out license-audit.csv
license-gate check-sbom examples/sample-sbom.json
```

快速识别子目录许可覆盖（override）、缺失许可（missing）、受限许可（如 `CC-BY-NC-ND-4.0` / `GPL-3.0` / `AGPL-3.0`）以及 CycloneDX 中未固定版本的组件。

## 开源许可

MIT
