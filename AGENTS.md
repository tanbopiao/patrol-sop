# AGENTS.md — 给智能体的仓库说明

**patrol-sop**：patrol-sop 收编自官网白皮书《巡检报告自动化 SOP》（火斗云智AIOS 自产），理念归属原作者。

## 仓库结构

- `patrol_sop.py（单文件主体：四域检查器＋分级＋双格式报告）`
- `tests/（31 用例）`
- `pyproject.toml`
- `MANIFEST.in`

## 常用命令

```bash
pip install patrol-sop
patrol-sop selftest                       # 内置自检
patrol-sop run --config patrol.json --outdir ./reports   # 按配置巡检
```

## 自检

```bash
patrol-sop selftest
```

## 约定

- 修改代码后先跑自检再提交；自检命令见上。
- 只注入缺失项，已有内容只增不改不删。
- 公开仓不含凭据、内部标识与数据目录；push 前核对 `git status`。

## 归属与上游

收编自官网白皮书《巡检报告自动化 SOP》。

## 给智能体的提示

- 本仓定位与用法以 README 为准；接入步骤见 `docs/agent-setup.md`；声称与对账见 `docs/EVIDENCE.md`。
