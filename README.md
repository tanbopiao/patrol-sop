# patrol-sop

> 巡检报告自动化算子包：四域巡检 → 三级阈值分级 → JSON+HTML 双格式报告 → 归档 → 异常阻塞表。

收编自官网白皮书《[巡检报告自动化 SOP](https://www.huodouai.com/whitepaper/patrol-automation-sop.html)》（火斗云智AIOS 自产，2026-12 前发布；本包 2026-12-20 收编建仓，理念归属原作者）。

**PyPI**: <https://pypi.org/project/patrol-sop/>

## 能力

- **四域检查器**（纯标准库）：
  - 服务域：`http_probe`（HTTP 状态，非 2xx/3xx → 红）、`port_probe`（端口监听）、`process_alive`（进程存活）
  - 资源域：`disk_usage`（磁盘 >85% → 橙）、`memory_pressure`（内存，Linux）、`load_average`（负载）
  - 真值域：`gateway_probe`（网关可达 + 回执字段校验，缺字段 → 黄）
  - 账本域：`hash_chain_verify`（哈希链，断裂 → 红）、`merkle_root_verify`（Merkle 根）
- **三级分级**：green / yellow / orange / red（白皮书口径：红=阻断、橙=超阈值、黄=异常待查）
- **双格式报告**：JSON（机器可读）+ HTML（人审版）
- **归档**：`PATROL-YYYYMMDD-HHMMSS.{json,html}`
- **异常阻塞表**：非 green 项汇总（域/项/级别/证据/建议动作）
- **CLI**：`patrol-sop run --config <json> --outdir <dir>` / `patrol-sop selftest`

## 快速开始

```bash
pip install patrol-sop

# 内置自检
patrol-sop selftest

# 按配置巡检（配置为 JSON 数组）
cat > patrol.json <<'EOF'
[
  {"check": "http_probe", "args": {"url": "https://example.com/health"}},
  {"check": "disk_usage", "args": {"path": "/", "orange_pct": 85}},
  {"check": "hash_chain_verify", "args": {"entries": []}}
]
EOF
patrol-sop run --config patrol.json --outdir ./reports
```

## Agent 一键接入

```bash
pip install patrol-sop
```

- 自装手册：[docs/agent-setup.md](docs/agent-setup.md)
- 技能卡：[SKILL.md](SKILL.md)

## 与 deploykit-guardian 的边界

[deploykit-guardian](https://github.com/tanbopiao/deploykit-guardian) 管**部署后守护**（心跳、基线指纹、伴随服务自愈）；本包管**定时巡检报告**（四域规则检查 → 分级 → 双格式报告归档）。两者互补不重叠。

## 诚实边界（随版声明）

- 规则版巡检，非模型级异常检测。
- `memory_pressure` 依赖 `/proc/meminfo`（非 Linux 降级为 green 占位）；`load_average` 依赖 `os.getloadavg`（非 Unix 降级为 green 占位）——占位在 evidence 中如实注明。
- 第二圈占位：`notify_live` 告警上报通道抛 `NotImplementedError`（请把 ntfy 等通道接在包外）；`register_check` 自定义检查器注册接口已可用。
- 第三圈不进包：定时调度（cron/日历桥）、ntfy 服务端、云端归档。

## 自检

```bash
python -m unittest discover -s tests   # 31 用例
python patrol_sop.py selftest          # 内置自检 19 项
```

## 许可

Apache-2.0
