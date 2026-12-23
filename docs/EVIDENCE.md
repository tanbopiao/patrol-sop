# EVIDENCE · 声称即对账

## 声称即对账表

| 产品声称 | 证据类型 | 如何复现 | 预期结果 |
| --- | --- | --- | --- |
| 四域检查器：服务域（http/port/process）、资源域（disk/memory/load）、真值域（网关回执校验）、账本域（哈希链/Merkle 根） | 功能实测 | patrol-sop run --config patrol.json --outdir ./reports | 报告含四域检查结果与分级 |
| 三级分级 green/yellow/orange/red（红=阻断、橙=超阈值、黄=异常待查） | 功能实测 | 配置 disk_usage orange_pct=85 后重跑 | 超阈值项标橙，报告分级正确 |
| 双格式报告与归档 PATROL-YYYYMMDD-HHMMSS.{json,html} | 功能实测 | 查看 --outdir 产物 | JSON 与 HTML 成对生成，文件名含时间戳 |
| 31 用例单测＋19 项内置自检 | 自测脚本 | python -m unittest discover -s tests && patrol-sop selftest | 全部通过 |

> 性能与规模数字以本机重跑为准；本表不承诺跨机一致的具体数值。

## 一键复现

```bash
pip install patrol-sop
patrol-sop selftest
```

## 回链

维护者站点与成果总册：[huodouai.com](https://huodouai.com)
白皮书出处：[https://www.huodouai.com/whitepaper/patrol-automation-sop.html](https://www.huodouai.com/whitepaper/patrol-automation-sop.html)
