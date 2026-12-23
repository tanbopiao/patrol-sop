---
name: patrol-sop
description: 巡检报告自动化算子包：四域巡检（服务/资源/真值/账本）→ 三级阈值分级 → JSON+HTML 双格式报告 → 归档 → 异常阻塞表，纯标准库。需要定时巡检并出人审报告时使用。
---

# patrol-sop

patrol-sop 收编自官网白皮书《巡检报告自动化 SOP》（火斗云智AIOS 自产），理念归属原作者。

## 何时使用

- 需要对服务/资源/真值/账本四域做规则版巡检
- 需要 green/yellow/orange/red 三级分级与异常阻塞表
- 需要 JSON（机器可读）＋HTML（人审版）双格式报告归档

## 最小用法

```bash
pip install patrol-sop
patrol-sop selftest                       # 内置自检
patrol-sop run --config patrol.json --outdir ./reports   # 按配置巡检
```

## 自检

```bash
patrol-sop selftest
```
