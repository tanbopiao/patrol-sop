"""patrol-sop: 巡检报告自动化算子包.

收编自官网白皮书《巡检报告自动化 SOP》
(https://www.huodouai.com/whitepaper/patrol-automation-sop.html)。

四域巡检（服务/资源/真值/账本）→ 三级阈值分级 → JSON+HTML 双格式报告
→ 按时间戳归档 → 异常阻塞表。纯标准库实现。

诚实边界：规则版巡检，非模型级异常检测；memory_pressure 依赖
/proc/meminfo（非 Linux 降级为占位），load_average 依赖
os.getloadavg（非 Unix 降级为占位）。第二圈占位：告警上报通道
（notify_live）与自定义检查器注册表（register_check）。

版本: 0.1.0
许可: Apache-2.0
"""

from __future__ import annotations

import argparse
import datetime as _dt
import hashlib
import json
import os
import shutil
import socket
import sys
import urllib.request
import urllib.error
from typing import Any, Callable, Dict, List, Optional

__version__ = "0.1.0"

# ---------------------------------------------------------------------------
# 分级口径（白皮书：红=阻断、橙=超阈值、黄=异常待查）
# ---------------------------------------------------------------------------

LEVEL_ORDER = {"green": 0, "yellow": 1, "orange": 2, "red": 3}
LEVELS = ("green", "yellow", "orange", "red")


def worst_level(levels: List[str]) -> str:
    """返回一组级别中最严重的一个。"""
    worst = "green"
    for lv in levels:
        if LEVEL_ORDER.get(lv, 0) > LEVEL_ORDER[worst]:
            worst = lv
    return worst


# ---------------------------------------------------------------------------
# 检查结果结构
# ---------------------------------------------------------------------------


class CheckResult:
    """单项巡检结果。"""

    __slots__ = ("domain", "name", "level", "detail", "evidence", "advice")

    def __init__(self, domain: str, name: str, level: str,
                 detail: str = "", evidence: str = "", advice: str = "") -> None:
        if level not in LEVEL_ORDER:
            raise ValueError("unknown level: %r" % (level,))
        self.domain = domain
        self.name = name
        self.level = level
        self.detail = detail
        self.evidence = evidence
        self.advice = advice

    def to_dict(self) -> Dict[str, Any]:
        return {
            "domain": self.domain,
            "name": self.name,
            "level": self.level,
            "detail": self.detail,
            "evidence": self.evidence,
            "advice": self.advice,
        }

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> "CheckResult":
        return cls(
            domain=data["domain"],
            name=data["name"],
            level=data["level"],
            detail=data.get("detail", ""),
            evidence=data.get("evidence", ""),
            advice=data.get("advice", ""),
        )


# ---------------------------------------------------------------------------
# 服务域检查器
# ---------------------------------------------------------------------------


def http_probe(url: str, expect_2xx_or_3xx: bool = True,
               timeout: float = 5.0, domain: str = "service") -> CheckResult:
    """HTTP 状态探测：非 2xx/3xx → 红。"""
    try:
        req = urllib.request.Request(url, headers={"User-Agent": "patrol-sop/%s" % __version__})
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            code = resp.getcode()
    except urllib.error.HTTPError as exc:
        code = exc.code
    except Exception as exc:  # 连接失败、超时、DNS 等
        return CheckResult(domain, "http_probe", "red",
                           detail="request failed: %s" % exc,
                           evidence="url=%s" % url,
                           advice="检查目标服务与网络可达性")
    if expect_2xx_or_3xx and not (200 <= code < 400):
        return CheckResult(domain, "http_probe", "red",
                           detail="HTTP %d" % code, evidence="url=%s" % url,
                           advice="检查服务状态与路由")
    return CheckResult(domain, "http_probe", "green",
                       detail="HTTP %d" % code, evidence="url=%s" % url)


def port_probe(host: str, port: int, timeout: float = 3.0,
               domain: str = "service") -> CheckResult:
    """端口监听探测：连接失败 → 红。"""
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.settimeout(timeout)
    try:
        err = sock.connect_ex((host, port))
    finally:
        sock.close()
    if err != 0:
        return CheckResult(domain, "port_probe", "red",
                           detail="connect_ex=%d" % err,
                           evidence="%s:%d" % (host, port),
                           advice="确认进程存活与端口监听")
    return CheckResult(domain, "port_probe", "green",
                       detail="connected", evidence="%s:%d" % (host, port))


def process_alive(pid: int, domain: str = "service") -> CheckResult:
    """进程存活探测：os.kill(pid, 0) 失败 → 红。"""
    try:
        os.kill(pid, 0)
    except ProcessLookupError:
        return CheckResult(domain, "process_alive", "red",
                           detail="no such process", evidence="pid=%d" % pid,
                           advice="检查进程是否崩溃或被回收")
    except PermissionError:
        pass  # 进程存在但属其他用户，视为存活
    return CheckResult(domain, "process_alive", "green",
                       detail="alive", evidence="pid=%d" % pid)


# ---------------------------------------------------------------------------
# 资源域检查器
# ---------------------------------------------------------------------------


def disk_usage(path: str = "/", orange_pct: float = 85.0,
               red_pct: float = 95.0, domain: str = "resource") -> CheckResult:
    """磁盘使用率：>orange_pct → 橙，>red_pct → 红。"""
    usage = shutil.disk_usage(path)
    pct = usage.used / usage.total * 100.0 if usage.total else 0.0
    level = "green"
    advice = ""
    if pct > red_pct:
        level, advice = "red", "立即清理或扩容"
    elif pct > orange_pct:
        level, advice = "orange", "安排清理"
    return CheckResult(domain, "disk_usage", level,
                       detail="%.1f%%" % pct,
                       evidence="path=%s used=%d total=%d" % (path, usage.used, usage.total),
                       advice=advice)


def _read_meminfo() -> Dict[str, int]:
    info: Dict[str, int] = {}
    with open("/proc/meminfo", "r", encoding="utf-8") as fh:
        for line in fh:
            key, _, rest = line.partition(":")
            val = rest.strip().split(" ")[0]
            if val.isdigit():
                info[key.strip()] = int(val)
    return info


def memory_pressure(orange_pct: float = 85.0, red_pct: float = 95.0,
                    domain: str = "resource") -> CheckResult:
    """内存压力（Linux /proc/meminfo）：占用 >orange_pct → 橙，>red_pct → 红。

    非 Linux 平台降级为 green 占位（诚实边界，evidence 注明）。
    """
    if not os.path.exists("/proc/meminfo"):
        return CheckResult(domain, "memory_pressure", "green",
                           detail="placeholder: /proc/meminfo unavailable",
                           evidence="platform=%s" % sys.platform,
                           advice="非 Linux 平台，指标占位")
    info = _read_meminfo()
    total = info.get("MemTotal", 0)
    available = info.get("MemAvailable", info.get("MemFree", 0))
    if total <= 0:
        return CheckResult(domain, "memory_pressure", "yellow",
                           detail="meminfo unreadable", advice="核查内核内存口径")
    used_pct = (total - available) / total * 100.0
    level = "green"
    advice = ""
    if used_pct > red_pct:
        level, advice = "red", "立即排查内存占用"
    elif used_pct > orange_pct:
        level, advice = "orange", "关注内存走势"
    return CheckResult(domain, "memory_pressure", level,
                       detail="%.1f%%" % used_pct,
                       evidence="total=%dkB available=%dkB" % (total, available),
                       advice=advice)


def load_average(orange_ratio: float = 2.0, red_ratio: float = 4.0,
                 cpu_count: Optional[int] = None,
                 domain: str = "resource") -> CheckResult:
    """负载（load1 / cpu 数）：>orange_ratio → 橙，>red_ratio → 红。

    非 Unix 平台降级为 green 占位。
    """
    try:
        load1, _, _ = os.getloadavg()
    except (AttributeError, OSError):
        return CheckResult(domain, "load_average", "green",
                           detail="placeholder: getloadavg unavailable",
                           evidence="platform=%s" % sys.platform,
                           advice="非 Unix 平台，指标占位")
    cpus = cpu_count if cpu_count is not None else (os.cpu_count() or 1)
    ratio = load1 / cpus if cpus else load1
    level = "green"
    advice = ""
    if ratio > red_ratio:
        level, advice = "red", "立即排查负载来源"
    elif ratio > orange_ratio:
        level, advice = "orange", "关注负载走势"
    return CheckResult(domain, "load_average", level,
                       detail="load1=%.2f ratio=%.2f" % (load1, ratio),
                       evidence="cpus=%d" % cpus, advice=advice)


# ---------------------------------------------------------------------------
# 真值域检查器
# ---------------------------------------------------------------------------


def gateway_probe(url: str, expect_fields: Optional[List[str]] = None,
                  timeout: float = 5.0, domain: str = "truth") -> CheckResult:
    """真值网关探测：不可达 → 红；回执缺期望字段 → 黄。"""
    base = http_probe(url, timeout=timeout, domain=domain)
    if base.level == "red":
        return base
    if expect_fields:
        try:
            req = urllib.request.Request(url, headers={"User-Agent": "patrol-sop/%s" % __version__})
            with urllib.request.urlopen(req, timeout=timeout) as resp:
                payload = json.loads(resp.read().decode("utf-8"))
        except Exception as exc:
            return CheckResult(domain, "gateway_probe", "yellow",
                               detail="receipt parse failed: %s" % exc,
                               evidence="url=%s" % url, advice="核查网关回执格式")
        missing = [f for f in expect_fields if f not in payload]
        if missing:
            return CheckResult(domain, "gateway_probe", "yellow",
                               detail="missing fields: %s" % ",".join(missing),
                               evidence="url=%s" % url, advice="核查上报回执一致性")
    return CheckResult(domain, "gateway_probe", "green",
                       detail="reachable", evidence="url=%s" % url)


# ---------------------------------------------------------------------------
# 账本域检查器
# ---------------------------------------------------------------------------


def hash_chain_verify(entries: List[Dict[str, Any]],
                      domain: str = "ledger") -> CheckResult:
    """哈希链完整性校验：entries 每项含 prev_hash/payload/hash。

    规则：hash_i = sha256(prev_hash + payload)；断裂 → 红。
    """
    prev = ""
    for idx, entry in enumerate(entries):
        payload = str(entry.get("payload", ""))
        expect = hashlib.sha256((prev + payload).encode("utf-8")).hexdigest()
        got = str(entry.get("hash", ""))
        if got != expect:
            return CheckResult(domain, "hash_chain_verify", "red",
                               detail="chain broken at #%d" % idx,
                               evidence="expect=%s got=%s" % (expect[:16], got[:16]),
                               advice="核查账本完整性，定位篡改或损坏点")
        prev = got
    return CheckResult(domain, "hash_chain_verify", "green",
                       detail="chain intact (%d entries)" % len(entries),
                       evidence="head=%s" % prev[:16])


def merkle_root_verify(leaves: List[str], expected_root: str,
                       domain: str = "ledger") -> CheckResult:
    """Merkle 根校验：叶子两两 sha256 拼接上卷，与期望根比对。"""
    if not leaves:
        return CheckResult(domain, "merkle_root_verify", "yellow",
                           detail="no leaves", advice="核查账本是否为空")
    level_nodes = [hashlib.sha256(l.encode("utf-8")).hexdigest() for l in leaves]
    while len(level_nodes) > 1:
        if len(level_nodes) % 2 == 1:
            level_nodes.append(level_nodes[-1])
        level_nodes = [
            hashlib.sha256((level_nodes[i] + level_nodes[i + 1]).encode("utf-8")).hexdigest()
            for i in range(0, len(level_nodes), 2)
        ]
    root = level_nodes[0]
    if root != expected_root:
        return CheckResult(domain, "merkle_root_verify", "red",
                           detail="root mismatch",
                           evidence="expect=%s got=%s" % (expected_root[:16], root[:16]),
                           advice="核查账本完整性")
    return CheckResult(domain, "merkle_root_verify", "green",
                       detail="root match", evidence="root=%s" % root[:16])


# ---------------------------------------------------------------------------
# 第二圈占位：告警上报与自定义检查器注册
# ---------------------------------------------------------------------------


def notify_live(channel: str, blockers: List[CheckResult]) -> None:
    """告警上报通道（第二圈占位，如实抛 NotImplementedError）。

    第三圈的 ntfy 服务端与调度不进包；本函数仅保留同步接口形状。
    """
    raise NotImplementedError(
        "notify_live is a second-circle placeholder; "
        "wire your own channel (e.g. ntfy) outside this package")


_CHECK_REGISTRY: Dict[str, Callable[..., CheckResult]] = {
    "http_probe": http_probe,
    "port_probe": port_probe,
    "process_alive": process_alive,
    "disk_usage": disk_usage,
    "memory_pressure": memory_pressure,
    "load_average": load_average,
    "gateway_probe": gateway_probe,
    "hash_chain_verify": hash_chain_verify,
    "merkle_root_verify": merkle_root_verify,
}


def register_check(name: str, func: Callable[..., CheckResult]) -> None:
    """注册自定义检查器（第二圈接口：注册表已留，文档标注）。"""
    if name in _CHECK_REGISTRY:
        raise ValueError("check already registered: %s" % name)
    _CHECK_REGISTRY[name] = func


# ---------------------------------------------------------------------------
# 巡检执行与报告
# ---------------------------------------------------------------------------


class PatrolReport:
    """一次巡检的完整报告：结果清单 + 归纳。"""

    def __init__(self, results: List[CheckResult],
                 ran_at: Optional[str] = None) -> None:
        self.results = results
        self.ran_at = ran_at or _dt.datetime.now().strftime("%Y-%m-%d %H:%M:%S")

    @property
    def overall(self) -> str:
        return worst_level([r.level for r in self.results])

    @property
    def blockers(self) -> List[CheckResult]:
        return [r for r in self.results if r.level != "green"]

    def to_dict(self) -> Dict[str, Any]:
        return {
            "ran_at": self.ran_at,
            "overall": self.overall,
            "counts": {lv: sum(1 for r in self.results if r.level == lv)
                       for lv in LEVELS},
            "results": [r.to_dict() for r in self.results],
            "blockers": [r.to_dict() for r in self.blockers],
        }

    def to_json(self, indent: int = 2) -> str:
        return json.dumps(self.to_dict(), ensure_ascii=False, indent=indent)

    def to_html(self) -> str:
        """人审版 HTML（META-LAW-067：宣纸暖白底、鎏金浅色点缀）。"""
        counts = self.to_dict()["counts"]
        rows = []
        for r in self.results:
            color = {"green": "#4a7c59", "yellow": "#b8860b",
                     "orange": "#c46a1f", "red": "#a03030"}.get(r.level, "#666")
            rows.append(
                "<tr><td>%s</td><td>%s</td>"
                '<td style="color:%s;font-weight:600;">%s</td>'
                "<td>%s</td><td>%s</td></tr>"
                % (r.domain, r.name, color, r.level,
                   r.detail, r.advice or "-"))
        blocker_html = ""
        if self.blockers:
            items = "".join(
                "<li>[%s/%s] %s — %s（%s）</li>"
                % (b.domain, b.level, b.name, b.detail, b.advice or "待查")
                for b in self.blockers)
            blocker_html = "<h2>异常阻塞表</h2><ul>%s</ul>" % items
        return (
            '<!DOCTYPE html><html lang="zh"><head><meta charset="utf-8">'
            "<title>巡检报告 %s</title></head>"
            '<body style="background:#faf6ee;color:#333;font-family:sans-serif;'
            'max-width:860px;margin:24px auto;padding:0 16px;">'
            "<h1>巡检报告 <small>%s</small></h1>"
            "<p>总体级别：<strong>%s</strong>｜"
            "green %d · yellow %d · orange %d · red %d</p>"
            "<table border='1' cellpadding='6' cellspacing='0' "
            "style='border-collapse:collapse;width:100%%;'>"
            "<tr><th>域</th><th>检查项</th><th>级别</th>"
            "<th>详情</th><th>建议</th></tr>%s</table>%s"
            '<p style="font-size:0.85em;color:#8a7a5a;">patrol-sop %s · '
            '规则版巡检，非模型级异常检测</p>'
            "</body></html>"
            % (self.ran_at, self.ran_at, self.overall,
               counts["green"], counts["yellow"], counts["orange"],
               counts["red"], "".join(rows), blocker_html, __version__))

    def archive(self, outdir: str) -> List[str]:
        """按 PATROL-YYYYMMDD-HHMMSS.{json,html} 归档，返回文件路径。"""
        stamp = _dt.datetime.now().strftime("%Y%m%d-%H%M%S")
        base = os.path.join(outdir, "PATROL-%s" % stamp)
        paths = []
        json_path = base + ".json"
        with open(json_path, "w", encoding="utf-8") as fh:
            fh.write(self.to_json())
        paths.append(json_path)
        html_path = base + ".html"
        with open(html_path, "w", encoding="utf-8") as fh:
            fh.write(self.to_html())
        paths.append(html_path)
        return paths


def run_checks(specs: List[Dict[str, Any]]) -> PatrolReport:
    """按配置清单执行巡检。

    每项 spec：{"check": <注册名>, "args": {...}}；
    单项异常按 red 捕获（检查器自身崩溃不中断整体巡检）。
    """
    results: List[CheckResult] = []
    for spec in specs:
        name = spec.get("check", "")
        func = _CHECK_REGISTRY.get(name)
        if func is None:
            results.append(CheckResult("config", name or "(empty)", "red",
                                       detail="unknown check",
                                       advice="核对配置中的检查项名称"))
            continue
        try:
            results.append(func(**spec.get("args", {})))
        except Exception as exc:
            results.append(CheckResult("config", name, "red",
                                       detail="check crashed: %s" % exc,
                                       advice="核查检查器参数"))
    return PatrolReport(results)


# ---------------------------------------------------------------------------
# 内置自检
# ---------------------------------------------------------------------------


def selftest() -> int:
    """内置自检：全绿返回 0，否则返回失败数。"""
    failures = 0

    def expect(cond: bool, label: str) -> None:
        nonlocal failures
        if cond:
            print("ok   %s" % label)
        else:
            failures += 1
            print("FAIL %s" % label)

    # 分级
    expect(worst_level(["green", "yellow"]) == "yellow", "worst_level yellow")
    expect(worst_level(["red", "orange"]) == "red", "worst_level red")
    expect(worst_level([]) == "green", "worst_level empty")

    # 非法级别拒绝
    try:
        CheckResult("d", "n", "purple")
        expect(False, "invalid level rejected")
    except ValueError:
        expect(True, "invalid level rejected")

    # 端口探测：本机回环随机高位端口应失败（红）
    import random
    port = random.randint(40000, 60000)
    r = port_probe("127.0.0.1", port, timeout=0.5)
    expect(r.level == "red", "port_probe closed -> red")

    # 磁盘：根路径应可读且 green（正常环境）
    r = disk_usage("/")
    expect(r.level in LEVELS, "disk_usage returns a level")

    # 哈希链：完整链绿、篡改红
    e1 = {"payload": "a", "hash": hashlib.sha256(b"a").hexdigest()}
    e2 = {"payload": "b", "hash": hashlib.sha256((e1["hash"] + "b").encode()).hexdigest()}
    expect(hash_chain_verify([e1, e2]).level == "green", "chain intact -> green")
    bad = dict(e2, hash="0" * 64)
    expect(hash_chain_verify([e1, bad]).level == "red", "chain broken -> red")

    # Merkle：单叶根一致绿、不一致红
    leaf = "hello"
    root = hashlib.sha256(leaf.encode()).hexdigest()
    expect(merkle_root_verify([leaf], root).level == "green", "merkle match -> green")
    expect(merkle_root_verify([leaf], "0" * 64).level == "red", "merkle mismatch -> red")
    expect(merkle_root_verify([], root).level == "yellow", "merkle empty -> yellow")

    # 报告与归档
    report = PatrolReport([CheckResult("service", "demo", "green"),
                           CheckResult("resource", "disk", "orange")])
    d = report.to_dict()
    expect(d["overall"] == "orange", "report overall orange")
    expect(len(d["blockers"]) == 1, "report blockers count")
    expect('"overall"' in report.to_json(), "report json serializable")
    html = report.to_html()
    expect("巡检报告" in html and "异常阻塞表" in html, "report html sections")
    import tempfile
    with tempfile.TemporaryDirectory() as td:
        paths = report.archive(td)
        expect(len(paths) == 2 and all(os.path.exists(p) for p in paths),
               "archive writes two files")
        expect(os.path.basename(paths[0]).startswith("PATROL-"), "archive naming")

    # run_checks：未知检查项红、崩溃项红
    rep = run_checks([{"check": "no_such_check"},
                      {"check": "port_probe", "args": {"host": 1, "port": "x"}}])
    expect(rep.results[0].level == "red", "unknown check -> red")
    expect(rep.results[1].level == "red", "crashed check -> red")

    # 第二圈占位
    try:
        notify_live("ntfy", [])
        expect(False, "notify_live raises")
    except NotImplementedError:
        expect(True, "notify_live raises")

    # 注册表：重复注册拒绝
    try:
        register_check("http_probe", http_probe)
        expect(False, "duplicate register rejected")
    except ValueError:
        expect(True, "duplicate register rejected")

    print("selftest: %d failure(s)" % failures)
    return failures


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------

_CONFIG_HELP = """配置为 JSON 数组，每项形如:
  [{"check": "http_probe", "args": {"url": "https://example.com"}},
   {"check": "disk_usage", "args": {"path": "/", "orange_pct": 85}}]
可用检查项: %s""" % ", ".join(sorted(_CHECK_REGISTRY))


def main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(
        prog="patrol-sop",
        description="巡检报告自动化算子包（四域巡检 → 三级分级 → 双格式报告）")
    parser.add_argument("--version", action="version",
                        version="patrol-sop %s" % __version__)
    sub = parser.add_subparsers(dest="command")
    sub.add_parser("selftest", help="运行内置自检")
    run_p = sub.add_parser("run", help="按配置执行巡检")
    run_p.add_argument("--config", required=True,
                       help="巡检配置 JSON 文件路径")
    run_p.add_argument("--outdir", default=".",
                       help="报告归档目录（默认当前目录）")
    run_p.add_argument("--print", action="store_true",
                       help="同时把 JSON 报告打印到 stdout")
    args = parser.parse_args(argv)

    if args.command == "selftest":
        return selftest()
    if args.command == "run":
        with open(args.config, "r", encoding="utf-8") as fh:
            specs = json.load(fh)
        report = run_checks(specs)
        paths = report.archive(args.outdir)
        if getattr(args, "print", False):
            print(report.to_json())
        print("overall=%s archived: %s" % (report.overall, ", ".join(paths)))
        # 退出码：0=全绿，1=有阻塞项，2=有红
        if report.overall == "red":
            return 2
        return 1 if report.blockers else 0
    parser.print_help()
    return 0


if __name__ == "__main__":
    sys.exit(main())
