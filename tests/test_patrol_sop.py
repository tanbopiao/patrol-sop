"""patrol-sop 单元测试（unittest，纯标准库）。"""

import hashlib
import json
import os
import random
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

import patrol_sop as ps  # noqa: E402


class TestLevels(unittest.TestCase):
    def test_worst_level(self):
        self.assertEqual(ps.worst_level(["green", "yellow"]), "yellow")
        self.assertEqual(ps.worst_level(["red", "orange"]), "red")
        self.assertEqual(ps.worst_level([]), "green")
        self.assertEqual(ps.worst_level(["green", "green"]), "green")

    def test_invalid_level_rejected(self):
        with self.assertRaises(ValueError):
            ps.CheckResult("d", "n", "purple")

    def test_roundtrip(self):
        r = ps.CheckResult("service", "demo", "red", detail="x", evidence="y", advice="z")
        d = r.to_dict()
        r2 = ps.CheckResult.from_dict(d)
        self.assertEqual(r2.level, "red")
        self.assertEqual(r2.advice, "z")


class TestServiceChecks(unittest.TestCase):
    def test_port_probe_closed_red(self):
        port = random.randint(40000, 60000)
        r = ps.port_probe("127.0.0.1", port, timeout=0.5)
        self.assertEqual(r.level, "red")

    def test_http_probe_bad_url_red(self):
        r = ps.http_probe("http://127.0.0.1:1/", timeout=0.5)
        self.assertEqual(r.level, "red")

    def test_process_alive_self_green(self):
        r = ps.process_alive(os.getpid())
        self.assertEqual(r.level, "green")

    def test_process_alive_bogus_red(self):
        r = ps.process_alive(99999999)
        self.assertEqual(r.level, "red")


class TestResourceChecks(unittest.TestCase):
    def test_disk_usage_ok(self):
        r = ps.disk_usage("/")
        self.assertIn(r.level, ps.LEVELS)

    def test_disk_usage_thresholds(self):
        # 阈值为负数时必触发橙/红，验证分级逻辑
        r = ps.disk_usage("/", orange_pct=-1, red_pct=-0.5)
        self.assertEqual(r.level, "red")
        r = ps.disk_usage("/", orange_pct=-1, red_pct=1000)
        self.assertEqual(r.level, "orange")

    def test_memory_pressure_returns_level(self):
        r = ps.memory_pressure()
        self.assertIn(r.level, ps.LEVELS)

    def test_load_average_returns_level(self):
        r = ps.load_average()
        self.assertIn(r.level, ps.LEVELS)

    def test_load_average_threshold(self):
        r = ps.load_average(orange_ratio=-1, red_ratio=-0.5, cpu_count=1)
        # load1 非负，ratio > 负阈值必红（占位平台除外）
        if "placeholder" not in r.detail:
            self.assertEqual(r.level, "red")


class TestLedgerChecks(unittest.TestCase):
    def test_chain_intact(self):
        e1 = {"payload": "a", "hash": hashlib.sha256(b"a").hexdigest()}
        e2 = {"payload": "b",
              "hash": hashlib.sha256((e1["hash"] + "b").encode()).hexdigest()}
        self.assertEqual(ps.hash_chain_verify([e1, e2]).level, "green")

    def test_chain_broken(self):
        e1 = {"payload": "a", "hash": hashlib.sha256(b"a").hexdigest()}
        bad = {"payload": "b", "hash": "0" * 64}
        self.assertEqual(ps.hash_chain_verify([e1, bad]).level, "red")

    def test_merkle_match(self):
        root = hashlib.sha256(b"hello").hexdigest()
        self.assertEqual(ps.merkle_root_verify(["hello"], root).level, "green")

    def test_merkle_mismatch(self):
        self.assertEqual(ps.merkle_root_verify(["hello"], "0" * 64).level, "red")

    def test_merkle_empty_yellow(self):
        self.assertEqual(ps.merkle_root_verify([], "x").level, "yellow")

    def test_merkle_odd_leaves(self):
        leaves = ["a", "b", "c"]
        # 三叶：c 上卷补位后可重算根，只验证不崩且返回级别
        r = ps.merkle_root_verify(leaves, "0" * 64)
        self.assertEqual(r.level, "red")


class TestReportAndArchive(unittest.TestCase):
    def _report(self):
        return ps.PatrolReport([
            ps.CheckResult("service", "ok", "green"),
            ps.CheckResult("resource", "disk", "orange"),
            ps.CheckResult("ledger", "chain", "red"),
        ])

    def test_overall_and_blockers(self):
        rep = self._report()
        self.assertEqual(rep.overall, "red")
        self.assertEqual(len(rep.blockers), 2)

    def test_json_roundtrip(self):
        d = json.loads(self._report().to_json())
        self.assertEqual(d["overall"], "red")
        self.assertEqual(d["counts"]["green"], 1)
        self.assertEqual(len(d["blockers"]), 2)

    def test_html_sections(self):
        html = self._report().to_html()
        self.assertIn("巡检报告", html)
        self.assertIn("异常阻塞表", html)
        self.assertIn("patrol-sop", html)

    def test_archive_two_files(self):
        with tempfile.TemporaryDirectory() as td:
            paths = self._report().archive(td)
            self.assertEqual(len(paths), 2)
            for p in paths:
                self.assertTrue(os.path.exists(p))
                self.assertTrue(os.path.basename(p).startswith("PATROL-"))
            with open(paths[0], encoding="utf-8") as fh:
                d = json.load(fh)
            self.assertEqual(d["overall"], "red")


class TestRunChecks(unittest.TestCase):
    def test_unknown_check_red(self):
        rep = ps.run_checks([{"check": "no_such_check"}])
        self.assertEqual(rep.results[0].level, "red")
        self.assertEqual(rep.results[0].domain, "config")

    def test_crashed_check_red(self):
        rep = ps.run_checks([{"check": "port_probe", "args": {"host": 1, "port": "x"}}])
        self.assertEqual(rep.results[0].level, "red")

    def test_valid_check_runs(self):
        port = random.randint(40000, 60000)
        rep = ps.run_checks([{"check": "port_probe",
                              "args": {"host": "127.0.0.1", "port": port,
                                       "timeout": 0.3}}])
        self.assertEqual(rep.results[0].level, "red")  # 端口未开 → 红（非崩溃）

    def test_empty_specs(self):
        rep = ps.run_checks([])
        self.assertEqual(rep.overall, "green")
        self.assertEqual(len(rep.results), 0)


class TestRegistryAndPlaceholder(unittest.TestCase):
    def test_notify_live_raises(self):
        with self.assertRaises(NotImplementedError):
            ps.notify_live("ntfy", [])

    def test_duplicate_register_rejected(self):
        with self.assertRaises(ValueError):
            ps.register_check("http_probe", ps.http_probe)

    def test_register_new_check(self):
        def my_check(**kwargs):
            return ps.CheckResult("custom", "my_check", "green")
        ps.register_check("_test_custom", my_check)
        rep = ps.run_checks([{"check": "_test_custom"}])
        self.assertEqual(rep.results[0].level, "green")


class TestCli(unittest.TestCase):
    def test_main_no_args_help(self):
        self.assertEqual(ps.main([]), 0)

    def test_selftest_entry(self):
        # selftest 走 argparse 分支，等价于直接调 selftest()
        self.assertIsInstance(ps.selftest(), int)


if __name__ == "__main__":
    unittest.main()
