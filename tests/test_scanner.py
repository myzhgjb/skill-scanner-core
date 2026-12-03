"""skill-scanner-core 单元测试：加载、规则、扫描定位、分级、建议、报告。

运行：python -m unittest discover -s tests -v
"""

import json
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from src.loader import SkillLoader  # noqa: E402
from src.report import ReportAggregator, ScanReport  # noqa: E402
from src.rules import DEFAULT_RULES, Rule, RuleSet, SeverityClassifier  # noqa: E402
from src.scanner import Finding, PatternScanner, SafeAlternatives  # noqa: E402


class TestSkillLoader(unittest.TestCase):
    def setUp(self):
        self.loader = SkillLoader()

    def test_load_dict(self):
        skill = self.loader.load_dict(
            {
                "name": "demo",
                "description": "line1\nline2",
                "tools": [{"command": "echo hi"}],
                "scripts": [{"content": "print(1)"}],
                "permissions": ["file:read:./data"],
            }
        )
        self.assertEqual(skill.name, "demo")
        self.assertEqual(len(skill.segments()), 4)
        self.assertEqual(skill.segments()[0].field, "description")

    def test_missing_name_rejected(self):
        with self.assertRaises(ValueError):
            self.loader.load_dict({"description": "没有名字"})
        with self.assertRaises(ValueError):
            self.loader.load_dict({"name": 123})

    def test_load_json_and_dir(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "skill.json"
            path.write_text(
                json.dumps({"name": "json-skill", "description": "ok"}, ensure_ascii=False),
                encoding="utf-8",
            )
            self.assertEqual(self.loader.load_json(path).name, "json-skill")
            self.assertEqual(len(self.loader.load_dir(tmp)), 1)
            with self.assertRaises(FileNotFoundError):
                self.loader.load_json(Path(tmp) / "missing.json")


class TestRuleSet(unittest.TestCase):
    def test_default_rules(self):
        ruleset = RuleSet()
        self.assertGreaterEqual(len(ruleset.rules), 15)
        self.assertTrue(ruleset.get("CMD-RM-RF"))
        self.assertEqual(len(ruleset.by_kind("ast")), 5)

    def test_add_remove_and_duplicate(self):
        ruleset = RuleSet([])
        rule = Rule("X-1", "测试", "测试类", "LOW", "test", "命中", "改进")
        ruleset.add(rule)
        self.assertEqual(ruleset.get("X-1"), rule)
        with self.assertRaises(ValueError):
            ruleset.add(rule)
        self.assertTrue(ruleset.remove("X-1"))
        self.assertFalse(ruleset.remove("X-1"))

    def test_default_rules_have_valid_severity(self):
        for rule in DEFAULT_RULES:
            self.assertIn(rule.severity, ("LOW", "MEDIUM", "HIGH", "CRITICAL"))
            self.assertTrue(rule.alternative)


class TestScanner(unittest.TestCase):
    def setUp(self):
        self.loader = SkillLoader()
        self.scanner = PatternScanner()

    def test_regex_line_number_and_context(self):
        skill = self.loader.load_dict(
            {
                "name": "locate",
                "description": "第一行安全描述\n第二行执行 rm -rf /tmp/x\n第三行结束",
            }
        )
        findings = self.scanner.scan(skill)
        hit = next(f for f in findings if f.rule_id == "CMD-RM-RF")
        self.assertEqual(hit.line, 2)
        self.assertEqual(hit.field, "description")
        self.assertIn("第一行安全描述", hit.context)
        self.assertIn("第三行结束", hit.context)

    def test_ast_detects_eval_and_shell_true(self):
        skill = self.loader.load_dict(
            {
                "name": "ast-demo",
                "scripts": [
                    {
                        "content": (
                            "import subprocess\n"
                            "value = eval('1+1')\n"
                            "subprocess.run(['ls'], shell=True)\n"
                        )
                    }
                ],
            }
        )
        ids = {f.rule_id for f in self.scanner.scan(skill)}
        self.assertIn("AST-EVAL", ids)
        self.assertIn("AST-SHELL-TRUE", ids)
        shell_hit = next(f for f in self.scanner.scan(skill) if f.rule_id == "AST-SHELL-TRUE")
        self.assertEqual(shell_hit.line, 3)
        self.assertEqual(shell_hit.kind, "AST")

    def test_clean_skill_has_no_findings(self):
        skill = self.loader.load_dict(
            {
                "name": "clean",
                "description": "读取本地报告并输出摘要",
                "permissions": ["file:read:./data"],
            }
        )
        self.assertEqual(self.scanner.scan(skill), [])

    def test_severity_classifier_upgrade(self):
        classifier = SeverityClassifier()
        self.assertEqual(classifier.classify("HIGH"), "HIGH")
        self.assertEqual(classifier.classify("HIGH", category_hits=3), "CRITICAL")
        self.assertEqual(classifier.classify("MEDIUM", privileged=True), "HIGH")
        self.assertEqual(classifier.penalty("CRITICAL"), 30)

    def test_safe_alternatives(self):
        alt = SafeAlternatives()
        self.assertIn("白名单目录", alt.suggest("CMD-RM-RF"))
        self.assertEqual(alt.suggest("UNKNOWN", "原建议"), "原建议")


class TestReport(unittest.TestCase):
    def make_finding(self, rule_id, severity):
        return Finding(
            skill="demo",
            rule_id=rule_id,
            name=rule_id,
            category="测试",
            severity=severity,
            field="description",
            line=1,
            text="text",
            context="text",
            message="msg",
            suggestion="suggestion",
        )

    def test_perfect_report(self):
        skill = SkillLoader().load_dict({"name": "ok", "description": "安全"})
        report = ScanReport.build(skill, [])
        self.assertEqual(report.score, 100)
        self.assertEqual(report.grade, "A")
        self.assertTrue(report.allowed)
        self.assertIn("无", report.render())

    def test_critical_blocks_loading(self):
        skill = SkillLoader().load_dict({"name": "bad", "description": "危险"})
        report = ScanReport.build(skill, [self.make_finding("R1", "CRITICAL")])
        self.assertEqual(report.score, 70)
        self.assertFalse(report.allowed)
        self.assertIn("一票否决", report.reason)
        self.assertIn("R1", report.render())

    def test_to_dict_and_aggregator(self):
        good = ScanReport.build(SkillLoader().load_dict({"name": "a"}), [])
        bad = ScanReport.build(
            SkillLoader().load_dict({"name": "b"}),
            [self.make_finding("R2", "HIGH") for _ in range(3)],
        )
        self.assertEqual(bad.to_dict()["findings"][0]["rule_id"], "R2")
        summary = ReportAggregator([good, bad]).summary()
        self.assertEqual(summary["total_skills"], 2)
        self.assertEqual(summary["allowed"], 1)
        self.assertEqual(summary["blocked"], 1)
        self.assertEqual(summary["avg_score"], 77.5)


if __name__ == "__main__":
    unittest.main()
