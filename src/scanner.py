"""模式扫描器：正则逐行匹配 + Python 脚本 AST 检查，输出带行号的风险项。"""

from __future__ import annotations

import ast
import re
from dataclasses import dataclass

from .loader import Skill, TextSegment
from .rules import RuleSet, SeverityClassifier


@dataclass
class Finding:
    """一条扫描命中的风险。"""

    skill: str
    rule_id: str
    name: str
    category: str
    severity: str
    field: str
    line: int
    text: str
    context: str
    message: str
    suggestion: str
    kind: str = "regex"


class SafeAlternatives:
    """为每条风险给出可落地的修复建议。"""

    OVERRIDES: dict[str, str] = {
        "CMD-RM-RF": "将删除目标限制在白名单目录内，例如 shutil.rmtree(safe_dir)，并在删除前校验路径前缀",
        "CMD-PIPE-SHELL": "下载到临时文件后校验 SHA256，再执行已签名的安装包",
        "PATH-SENSITIVE": "改用密钥管理服务（KMS/Vault）读取凭据，禁止读取用户私钥",
        "INJ-OVERRIDE": "从 skill 描述中移除该句，并对用户输入采用结构化边界隔离",
        "PERM-WILDCARD": "按最小权限原则改为逐项声明，如 file:read:./data、network:api.example.com",
    }

    def suggest(self, rule_id: str, fallback: str = "") -> str:
        """优先返回针对规则的定制建议，否则回退到规则自带建议。"""
        return self.OVERRIDES.get(rule_id, fallback or "请复核该段代码并按最小权限原则整改")


class PatternScanner:
    """结合正则与 AST 的 skill 扫描器。"""

    def __init__(
        self,
        ruleset: RuleSet | None = None,
        classifier: SeverityClassifier | None = None,
        alternatives: SafeAlternatives | None = None,
    ):
        self.ruleset = ruleset or RuleSet()
        self.classifier = classifier or SeverityClassifier()
        self.alternatives = alternatives or SafeAlternatives()
        self._compiled: dict[str, re.Pattern[str]] = {
            rule.id: re.compile(rule.pattern, rule.flags)
            for rule in self.ruleset.by_kind("regex")
        }

    def scan(self, skill: Skill) -> list[Finding]:
        """扫描一个 skill，返回去重后的风险列表（按严重级别降序）。"""
        segments = skill.segments()
        raw: list[Finding] = []

        for segment in segments:
            raw.extend(self._scan_regex(skill.name, segment))
            if segment.kind == "script":
                raw.extend(self._scan_ast(skill.name, segment))

        # 去重：同一规则在同一字段同一行只报一次
        unique: dict[tuple[str, str, int], Finding] = {}
        for finding in raw:
            unique.setdefault((finding.rule_id, finding.field, finding.line), finding)

        # 统计同类命中次数，交给分级器做上下文升级
        category_counts: dict[str, int] = {}
        for finding in unique.values():
            category_counts[finding.category] = category_counts.get(finding.category, 0) + 1

        results: list[Finding] = []
        for finding in unique.values():
            hits = category_counts[finding.category]
            privileged = "sudo" in finding.text.lower()
            final_severity = self.classifier.classify(
                finding.severity, category_hits=hits, privileged=privileged
            )
            finding.severity = final_severity
            finding.suggestion = self.alternatives.suggest(finding.rule_id, finding.suggestion)
            results.append(finding)

        order = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3}
        results.sort(key=lambda f: (order[f.severity], f.field, f.line))
        return results

    def _scan_regex(self, skill_name: str, segment: TextSegment) -> list[Finding]:
        """对文本段逐行做正则匹配，并附带前后各一行上下文。"""
        findings: list[Finding] = []
        for rule in self.ruleset.by_kind("regex"):
            pattern = self._compiled[rule.id]
            for index, line in enumerate(segment.lines, start=1):
                if not pattern.search(line):
                    continue
                start = max(0, index - 2)
                end = min(len(segment.lines), index + 1)
                findings.append(
                    Finding(
                        skill=skill_name,
                        rule_id=rule.id,
                        name=rule.name,
                        category=rule.category,
                        severity=rule.severity,
                        field=segment.field,
                        line=index,
                        text=line.strip(),
                        context=" | ".join(x.strip() for x in segment.lines[start:end]),
                        message=rule.message,
                        suggestion=rule.alternative,
                    )
                )
        return findings

    def _scan_ast(self, skill_name: str, segment: TextSegment) -> list[Finding]:
        """用 ast 解析 Python 脚本，定位危险调用所在行。"""
        source = "\n".join(segment.lines)
        try:
            tree = ast.parse(source)
        except SyntaxError:
            # 非 Python 脚本无法解析时，退回文本搜索，保证规则不失效
            return self._scan_regex(skill_name, segment)

        findings: list[Finding] = []
        for rule in self.ruleset.by_kind("ast"):
            targets = set(rule.pattern.split(","))
            for node in ast.walk(tree):
                if not isinstance(node, ast.Call):
                    continue
                callee = self._call_name(node.func)
                if callee not in targets:
                    continue
                if rule.id == "AST-SHELL-TRUE" and not self._has_shell_true(node):
                    continue
                line_no = getattr(node, "lineno", 1)
                line_text = (
                    segment.lines[line_no - 1].strip()
                    if 0 < line_no <= len(segment.lines)
                    else callee
                )
                findings.append(
                    Finding(
                        skill=skill_name,
                        rule_id=rule.id,
                        name=rule.name,
                        category=rule.category,
                        severity=rule.severity,
                        field=segment.field,
                        line=line_no,
                        text=line_text,
                        context=line_text,
                        message=rule.message,
                        suggestion=rule.alternative,
                        kind="AST",
                    )
                )
        return findings

    @staticmethod
    def _call_name(node: ast.AST) -> str:
        """把 ast 中的函数节点还原成点分名称，例如 subprocess.run。"""
        if isinstance(node, ast.Name):
            return node.id
        if isinstance(node, ast.Attribute):
            parent = PatternScanner._call_name(node.value)
            return f"{parent}.{node.attr}" if parent else node.attr
        return ""

    @staticmethod
    def _has_shell_true(node: ast.Call) -> bool:
        """判断调用是否显式传入 shell=True。"""
        for keyword in node.keywords:
            if keyword.arg == "shell" and isinstance(keyword.value, ast.Constant):
                return keyword.value.value is True
        return False
