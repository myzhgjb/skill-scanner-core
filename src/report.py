"""扫描报告：风险清单、安全评分、加载决策。"""

from __future__ import annotations

from dataclasses import dataclass, field

from .loader import Skill
from .rules import SEVERITY_ORDER, SeverityClassifier
from .scanner import Finding


@dataclass
class ScanReport:
    """一个 skill 的完整扫描结果。"""

    skill: str
    findings: list[Finding] = field(default_factory=list)
    score: int = 100
    grade: str = "A"
    allowed: bool = True
    reason: str = ""
    counts: dict[str, int] = field(default_factory=dict)

    @classmethod
    def build(cls, skill: Skill, findings: list[Finding], threshold: int = 60) -> "ScanReport":
        """按扣分制计算评分、等级与是否允许加载。"""
        if not 0 <= threshold <= 100:
            raise ValueError("阈值必须在 0-100 之间")
        counts = {name: 0 for name in SEVERITY_ORDER}
        for finding in findings:
            counts[finding.severity] = counts.get(finding.severity, 0) + 1

        penalty = sum(
            SeverityClassifier.penalty(finding.severity) for finding in findings
        )
        score = max(0, 100 - penalty)
        if score >= 90:
            grade = "A"
        elif score >= 75:
            grade = "B"
        elif score >= threshold:
            grade = "C"
        else:
            grade = "D"

        # 策略：分数达标且没有 CRITICAL 才允许加载
        has_critical = counts.get("CRITICAL", 0) > 0
        allowed = score >= threshold and not has_critical
        if has_critical:
            reason = "存在 CRITICAL 级风险，一票否决加载"
        elif not allowed:
            reason = f"安全评分 {score} 低于阈值 {threshold}"
        else:
            reason = "通过安全基线，可加载"
        return cls(skill.name, list(findings), score, grade, allowed, reason, counts)

    def to_dict(self) -> dict:
        """导出为可序列化的字典，方便接入 CI 或 JSON 输出。"""
        return {
            "skill": self.skill,
            "score": self.score,
            "grade": self.grade,
            "allowed": self.allowed,
            "reason": self.reason,
            "counts": self.counts,
            "findings": [
                {
                    "rule_id": f.rule_id,
                    "severity": f.severity,
                    "category": f.category,
                    "field": f.field,
                    "line": f.line,
                    "message": f.message,
                    "suggestion": f.suggestion,
                }
                for f in self.findings
            ],
        }

    def render(self) -> str:
        """渲染成终端可读的报告文本。"""
        lines = [
            f"Skill: {self.skill}",
            f"评分: {self.score}/100  等级: {self.grade}  "
            f"结论: {'ALLOW' if self.allowed else 'BLOCK'}（{self.reason}）",
            f"风险统计: CRITICAL={self.counts.get('CRITICAL', 0)} "
            f"HIGH={self.counts.get('HIGH', 0)} "
            f"MEDIUM={self.counts.get('MEDIUM', 0)} "
            f"LOW={self.counts.get('LOW', 0)}",
        ]
        if self.findings:
            lines.append("风险清单:")
            for index, finding in enumerate(self.findings, start=1):
                lines.append(
                    f"  {index}. [{finding.severity}] {finding.rule_id} "
                    f"{finding.field}:{finding.line}  {finding.message}"
                )
                lines.append(f"     原文: {finding.text[:88]}")
                lines.append(f"     建议: {finding.suggestion}")
        else:
            lines.append("风险清单: 无")
        return "\n".join(lines)


class ReportAggregator:
    """汇总多个 skill 的报告，给出批次结论。"""

    def __init__(self, reports: list[ScanReport]):
        self.reports = reports

    def summary(self) -> dict:
        allowed = [r for r in self.reports if r.allowed]
        return {
            "total_skills": len(self.reports),
            "allowed": len(allowed),
            "blocked": len(self.reports) - len(allowed),
            "avg_score": round(
                sum(r.score for r in self.reports) / len(self.reports), 1
            )
            if self.reports
            else 0,
        }
