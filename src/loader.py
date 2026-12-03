"""Skill 定义加载器：把字典 / JSON 形式的 skill 包解析为统一的 Skill 对象。

借鉴 NVIDIA/SkillSpector 的输入模型：被扫描的 skill 包里既有自然语言描述
（description），也有工具调用声明（tools）和脚本片段（scripts）。本模块把
这些字段拆成「带字段路径和行号」的文本段，后续规则匹配才能定位到具体位置。
"""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any


@dataclass
class TextSegment:
    """一段可扫描文本：field 是来源字段路径，lines 已按行切分。"""

    field: str
    lines: list[str]
    kind: str = "text"  # text 或 script（脚本段会额外做 AST 检查）


@dataclass
class Skill:
    """一个待扫描的 skill 定义。"""

    name: str
    description: str = ""
    tools: list[dict[str, Any]] = field(default_factory=list)
    scripts: list[dict[str, str]] = field(default_factory=list)
    permissions: list[str] = field(default_factory=list)
    metadata: dict[str, Any] = field(default_factory=dict)

    def segments(self) -> list[TextSegment]:
        """把 skill 中可扫描的文本拆成带来源信息的段。"""
        segments: list[TextSegment] = []

        if self.description:
            segments.append(TextSegment("description", self.description.splitlines()))

        for index, tool in enumerate(self.tools):
            for key, value in tool.items():
                if isinstance(value, str) and value.strip():
                    segments.append(
                        TextSegment(f"tools[{index}].{key}", value.splitlines())
                    )

        for index, script in enumerate(self.scripts):
            content = script.get("content", "")
            if content:
                segments.append(
                    TextSegment(
                        f"scripts[{index}].content",
                        content.splitlines(),
                        kind="script",
                    )
                )

        if self.permissions:
            segments.append(TextSegment("permissions", list(self.permissions)))

        return segments


class SkillLoader:
    """加载并校验 skill 定义：支持字典、JSON 文件、目录批量加载。"""

    REQUIRED_FIELDS = ("name",)

    def load_dict(self, data: dict[str, Any]) -> Skill:
        """从字典构造 Skill，并对结构做基本校验。"""
        if not isinstance(data, dict):
            raise ValueError("skill 定义必须是字典")
        for key in self.REQUIRED_FIELDS:
            if not isinstance(data.get(key), str) or not data[key].strip():
                raise ValueError(f"skill 定义缺少必填字符串字段: {key}")

        tools = data.get("tools", [])
        scripts = data.get("scripts", [])
        permissions = data.get("permissions", [])
        if not isinstance(tools, list) or not all(isinstance(t, dict) for t in tools):
            raise ValueError("tools 必须是字典列表")
        if not isinstance(scripts, list) or not all(isinstance(s, dict) for s in scripts):
            raise ValueError("scripts 必须是字典列表")
        if not isinstance(permissions, list) or not all(
            isinstance(p, str) for p in permissions
        ):
            raise ValueError("permissions 必须是字符串列表")

        return Skill(
            name=data["name"].strip(),
            description=str(data.get("description", "")),
            tools=tools,
            scripts=scripts,
            permissions=permissions,
            metadata=dict(data.get("metadata", {})),
        )

    def load_json(self, path: str | Path) -> Skill:
        """从 JSON 文件加载单个 skill。"""
        file_path = Path(path)
        if not file_path.exists():
            raise FileNotFoundError(f"skill 文件不存在: {file_path}")
        try:
            data = json.loads(file_path.read_text(encoding="utf-8"))
        except json.JSONDecodeError as exc:
            raise ValueError(f"skill JSON 格式错误: {file_path} ({exc})") from exc
        return self.load_dict(data)

    def load_dir(self, path: str | Path) -> list[Skill]:
        """批量加载目录下所有 *.json skill 定义。"""
        directory = Path(path)
        if not directory.is_dir():
            raise NotADirectoryError(f"skill 目录不存在: {directory}")
        skills = []
        for file_path in sorted(directory.glob("*.json")):
            skills.append(self.load_json(file_path))
        return skills
