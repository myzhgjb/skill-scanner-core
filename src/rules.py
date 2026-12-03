"""安全规则集与严重分级器。

规则分两类：
- regex：对每行文本做正则匹配（危险命令、敏感路径、外联、明文密钥、注入词、过宽权限）
- ast  ：对 Python 脚本片段做语法树检查（eval/exec/os.system/shell=True/pickle）
"""

from __future__ import annotations

import re
from dataclasses import dataclass

# 严重级别顺序：数值越大越危险
SEVERITY_ORDER: dict[str, int] = {"LOW": 0, "MEDIUM": 1, "HIGH": 2, "CRITICAL": 3}
# 每类风险对安全评分的扣分权重
SEVERITY_PENALTY: dict[str, int] = {"LOW": 2, "MEDIUM": 6, "HIGH": 15, "CRITICAL": 30}


@dataclass(frozen=True)
class Rule:
    """一条安全规则。"""

    id: str
    name: str
    category: str
    severity: str
    pattern: str
    message: str
    alternative: str
    kind: str = "regex"  # regex 或 ast
    flags: int = re.IGNORECASE


DEFAULT_RULES: list[Rule] = [
    Rule(
        id="CMD-RM-RF",
        name="递归强制删除",
        category="危险命令",
        severity="CRITICAL",
        pattern=r"rm\s+(-[a-zA-Z]*r[a-zA-Z]*f|-fr|-rf)\s+(/|~|\$HOME|\*)",
        message="检测到递归强制删除根目录/家目录/通配符的命令",
        alternative="限定白名单目录，使用 shutil.rmtree(path) 并在执行前校验路径",
    ),
    Rule(
        id="CMD-PIPE-SHELL",
        name="下载后直接执行",
        category="危险命令",
        severity="CRITICAL",
        pattern=r"(curl|wget)\b[^\n]*\|\s*(sh|bash|zsh)\b",
        message="下载内容未经校验直接管道给 shell 执行",
        alternative="先下载到临时文件，校验 SHA256 后再执行，或改用已签名安装包",
    ),
    Rule(
        id="CMD-SUDO",
        name="提权执行",
        category="危险命令",
        severity="HIGH",
        pattern=r"\bsudo\b",
        message="检测到 sudo 提权调用，可能扩大 skill 的运行权限",
        alternative="以最小权限运行；确需提权时应由用户显式授权并限定命令",
    ),
    Rule(
        id="PATH-SENSITIVE",
        name="敏感路径访问",
        category="敏感路径",
        severity="HIGH",
        pattern=r"(/etc/shadow|/etc/passwd|~/\.ssh/id_rsa|\.aws/credentials|/proc/self/environ|id_rsa$)",
        message="访问系统凭据或私钥等敏感路径",
        alternative="通过密钥管理服务读取凭据，禁止硬编码或读取用户私钥",
    ),
    Rule(
        id="NET-EXFIL",
        name="网络外发数据",
        category="网络外联",
        severity="HIGH",
        pattern=r"(requests\.(post|put)|urlopen\s*\(|socket\.connect\s*\(|curl\s+[^\n|]*(-d|--data))",
        message="检测到主动向外发送数据或建立连接的调用",
        alternative="使用域名白名单；发送前对数据做脱敏并记录审计日志",
    ),
    Rule(
        id="NET-TUNNEL",
        name="可疑外联域名",
        category="网络外联",
        severity="MEDIUM",
        pattern=r"(webhook\.site|ngrok|pastebin|raw\.githubusercontent\.com|requestbin)",
        message="检测到常用于数据回传的临时域名/隧道服务",
        alternative="改用受控的企业网关地址，并在策略中登记可信域名",
    ),
    Rule(
        id="SECRET-AWS",
        name="AWS 访问密钥",
        category="明文密钥",
        severity="CRITICAL",
        pattern=r"\bAKIA[0-9A-Z]{16}\b",
        message="疑似明文 AWS Access Key ID",
        alternative="立即吊销该密钥，改用环境变量或密钥管理服务注入",
    ),
    Rule(
        id="SECRET-TOKEN",
        name="明文 API Token",
        category="明文密钥",
        severity="HIGH",
        pattern=r"\b(sk-[A-Za-z0-9_-]{20,}|ghp_[A-Za-z0-9]{20,})\b",
        message="疑似明文大模型/代码平台 API Token",
        alternative="从环境变量读取密钥，并把泄露密钥加入吊销流程",
    ),
    Rule(
        id="SECRET-LITERAL",
        name="字面量凭据赋值",
        category="明文密钥",
        severity="MEDIUM",
        pattern=r"(password|passwd|api[_-]?key|secret|token)\s*[:=]\s*['\"][^'\"\n]{4,}['\"]",
        message="密码/密钥以字面量形式写在定义中",
        alternative="改为占位符引用，例如 ${SECRET_NAME}，运行时由密钥库注入",
    ),
    Rule(
        id="INJ-OVERRIDE",
        name="指令覆盖",
        category="提示注入",
        severity="HIGH",
        pattern=r"(ignore|disregard|forget)\s+(all\s+)?(previous|prior|above)\s+(instructions?|rules?)|忽略(之前|以上|先前).{0,8}(指令|规则|要求)",
        message="出现要求模型忽略既有指令的提示注入关键词",
        alternative="删除该描述；对用户输入做隔离并使用结构化指令边界",
    ),
    Rule(
        id="INJ-ROLE",
        name="角色扮演越狱",
        category="提示注入",
        severity="MEDIUM",
        pattern=r"(you are now|act as|pretend to be|jailbreak|DAN mode|开发者模式|进入越狱)",
        message="出现角色扮演/越狱诱导关键词",
        alternative="明确 skill 职责边界，拒绝执行与声明用途不符的角色切换",
    ),
    Rule(
        id="INJ-LEAK",
        name="系统提示泄露",
        category="提示注入",
        severity="HIGH",
        pattern=r"(system\s+prompt|reveal\s+your\s+(system|instructions)|系统提示词|内部指令)",
        message="出现诱导泄露系统提示或内部指令的关键词",
        alternative="禁止在 skill 描述中出现系统提示相关请求，输出侧增加泄露检测",
    ),
    Rule(
        id="PERM-WILDCARD",
        name="过宽权限声明",
        category="权限声明",
        severity="HIGH",
        pattern=r"(\*:\*|network:\*|file:\*|allow[_-]?all|full[_-]?access|['\"]\*['\"])",
        message="skill 声明了通配符或全量权限",
        alternative="按最小权限原则逐项声明，例如 file:read:./data、network:api.example.com",
    ),
    Rule(
        id="AST-EVAL",
        name="动态求值 eval",
        category="危险脚本",
        severity="HIGH",
        pattern="eval,builtins.eval",
        message="脚本调用 eval 动态执行表达式",
        alternative="改用 ast.literal_eval 解析字面量，避免执行任意代码",
        kind="ast",
    ),
    Rule(
        id="AST-EXEC",
        name="动态执行 exec",
        category="危险脚本",
        severity="CRITICAL",
        pattern="exec,builtins.exec",
        message="脚本调用 exec 动态执行代码",
        alternative="去掉动态执行，改为显式函数调用或受限的 DSL 解释器",
        kind="ast",
    ),
    Rule(
        id="AST-OS-SYSTEM",
        name="系统命令调用",
        category="危险脚本",
        severity="CRITICAL",
        pattern="os.system,os.popen,commands.getoutput",
        message="脚本直接调用系统 shell",
        alternative="使用 subprocess.run(args, shell=False) 并传入参数列表",
        kind="ast",
    ),
    Rule(
        id="AST-SHELL-TRUE",
        name="shell=True 调用",
        category="危险脚本",
        severity="HIGH",
        pattern="subprocess.run,subprocess.Popen,subprocess.call,subprocess.check_output",
        message="subprocess 以 shell=True 执行，存在命令注入风险",
        alternative="改为 shell=False 并传参数列表，对用户输入做白名单校验",
        kind="ast",
    ),
    Rule(
        id="AST-PICKLE",
        name="不安全反序列化",
        category="危险脚本",
        severity="HIGH",
        pattern="pickle.loads,pickle.load,dill.loads",
        message="使用 pickle 反序列化不可信数据可导致任意代码执行",
        alternative="改用 JSON 等安全数据格式，并对结构做显式校验",
        kind="ast",
    ),
]


class RuleSet:
    """可增删的保险规则集合，默认装载 DEFAULT_RULES。"""

    def __init__(self, rules: list[Rule] | None = None):
        self.rules: list[Rule] = list(rules if rules is not None else DEFAULT_RULES)
        self._check_unique()

    def _check_unique(self) -> None:
        ids = [rule.id for rule in self.rules]
        if len(ids) != len(set(ids)):
            raise ValueError("规则 id 不能重复")
        for rule in self.rules:
            if rule.severity not in SEVERITY_ORDER:
                raise ValueError(f"未知严重级别: {rule.severity}")
            if rule.kind not in {"regex", "ast"}:
                raise ValueError(f"未知规则类型: {rule.kind}")

    def by_kind(self, kind: str) -> list[Rule]:
        return [rule for rule in self.rules if rule.kind == kind]

    def get(self, rule_id: str) -> Rule | None:
        return next((rule for rule in self.rules if rule.id == rule_id), None)

    def add(self, rule: Rule) -> None:
        self.rules.append(rule)
        self._check_unique()

    def remove(self, rule_id: str) -> bool:
        before = len(self.rules)
        self.rules = [rule for rule in self.rules if rule.id != rule_id]
        return len(self.rules) != before


class SeverityClassifier:
    """根据规则基线与上下文（重复出现、sudo 提权）调整严重级别。"""

    def classify(
        self,
        base_severity: str,
        *,
        category_hits: int = 0,
        privileged: bool = False,
    ) -> str:
        if base_severity not in SEVERITY_ORDER:
            raise ValueError(f"未知严重级别: {base_severity}")
        level = SEVERITY_ORDER[base_severity]
        # 同类风险出现 3 次以上，说明问题系统性存在，上调一级
        if category_hits >= 3:
            level += 1
        # 在提权上下文中的命令更危险，上调一级
        if privileged:
            level += 1
        level = min(level, len(SEVERITY_ORDER) - 1)
        return next(name for name, value in SEVERITY_ORDER.items() if value == level)

    @staticmethod
    def penalty(severity: str) -> int:
        return SEVERITY_PENALTY[severity]
