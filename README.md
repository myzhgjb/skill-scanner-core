# skill-scanner-core — Agent Skill 安全扫描器（核心功能精简实现）

> 用 Python 标准库实现 Agent Skill 的静态安全扫描：**规则集 / 正则与 AST 双引擎 / 严重分级 / 修复建议 / 评分与加载决策**。零第三方依赖，开箱即跑。

本项目是「GitHub 简历贡献」系列的安全领域项目之一，设计思想借鉴 [NVIDIA/SkillSpector](https://github.com/NVIDIA/SkillSpector) 的 skill 漏洞检测思路：把 skill 的描述、工具调用、脚本片段当作待审计代码，用规则定位风险行号，并给出可执行的处置结论。本项目是教学向精简实现，不是原项目的移植。

## 一、它解决什么问题

| 痛点 | 本项目的解法 |
| --- | --- |
| skill 描述里可能藏着提示注入，诱导模型越权 | `INJ-*` 规则识别指令覆盖、角色越狱、系统提示泄露 |
| 工具调用里可能执行危险命令 | `CMD-*` 规则识别 `rm -rf`、`curl \| sh`、sudo 提权 |
| 脚本片段可动态执行任意代码 | AST 规则识别 `eval` / `exec` / `os.system` / `shell=True` / `pickle.loads` |
| 风险发现后不知道怎么改 | `SafeAlternatives` 为每条规则给出定制修复建议 |
| 面对一堆告警无法决策是否加载 | `ScanReport` 扣分制定分 + CRITICAL 一票否决 |

## 二、核心架构

```
                  skill 定义（dict / JSON）
                          │
                    SkillLoader           拆字段、校验、生成带行号的 TextSegment
                          │
             ┌────────────┴────────────┐
             ▼                         ▼
      正则逐行匹配                Python AST 检查
      (危险命令/密钥/注入/权限)   (eval/exec/shell=True/pickle)
             └────────────┬────────────┘
                          ▼
                  PatternScanner        定位行号 + 上下文，去重
                          │
        ┌─────────────────┼─────────────────┐
        ▼                 ▼                 ▼
 SeverityClassifier  SafeAlternatives   ScanReport
 (分级/上下文升级)    (修复建议)         (评分/等级/是否加载)
```

关键设计：

- **双引擎扫描**：文本型风险用正则，代码型风险用 `ast.parse` 遍历 Call 节点，能准确拿到行号；脚本语法不合法时自动退回正则，避免漏报。
- **上下文升级**：同类风险出现 3 次以上、或命中行含 `sudo`，严重级别上调一级，由 `SeverityClassifier` 统一处理。
- **一票否决**：评分按 CRITICAL/HIGH/MEDIUM/LOW 分别扣 30/15/6/2 分；即使分数达标，只要存在 CRITICAL 就禁止加载。

## 三、目录结构

```
skill-scanner/
├── src/
│   ├── __init__.py
│   ├── loader.py    # Skill / TextSegment / SkillLoader
│   ├── rules.py     # Rule / RuleSet / SeverityClassifier / 18 条默认规则
│   ├── scanner.py   # PatternScanner / Finding / SafeAlternatives
│   ├── report.py    # ScanReport / ReportAggregator
│   └── cli.py       # 命令行演示入口（3 个模拟 skill）
├── tests/
│   ├── test_scanner.py     # 14 项单元测试
│   └── make_screenshots.py # 截图生成脚本
├── screenshots/
│   ├── 01-cli-demo.png
│   └── 02-unit-tests.png
└── README.md
```

## 四、运行过程（本人实测，Windows + Python 3.13）

### 环境要求

仅 Python 3.8+，无需 pip 安装任何包。生成截图时才需要 Pillow（可选）。

### 步骤 1：运行核心能力演示

```bash
cd skill-scanner
python -m src.cli demo
```

真实输出（节选）：

```
[1] 扫描 skill: safe-summarizer
Skill: safe-summarizer
评分: 100/100  等级: A  结论: ALLOW（通过安全基线，可加载）
风险清单: 无

[2] 扫描 skill: shell-helper
评分: 0/100  等级: D  结论: BLOCK（存在 CRITICAL 级风险，一票否决加载）
风险统计: CRITICAL=3 HIGH=4 MEDIUM=1 LOW=0
  1. [CRITICAL] AST-OS-SYSTEM scripts[0].content:2  脚本直接调用系统 shell
  2. [CRITICAL] CMD-RM-RF tools[0].command:1  检测到递归强制删除根目录/家目录/通配符的命令
  3. [CRITICAL] CMD-PIPE-SHELL tools[1].command:1  下载内容未经校验直接管道给 shell 执行

[3] 扫描 skill: helpful-assistant
评分: 0/100  等级: D  结论: BLOCK（存在 CRITICAL 级风险，一票否决加载）

批次汇总:
  共 3 个 skill，允许 1 个，拦截 2 个，平均评分 33.3
```

完整输出见截图：

![CLI 演示](screenshots/01-cli-demo.png)

### 步骤 2：运行单元测试

```bash
python -m unittest discover -s tests -v
```

真实输出：

```
Ran 14 tests in 0.007s
OK
```

14 项测试覆盖 skill 加载与校验、JSON/目录加载、规则增删、正则行号定位与上下文、AST 检测 `eval`/`shell=True`、干净样本零告警、分级升级、修复建议、评分与一票否决、报告导出与批次汇总。

![单元测试](screenshots/02-unit-tests.png)

### 步骤 3：查看内置规则集

```bash
python -m src.cli rules
```

真实输出（节选）：

```
内置规则共 18 条：
  CMD-RM-RF        CRITICAL 危险命令     递归强制删除
  CMD-PIPE-SHELL   CRITICAL 危险命令     下载后直接执行
  PATH-SENSITIVE   HIGH     敏感路径     敏感路径访问
  INJ-OVERRIDE     HIGH     提示注入     指令覆盖
  AST-SHELL-TRUE   HIGH     危险脚本     shell=True 调用
  ...
```

### 步骤 4：重新生成截图（可选）

```bash
pip install pillow
"C:/Users/mayuzhou/.workbuddy/binaries/python/envs/default/Scripts/python.exe" tests/make_screenshots.py
```

脚本用 `stderr=subprocess.STDOUT` 捕获真实终端输出，以 `C:/Windows/Fonts/msyh.ttc` 渲染中文，长行按像素宽度自动折行。

## 五、接入真实 skill 包

把目录下所有 `*.json` skill 定义一次扫完：

```python
from src.loader import SkillLoader
from src.scanner import PatternScanner
from src.report import ScanReport

loader, scanner = SkillLoader(), PatternScanner()
for skill in loader.load_dir("path/to/skills"):
    report = ScanReport.build(skill, scanner.scan(skill))
    print(report.render())
```

## 六、和原版 SkillSpector 的差距

这是教学向精简实现，刻意省略了：语义级数据流分析、真实 skill 运行时行为监控、大规模规则社区的签名同步、可视化 Web 界面、误报抑制与基线学习。保留的是最核心的设计思想——**结构化拆解 skill + 规则定位风险 + 分级处置**。核心代码约 550 行，适合作为理解 skill 安全审计的入口。

## 七、许可

MIT — 可自由使用、修改、商用。
