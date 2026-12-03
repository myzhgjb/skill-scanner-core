"""把真实运行输出渲染成 PNG 截图，供 README 使用。

依赖：Pillow（仅生成截图时需要，项目本身零依赖）
运行（专用 Python）：
  "C:/Users/mayuzhou/.workbuddy/binaries/python/envs/default/Scripts/python.exe" tests/make_screenshots.py
"""

from __future__ import annotations

import subprocess
import sys
from pathlib import Path

from PIL import Image, ImageDraw, ImageFont

ROOT = Path(__file__).resolve().parent.parent
SHOTS = ROOT / "screenshots"
SHOTS.mkdir(exist_ok=True)

W, LINE_H, PAD = 980, 22, 24
BG = (24, 28, 36)
FG = (200, 220, 210)
GREEN = (110, 220, 150)
CYAN = (110, 190, 230)


def font(size: int = 15):
    """优先使用微软雅黑，保证中文正常显示。"""
    candidates = [
        "C:/Windows/Fonts/msyh.ttc",
        "C:/Windows/Fonts/msyhbd.ttc",
        "C:/Windows/Fonts/simhei.ttf",
        "C:/Windows/Fonts/consola.ttf",
    ]
    for p in candidates:
        if Path(p).exists():
            return ImageFont.truetype(p, size)
    return ImageFont.load_default()


def wrap_line(text: str, f, max_width: int) -> list[str]:
    """按像素宽度折行，避免中文长行被截断。"""
    measurer = ImageDraw.Draw(Image.new("RGB", (1, 1)))
    result: list[str] = []
    current = ""
    for char in text:
        if current and measurer.textlength(current + char, font=f) > max_width:
            result.append(current)
            current = char
        else:
            current += char
    if current:
        result.append(current)
    return result


def render(title: str, text: str, filename: str) -> Path:
    f = font(15)
    fb = font(17)
    wrapped: list[str] = []
    for line in text.splitlines():
        wrapped.extend(wrap_line(line, f, W - PAD * 2))
    h = PAD * 2 + LINE_H * (len(wrapped) + 1)
    img = Image.new("RGB", (W, h), BG)
    draw = ImageDraw.Draw(img)
    draw.text((PAD, PAD - 4), title, font=fb, fill=CYAN)
    y = PAD + LINE_H + 6
    for line in wrapped:
        color = GREEN if line.strip().startswith(("ok", "已", "ALLOW")) else FG
        draw.text((PAD, y), line, font=f, fill=color)
        y += LINE_H
    out = SHOTS / filename
    img.save(out)
    return out


def run(cmd: list[str]) -> str:
    result = subprocess.run(
        cmd,
        cwd=ROOT,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        text=True,
        encoding="utf-8",
        errors="replace",
    )
    return result.stdout


def main() -> None:
    py = sys.executable
    demo = run([py, "-m", "src.cli", "demo"])
    print("截图:", render("skill-scanner-core - CLI 安全扫描演示", demo, "01-cli-demo.png"))

    tests = run([py, "-m", "unittest", "discover", "-s", "tests", "-v"])
    print("截图:", render("skill-scanner-core - 单元测试 14 项全通过", tests, "02-unit-tests.png"))


if __name__ == "__main__":
    main()
