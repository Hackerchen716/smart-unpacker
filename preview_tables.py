"""
SmartUnpacker - 表格样式预览脚本（独立可运行）
直接运行: python3 preview_tables.py
依赖: pip install rich
"""

from rich.console import Console
from rich.table import Table
from rich.panel import Panel
from rich import box

console = Console()

# ─────────────────────────────────────────────
# Mock 数据（模拟真实运行时的数据结构）
# ─────────────────────────────────────────────

class MockDetection:
    file_format   = "ELF64"
    is_packed     = True
    packer        = "UPX"
    confidence    = 0.97
    ep_section    = None
    entropy_score = 7.9040
    all_candidates = {"UPX": 0.97}
    section_info  = [
        {"name": "UPX0",  "vaddr": 0x400000, "vsize": 131072, "entropy": 0.0000,
         "label": "未初始化", "write": False, "exec": True,  "is_readable": True},
        {"name": "UPX1",  "vaddr": 0x420000, "vsize": 56680,  "entropy": 7.9040,
         "label": "高熵压缩数据", "write": False, "exec": True,  "is_readable": True},
        {"name": ".note", "vaddr": 0x434000, "vsize": 36,     "entropy": 3.2100,
         "label": "",     "write": False, "exec": False, "is_readable": True},
    ]

class MockValidation:
    score = 85
    details = {
        "format":   "ELF64 (✅)",
        "size":     "56,680 → 138,216 bytes (✅ 增大)",
        "entropy":  "7.9040 → 5.7941 (✅ 下降)",
        "imports":  "⚠️ 无法解析导入表",
        "redetect": "✅ 未再检测到 UPX",
    }

det = MockDetection()
val = MockValidation()

def classify_entropy(e: float) -> str:
    if e < 1.0:   return "空/零填充"
    if e < 5.0:   return "正常文本/代码"
    if e < 6.5:   return "中等熵（轻度压缩）"
    if e < 7.0:   return "高熵（压缩/加密）"
    return "极高熵（加密/随机）"


# ─────────────────────────────────────────────
# 1. 检测结果表格
# ─────────────────────────────────────────────

def print_detection_result():
    table = Table(
        box=box.SQUARE,
        show_header=True,
        header_style="bold magenta",
        show_lines=False,
        padding=(0, 1),
    )
    table.add_column("检测项",  style="cyan",   width=16, no_wrap=True)
    table.add_column("结果",    style="white",  min_width=28)
    table.add_column("置信度",  style="yellow", justify="right", width=8)

    table.add_row("文件格式", det.file_format, "")
    table.add_row("是否加壳", "✅ 是" if det.is_packed else "❌ 否", "")

    if det.packer:
        table.add_row(
            "检测到的壳",
            f"[bold green]{det.packer}[/bold green]",
            f"{det.confidence:.1%}",
        )

    if det.ep_section:
        table.add_row("入口点节", det.ep_section, "")

    ent_label = classify_entropy(det.entropy_score)
    table.add_row("平均节熵值", f"{det.entropy_score:.4f} ({ent_label})", "")

    if len(det.all_candidates) > 1:
        candidates_str = ", ".join(
            f"{p}({c:.0%})" for p, c in list(det.all_candidates.items())[:5]
        )
        table.add_row("所有候选", candidates_str, "")

    console.print(table)


# ─────────────────────────────────────────────
# 2. 节分析表格
# ─────────────────────────────────────────────

def print_section_analysis():
    if not det.section_info:
        return

    table = Table(
        title="节分析",
        box=box.SQUARE,
        show_header=True,
        header_style="bold blue",
        show_lines=False,
        padding=(0, 1),
    )
    table.add_column("节名",     style="cyan")
    table.add_column("虚拟地址", style="dim")
    table.add_column("大小",     justify="right")
    table.add_column("熵值",     justify="right")
    table.add_column("特征",     style="yellow")
    table.add_column("权限")

    for s in det.section_info:
        ent   = s["entropy"]
        color = "red" if ent >= 7.0 else ("yellow" if ent >= 6.5 else "green")
        perms = (
            ("R" if s.get("is_readable", True) else "-") +
            ("W" if s.get("write")            else "-") +
            ("X" if s.get("exec")             else "-")
        )
        table.add_row(
            s["name"] or "(空)",
            f"0x{s['vaddr']:08x}",
            f"{s['vsize']:,}",
            f"[{color}]{ent:.4f}[/{color}]",
            s.get("label", ""),
            perms,
        )

    console.print(table)


# ─────────────────────────────────────────────
# 3. 验证结果表格
# ─────────────────────────────────────────────

def print_validation_result():
    table = Table(
        title="脱壳验证",
        box=box.SQUARE,
        show_header=True,
        header_style="bold green",
        show_lines=False,
        padding=(0, 1),
    )
    table.add_column("验证项", style="cyan",  width=12, no_wrap=True)
    table.add_column("详情",   style="white", min_width=40)

    for key, detail in val.details.items():
        table.add_row(key, detail)

    score_color = "green" if val.score >= 70 else ("yellow" if val.score >= 50 else "red")
    table.add_row("综合评分", f"[{score_color}]{val.score:.0f}/100[/{score_color}]")

    console.print(table)


# ─────────────────────────────────────────────
# 主流程（模拟完整输出）
# ─────────────────────────────────────────────

if __name__ == "__main__":
    console.print(f"\n目标文件: [bold]target_upx.elf[/bold]")
    console.print(f"文件大小: [dim]56,680 bytes (55.4 KB)[/dim]\n")

    console.print("[ [bold cyan]检测[/bold cyan] ] 正在分析壳特征...")
    print_detection_result()

    console.print("\n[ [bold cyan]脱壳[/bold cyan] ] 使用 UPX 脱壳器...")
    console.print("✅ 脱壳成功！")
    console.print("输出文件: [green]target_upx_unpacked.elf[/green]")

    console.print("\n[ [bold cyan]验证[/bold cyan] ] 验证脱壳结果...")
    print_validation_result()

    console.print()
    console.print(Panel(
        "🎉 脱壳成功！\n输出: target_upx_unpacked.elf\n验证评分: 85/100",
        title="结果", border_style="green"
    ))
    console.print("\n[dim]耗时: 0.07s[/dim]\n")

    console.print("\n[bold]── 节分析（-v 模式）──[/bold]")
    print_section_analysis()
