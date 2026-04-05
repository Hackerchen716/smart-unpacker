#!/usr/bin/env python3
"""
SmartUnpacker - 智能自动化脱壳工具
Author: hackerchen716
"""
import argparse
import json
import os
import sys
import time
from pathlib import Path
from typing import Optional

from rich.console import Console
from rich.panel import Panel
from rich.table import Table
from rich.progress import Progress, SpinnerColumn, TextColumn
from rich import box

# 将项目根目录加入 sys.path
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from utils.logger import setup_logger, get_logger
from utils.entropy import calculate_entropy, classify_entropy
from utils.pe_utils import identify_format, get_pe_info
from core.detector import Detector, DetectionResult
from core.dispatcher import Dispatcher
from core.validator import validate, ValidationResult

console = Console()
log = None  # 延迟初始化

BANNER = r"""
[bold cyan]
  ____                       _   _   _                        _
 / ___| _ __ ___   __ _ _ __| |_| | | |_ __  _ __   __ _  ___| | _____ _ __
 \___ \| '_ ` _ \ / _` | '__| __| | | | '_ \| '_ \ / _` |/ __| |/ / _ \ '__|
  ___) | | | | | | (_| | |  | |_| |_| | | | | |_) | (_| | (__|   <  __/ |
 |____/|_| |_| |_|\__,_|_|   \__|\___/|_| |_| .__/ \__,_|\___|_|\_\___|_|
                                              |_|
[/bold cyan][dim]  智能自动化脱壳工具 v1.0  |  by hackerchen716[/dim]
"""

VERSION = "1.0.0"


def print_banner():
    console.print(BANNER)


def print_detection_result(det: DetectionResult):
    """打印检测结果"""
    table = Table(box=box.SQUARE, show_header=True, header_style="bold magenta",
                  show_lines=False, padding=(0, 1))
    table.add_column("检测项", style="cyan", width=16, no_wrap=True)
    table.add_column("结果", style="white", min_width=28)
    table.add_column("置信度", style="yellow", justify="right", width=8)

    table.add_row("文件格式", det.file_format, "")
    table.add_row("是否加壳", "✅ 是" if det.is_packed else "❌ 否", "")

    if det.packer:
        table.add_row("检测到的壳", f"[bold green]{det.packer}[/bold green]",
                      f"{det.confidence:.1%}")

    if det.ep_section:
        table.add_row("入口点节", det.ep_section, "")

    ent_label = classify_entropy(det.entropy_score)
    table.add_row("平均节熵值",
                  f"{det.entropy_score:.4f} ({ent_label})", "")

    # 候选壳列表
    if len(det.all_candidates) > 1:
        candidates_str = ", ".join(
            f"{p}({c:.0%})" for p, c in
            list(det.all_candidates.items())[:5]
        )
        table.add_row("所有候选", candidates_str, "")

    console.print(table)


def print_section_analysis(det: DetectionResult):
    """打印节分析"""
    if not det.section_info:
        return

    table = Table(title="节分析", box=box.SQUARE, show_header=True,
                  header_style="bold blue", show_lines=False, padding=(0, 1))
    table.add_column("节名", style="cyan")
    table.add_column("虚拟地址", style="dim")
    table.add_column("大小", justify="right")
    table.add_column("熵值", justify="right")
    table.add_column("特征", style="yellow")
    table.add_column("权限")

    for s in det.section_info:
        ent = s["entropy"]
        color = "red" if ent >= 7.0 else ("yellow" if ent >= 6.5 else "green")
        perms = ("R" if s.get("is_readable", True) else "-") + \
                ("W" if s.get("write") else "-") + \
                ("X" if s.get("exec") else "-")
        table.add_row(
            s["name"] or "(空)",
            f"0x{s['vaddr']:08x}",
            f"{s['vsize']:,}",
            f"[{color}]{ent:.4f}[/{color}]",
            s.get("label", ""),
            perms,
        )

    console.print(table)


def print_validation_result(val: ValidationResult):
    """打印验证结果"""
    table = Table(title="脱壳验证", box=box.SQUARE, show_header=True,
                  header_style="bold green", show_lines=False, padding=(0, 1))
    table.add_column("验证项", style="cyan", width=12, no_wrap=True)
    table.add_column("详情", style="white", min_width=40)

    for key, detail in val.details.items():
        table.add_row(key, detail)

    score_color = "green" if val.score >= 70 else ("yellow" if val.score >= 50 else "red")
    table.add_row("综合评分", f"[{score_color}]{val.score:.0f}/100[/{score_color}]")

    console.print(table)


def generate_report(input_path: str, output_path: Optional[str],
                    det: DetectionResult, val: Optional[ValidationResult],
                    elapsed: float) -> dict:
    """生成 JSON 报告"""
    report = {
        "version": VERSION,
        "timestamp": time.strftime("%Y-%m-%dT%H:%M:%S"),
        "input": input_path,
        "output": output_path,
        "elapsed_seconds": round(elapsed, 3),
        "detection": {
            "file_format": det.file_format,
            "is_packed": det.is_packed,
            "packer": det.packer,
            "confidence": round(det.confidence, 4),
            "all_candidates": {k: round(v, 4) for k, v in det.all_candidates.items()},
            "entropy_score": round(det.entropy_score, 4),
            "entry_point": hex(det.ep) if det.ep else None,
            "ep_section": det.ep_section,
            "sections": det.section_info,
        },
    }
    if val:
        report["validation"] = {
            "score": val.score,
            "is_success": val.is_success,
            "original_size": val.original_size,
            "unpacked_size": val.unpacked_size,
            "original_entropy": round(val.original_entropy, 4),
            "unpacked_entropy": round(val.unpacked_entropy, 4),
            "details": val.details,
        }
    return report


def process_single(input_path: str, output_path: Optional[str],
                   args) -> bool:
    """处理单个文件"""
    start_time = time.time()

    if not os.path.exists(input_path):
        console.print(f"[red]❌ 文件不存在: {input_path}[/red]")
        return False

    file_size = os.path.getsize(input_path)
    console.print(f"\n[bold]目标文件:[/bold] {input_path}")
    console.print(f"[bold]文件大小:[/bold] {file_size:,} bytes ({file_size/1024:.1f} KB)")

    # 确定输出路径
    if not output_path:
        base, ext = os.path.splitext(input_path)
        output_path = base + "_unpacked" + ext

    # ── 检测阶段 ──────────────────────────────────────────────
    console.print("\n[bold cyan][ 检测 ][/bold cyan] 正在分析壳特征...")

    detector = Detector()
    with Progress(SpinnerColumn(), TextColumn("[progress.description]{task.description}"),
                  console=console, transient=True) as progress:
        task = progress.add_task("多引擎分析中...", total=None)
        det = detector.detect(input_path)

    print_detection_result(det)

    if args.verbose:
        print_section_analysis(det)

    if args.detect_only:
        elapsed = time.time() - start_time
        if args.report:
            report = generate_report(input_path, None, det, None, elapsed)
            with open(args.report, 'w', encoding='utf-8') as f:
                json.dump(report, f, ensure_ascii=False, indent=2)
            console.print(f"[dim]报告已保存: {args.report}[/dim]")
        return det.is_packed

    if not det.is_packed:
        console.print("[green]✅ 未检测到壳，文件可能未加壳[/green]")
        return True

    # ── 脱壳阶段 ──────────────────────────────────────────────
    console.print(f"\n[bold blue][ 脱壳 ][/bold blue] 使用 [bold]{det.packer}[/bold] 脱壳器...")

    dispatcher = Dispatcher()
    success = False

    with Progress(SpinnerColumn(), TextColumn("[progress.description]{task.description}"),
                  console=console, transient=True) as progress:
        task = progress.add_task(f"正在脱壳 ({det.packer})...", total=None)
        success = dispatcher.dispatch(det, input_path, output_path)

    if success and os.path.exists(output_path):
        console.print(f"[green]✅ 脱壳成功！[/green]")
        console.print(f"[bold]输出文件:[/bold] {output_path}")
    else:
        console.print("[red]❌ 脱壳失败[/red]")
        if not args.report:
            return False

    # ── 递归多层壳 ────────────────────────────────────────────
    if success and args.recursive and args.max_layers > 1:
        layer = 1
        current = output_path
        while layer < args.max_layers:
            layer += 1
            console.print(f"\n[yellow][ 递归 ][/yellow] 检测第 {layer} 层壳...")
            det2 = detector.detect(current)
            if not det2.is_packed:
                console.print(f"[green]第 {layer} 层未检测到壳，递归结束[/green]")
                break
            console.print(f"[yellow]检测到第 {layer} 层: {det2.packer} ({det2.confidence:.1%})[/yellow]")
            next_out = current.replace("_unpacked", f"_unpacked_l{layer}")
            ok = dispatcher.dispatch(det2, current, next_out)
            if ok and os.path.exists(next_out):
                current = next_out
                output_path = current
                console.print(f"[green]第 {layer} 层脱壳成功[/green]")
            else:
                console.print(f"[red]第 {layer} 层脱壳失败，停止递归[/red]")
                break

    # ── 验证阶段 ──────────────────────────────────────────────
    val = None
    if success and os.path.exists(output_path):
        console.print(f"\n[bold green][ 验证 ][/bold green] 验证脱壳结果...")
        val = validate(input_path, output_path, det.packer)
        print_validation_result(val)

        if val.is_success:
            console.print(Panel(
                f"[bold green]🎉 脱壳成功！[/bold green]\n"
                f"输出: {output_path}\n"
                f"验证评分: {val.score:.0f}/100",
                title="结果", border_style="green"
            ))
        else:
            console.print(Panel(
                f"[yellow]⚠️  脱壳完成但验证评分较低 ({val.score:.0f}/100)[/yellow]\n"
                f"输出: {output_path}\n"
                f"建议手动检查",
                title="结果", border_style="yellow"
            ))

    elapsed = time.time() - start_time
    console.print(f"\n[dim]耗时: {elapsed:.2f}s[/dim]")

    # ── 生成报告 ──────────────────────────────────────────────
    if args.report:
        report = generate_report(input_path, output_path, det, val, elapsed)
        with open(args.report, 'w', encoding='utf-8') as f:
            json.dump(report, f, ensure_ascii=False, indent=2)
        console.print(f"[dim]分析报告: {args.report}[/dim]")

    return success


def process_batch(input_dir: str, output_dir: str, args) -> None:
    """批量处理目录"""
    os.makedirs(output_dir, exist_ok=True)
    files = [f for f in Path(input_dir).rglob('*')
             if f.is_file() and f.suffix.lower() in ('.exe', '.dll', '.sys', '.elf', '')]

    console.print(f"[bold]批量模式:[/bold] 找到 {len(files)} 个文件")

    success_count = 0
    fail_count = 0

    for i, fpath in enumerate(files, 1):
        console.rule(f"[{i}/{len(files)}] {fpath.name}")
        out = os.path.join(output_dir, fpath.stem + "_unpacked" + fpath.suffix)
        try:
            ok = process_single(str(fpath), out, args)
            if ok:
                success_count += 1
            else:
                fail_count += 1
        except Exception as e:
            console.print(f"[red]处理 {fpath.name} 时出错: {e}[/red]")
            fail_count += 1

    console.rule("批量处理完成")
    console.print(f"成功: [green]{success_count}[/green]  失败: [red]{fail_count}[/red]")


def main():
    parser = argparse.ArgumentParser(
        description="SmartUnpacker - 智能自动化脱壳工具",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
示例:
  python smart_unpacker.py target.exe
  python smart_unpacker.py target.exe -o unpacked.exe
  python smart_unpacker.py target.exe --detect-only
  python smart_unpacker.py target.exe --recursive --max-layers 5
  python smart_unpacker.py ./samples/ --batch -o ./output/
  python smart_unpacker.py target.exe -v --report report.json
        """
    )
    parser.add_argument("input", help="目标文件或目录（批量模式）")
    parser.add_argument("-o", "--output", default=None,
                        help="输出文件路径（默认: <input>_unpacked<ext>）")
    parser.add_argument("-v", "--verbose", action="store_true",
                        help="详细输出（显示节分析等）")
    parser.add_argument("--detect-only", action="store_true",
                        help="仅检测壳，不执行脱壳")
    parser.add_argument("--batch", action="store_true",
                        help="批量处理目录中的所有文件")
    parser.add_argument("--recursive", action="store_true",
                        help="递归脱壳（处理多层壳）")
    parser.add_argument("--max-layers", type=int, default=3,
                        help="最大递归层数（默认: 3）")
    parser.add_argument("--engine", choices=["auto", "upx", "unicorn", "generic"],
                        default="auto", help="强制指定脱壳引擎")
    parser.add_argument("--report", default=None,
                        help="输出 JSON 分析报告路径")
    parser.add_argument("--no-banner", action="store_true",
                        help="不显示 banner")
    parser.add_argument("--version", action="version", version=f"SmartUnpacker {VERSION}")

    args = parser.parse_args()

    # 初始化日志
    global log
    log = setup_logger(verbose=args.verbose)

    if not args.no_banner:
        print_banner()

    if args.batch:
        if not os.path.isdir(args.input):
            console.print("[red]批量模式需要指定目录[/red]")
            sys.exit(1)
        out_dir = args.output or os.path.join(args.input, "unpacked")
        process_batch(args.input, out_dir, args)
    else:
        ok = process_single(args.input, args.output, args)
        sys.exit(0 if ok else 1)


if __name__ == "__main__":
    main()
