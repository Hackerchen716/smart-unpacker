"""
SmartUnpacker - 彩色日志模块
"""
import logging
import sys
from rich.console import Console
from rich.logging import RichHandler

console = Console()

def setup_logger(verbose: bool = False) -> logging.Logger:
    level = logging.DEBUG if verbose else logging.INFO
    logging.basicConfig(
        level=level,
        format="%(message)s",
        datefmt="[%X]",
        handlers=[RichHandler(console=console, rich_tracebacks=True,
                              show_path=False, markup=True)]
    )
    return logging.getLogger("SmartUnpacker")

def get_logger() -> logging.Logger:
    return logging.getLogger("SmartUnpacker")
