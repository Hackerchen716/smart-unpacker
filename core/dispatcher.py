"""
SmartUnpacker - 脱壳策略调度器
根据检测结果选择最合适的脱壳器
"""
import os
from typing import Optional
from core.detector import DetectionResult
from utils.logger import get_logger

log = get_logger()

# 壳名 → 脱壳器类映射
UNPACKER_MAP = {
    "UPX":          "unpackers.upx_unpacker.UPXUnpacker",
    "ASPack":       "unpackers.aspack_unpacker.ASPackUnpacker",
    "FSG":          "unpackers.fsg_unpacker.FSGUnpacker",
    "MPRESS":       "unpackers.mpress_unpacker.MPRESSUnpacker",
    "PEtite":       "unpackers.petite_unpacker.PEtiteUnpacker",
    "NsPack":       "unpackers.nspack_unpacker.NSPackUnpacker",
    "ConfuserEx":   "unpackers.dotnet_unpacker.DotNetUnpacker",
    ".NET Reactor": "unpackers.dotnet_unpacker.DotNetUnpacker",
    "DOTNET":       "unpackers.dotnet_unpacker.DotNetUnpacker",
}

# 文件格式 → 默认脱壳器
FORMAT_DEFAULT_MAP = {
    "DOTNET": "unpackers.dotnet_unpacker.DotNetUnpacker",
}


class Dispatcher:
    """根据检测结果调度脱壳器"""

    def dispatch(self, detection: DetectionResult,
                 input_path: str, output_path: str) -> bool:
        """
        执行脱壳
        
        Returns:
            True 表示成功
        """
        packer = detection.packer
        fmt    = detection.file_format

        # 1. 按文件格式优先处理
        if fmt == "DOTNET":
            return self._run_unpacker(
                "unpackers.dotnet_unpacker.DotNetUnpacker",
                input_path, output_path
            )

        # ELF + UPX
        if fmt in ('ELF32', 'ELF64') and packer == "UPX":
            return self._run_unpacker(
                "unpackers.upx_unpacker.UPXUnpacker",
                input_path, output_path
            )

        # 2. 按壳名选择专用脱壳器
        if packer and packer in UNPACKER_MAP:
            success = self._run_unpacker(
                UNPACKER_MAP[packer], input_path, output_path
            )
            if success:
                return True
            log.warning(f"{packer} 专用脱壳器失败，降级到通用引擎")

        # 3. 降级：通用 Unicorn 模拟
        if fmt in ('PE32',):
            log.debug("使用通用模拟引擎...")
            return self._run_unpacker(
                "unpackers.generic_unpacker.GenericUnpacker",
                input_path, output_path
            )

        log.error(f"没有可用的脱壳器处理 {packer} / {fmt}")
        return False

    def _run_unpacker(self, class_path: str,
                      input_path: str, output_path: str) -> bool:
        """动态加载并运行脱壳器"""
        try:
            module_name, class_name = class_path.rsplit('.', 1)
            import importlib
            module = importlib.import_module(module_name)
            cls    = getattr(module, class_name)
            unpacker = cls()
            log.debug(f"使用脱壳器: {class_name}")
            return unpacker.unpack(input_path, output_path)
        except ImportError as e:
            log.error(f"无法加载脱壳器 {class_path}: {e}")
        except Exception as e:
            log.error(f"脱壳器 {class_path} 运行失败: {e}")
        return False
