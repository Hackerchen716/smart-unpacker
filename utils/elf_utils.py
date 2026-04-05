"""
SmartUnpacker - ELF 文件工具
"""
import os
from typing import Optional, Dict, List
from utils.entropy import calculate_entropy, classify_entropy
from utils.logger import get_logger

log = get_logger()


def get_elf_info(path: str) -> Optional[Dict]:
    """返回 ELF 文件基本信息（不依赖 lief，纯手动解析）"""
    try:
        with open(path, 'rb') as f:
            data = f.read()

        if data[:4] != b'\x7fELF':
            return None

        ei_class = data[4]   # 1=32bit, 2=64bit
        ei_data  = data[5]   # 1=LE, 2=BE
        bits = 32 if ei_class == 1 else 64
        le   = ei_data == 1

        import struct
        if bits == 32:
            fmt = '<' if le else '>'
            e_type, e_machine, e_version, e_entry, e_phoff, e_shoff = \
                struct.unpack_from(fmt + 'HHIIIII', data, 16)[:6]
        else:
            fmt = '<' if le else '>'
            e_type, e_machine, e_version, e_entry, e_phoff, e_shoff = \
                struct.unpack_from(fmt + 'HHIQQQQ', data, 16)[:6]

        return {
            "path":    path,
            "bits":    bits,
            "entry":   e_entry,
            "machine": e_machine,
            "size":    len(data),
        }
    except Exception as e:
        log.debug(f"ELF 解析失败: {e}")
        return None


def is_upx_elf(path: str) -> bool:
    """检测 ELF 是否被 UPX 加壳"""
    try:
        with open(path, 'rb') as f:
            data = f.read(512)
        return b'UPX!' in data or b'UPX0' in data or b'UPX1' in data
    except Exception:
        return False
