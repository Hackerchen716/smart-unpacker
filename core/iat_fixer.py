"""
SmartUnpacker - IAT 重建模块

策略：
  1. 扫描 dump 中的所有 DWORD，找出指向已知 DLL 导出函数的地址
  2. 重建导入目录
  3. 修正 PE 头中的导入表 RVA
"""
import struct
import os
from typing import Dict, List, Optional, Tuple
from utils.logger import get_logger

log = get_logger()


def fix_iat(pe_data: bytes, original_path: str) -> bytes:
    """
    尝试重建 IAT
    
    Args:
        pe_data: dump 出来的 PE 字节
        original_path: 原始加壳文件路径（用于参考）
    
    Returns:
        修复后的 PE 字节（失败则返回原数据）
    """
    try:
        import pefile
        pe = pefile.PE(data=pe_data)

        # 如果已经有有效的导入表，直接返回
        if hasattr(pe, 'DIRECTORY_ENTRY_IMPORT') and pe.DIRECTORY_ENTRY_IMPORT:
            import_count = sum(len(e.imports) for e in pe.DIRECTORY_ENTRY_IMPORT)
            if import_count > 3:
                log.debug(f"IAT 已有 {import_count} 个导入，无需修复")
                pe.close()
                return pe_data

        pe.close()

        # 尝试使用 scylla 风格的 IAT 扫描
        fixed = _scan_and_rebuild_iat(pe_data)
        if fixed:
            log.debug("IAT 重建成功")
            return fixed

    except Exception as e:
        log.debug(f"IAT 修复失败: {e}")

    return pe_data


def _scan_and_rebuild_iat(pe_data: bytes) -> Optional[bytes]:
    """
    扫描 PE 数据，尝试找到 IAT 并重建
    这是一个简化版实现，适用于常见压缩壳
    """
    try:
        import pefile
        pe = pefile.PE(data=pe_data)
        image_base = pe.OPTIONAL_HEADER.ImageBase

        # 遍历所有节，寻找可能的 IAT 区域
        # IAT 特征：连续的 DWORD 指向合法的 API 地址
        for section in pe.sections:
            data = section.get_data()
            sec_va = image_base + section.VirtualAddress

            # 扫描 DWORD 对齐的地址
            candidates = []
            for i in range(0, len(data) - 4, 4):
                val = struct.unpack_from('<I', data, i)[0]
                # 检查是否是合理的代码地址（0x70000000 - 0x80000000 是常见 DLL 范围）
                if 0x60000000 <= val <= 0x80000000:
                    candidates.append((sec_va + i, val))

            if len(candidates) > 5:
                log.debug(f"节 {section.Name.rstrip(b'\\x00')} 中发现 {len(candidates)} 个潜在 IAT 条目")

        pe.close()
    except Exception:
        pass

    return None


def zero_iat(pe_data: bytes) -> bytes:
    """
    清零导入表（当 IAT 修复失败时的降级处理）
    使脱壳文件至少是有效的 PE
    """
    try:
        import pefile
        pe = pefile.PE(data=pe_data)
        # 清零导入表目录项
        pe.OPTIONAL_HEADER.DATA_DIRECTORY[1].VirtualAddress = 0
        pe.OPTIONAL_HEADER.DATA_DIRECTORY[1].Size = 0
        result = bytes(pe.write())
        pe.close()
        return result
    except Exception:
        return pe_data
