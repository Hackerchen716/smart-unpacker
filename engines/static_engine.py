"""
SmartUnpacker - 静态分析引擎
通过节名、EP 特征、熵值、导入表等静态特征检测壳
"""
import os
from typing import Dict, List, Tuple, Optional
import pefile

from utils.pe_utils import (match_section_names, match_ep_signature,
                             ep_in_last_section, get_pe_info)
from utils.entropy import calculate_entropy, packing_score
from utils.logger import get_logger

log = get_logger()

# 导入表特征：加壳程序通常只导入少量 API
MINIMAL_IMPORT_PACKERS = {
    "UPX":    ["LoadLibraryA", "GetProcAddress"],
    "FSG":    ["LoadLibraryA", "GetProcAddress"],
    "MEW":    ["LoadLibraryA", "GetProcAddress"],
    "MPRESS": ["VirtualAlloc", "VirtualProtect"],
}

# 文件内容字符串特征
STRING_SIGNATURES = {
    "UPX":       [b"UPX!", b"$Info: This file is packed with the UPX"],
    "ASPack":    [b"ASPack", b".aspack"],
    "Themida":   [b"Themida", b"WinLicense", b"Silicon Realms"],
    "VMProtect": [b"VMProtect", b".vmp"],
    "Obsidium":  [b"Obsidium"],
    "Armadillo": [b"Silicon Realms", b"Armadillo"],
    "PECompact": [b"PECompact2"],
    "NsPack":    [b"NsPack", b"North Star"],
    "MPRESS":    [b"MPRESS"],
    "PEtite":    [b"petite"],
    "ExeStealth":[b"ExeStealth", b"WhiteSoft"],
}


class StaticEngine:
    """静态分析引擎，返回 {packer: confidence} 字典"""

    def analyze(self, path: str) -> Dict[str, float]:
        """
        综合静态分析，返回各壳的置信度（0~1）
        """
        results: Dict[str, float] = {}

        # 1. 节名匹配
        sec_hits = match_section_names(path)
        for p, c in sec_hits.items():
            results[p] = max(results.get(p, 0), c)

        # 2. 入口点字节特征
        ep_hits = match_ep_signature(path)
        for p, c in ep_hits.items():
            results[p] = max(results.get(p, 0.0), c)

        # 3. 字符串特征
        str_hits = self._scan_strings(path)
        for p, c in str_hits.items():
            results[p] = max(results.get(p, 0.0), c)

        # 4. 熵分析
        entropy_score = self._entropy_analysis(path)
        if entropy_score > 0.6 and not results:
            results["Unknown Packer"] = entropy_score * 0.7

        # 5. 导入表分析（极少导入 → 加壳）
        import_hits = self._import_analysis(path)
        for p, c in import_hits.items():
            results[p] = max(results.get(p, 0.0), c)

        # 6. EP 在最后节
        if ep_in_last_section(path):
            for p in results:
                results[p] = min(results[p] + 0.05, 1.0)
            if not results:
                results["Unknown Packer"] = results.get("Unknown Packer", 0.0) + 0.4

        # 归一化到 [0, 1]
        for p in results:
            results[p] = min(results[p], 1.0)

        return results

    def _scan_strings(self, path: str) -> Dict[str, float]:
        hits: Dict[str, float] = {}
        try:
            with open(path, 'rb') as f:
                data = f.read()
            for packer, sigs in STRING_SIGNATURES.items():
                for sig in sigs:
                    if sig in data:
                        hits[packer] = max(hits.get(packer, 0.0), 0.88)
        except Exception:
            pass
        return hits

    def _entropy_analysis(self, path: str) -> float:
        """返回 0~1 的加壳概率（基于熵）"""
        try:
            pe = pefile.PE(path)
            sections = [(s.Name.rstrip(b'\x00').decode('utf-8', errors='replace'),
                         s.get_data()) for s in pe.sections]
            pe.close()
            score = packing_score(sections)
            return score / 100.0
        except Exception:
            return 0.0

    def _import_analysis(self, path: str) -> Dict[str, float]:
        hits: Dict[str, float] = {}
        try:
            pe = pefile.PE(path)
            if not hasattr(pe, 'DIRECTORY_ENTRY_IMPORT'):
                pe.close()
                # 无导入表 → 极强加壳特征
                return {"Unknown Packer": 0.85}

            total_imports = sum(len(e.imports)
                                for e in pe.DIRECTORY_ENTRY_IMPORT)
            dlls = [e.dll.decode('utf-8', errors='replace').lower()
                    for e in pe.DIRECTORY_ENTRY_IMPORT]
            funcs = []
            for e in pe.DIRECTORY_ENTRY_IMPORT:
                for i in e.imports:
                    if i.name:
                        funcs.append(i.name.decode('utf-8', errors='replace'))
            pe.close()

            # 极少导入
            if total_imports <= 3:
                hits["Unknown Packer"] = 0.75
                # 精确匹配
                for packer, needed in MINIMAL_IMPORT_PACKERS.items():
                    if all(f in funcs for f in needed):
                        hits[packer] = max(hits.get(packer, 0.0), 0.70)

        except Exception:
            pass
        return hits
