"""
SmartUnpacker - 多引擎融合壳检测器

检测流程：
  静态引擎 (权重 0.35) + YARA 引擎 (权重 0.45) + 熵分析 (权重 0.20)
  → 置信度加权投票 → 最终结论
"""
from typing import Dict, Optional, Tuple
from utils.pe_utils import identify_format, get_pe_info
from utils.elf_utils import is_upx_elf
from utils.entropy import calculate_entropy, classify_entropy
from utils.logger import get_logger
from engines.static_engine import StaticEngine
from engines.yara_engine import YaraEngine

log = get_logger()

WEIGHT_STATIC = 0.35
WEIGHT_YARA   = 0.45
WEIGHT_ENTROPY = 0.20

# 置信度阈值
CONFIDENT_THRESHOLD = 0.55
POSSIBLE_THRESHOLD  = 0.35


class DetectionResult:
    def __init__(self):
        self.file_format: str = "UNKNOWN"
        self.is_packed: bool = False
        self.packer: Optional[str] = None
        self.confidence: float = 0.0
        self.all_candidates: Dict[str, float] = {}
        self.entropy_score: float = 0.0
        self.section_info: list = []
        self.ep: int = 0
        self.ep_section: Optional[str] = None

    def __repr__(self):
        if self.is_packed:
            return (f"<DetectionResult: {self.packer} "
                    f"置信度={self.confidence:.1%} 格式={self.file_format}>")
        return f"<DetectionResult: 未检测到壳 格式={self.file_format}>"


class Detector:
    """多引擎融合壳检测器"""

    def __init__(self):
        self._static = StaticEngine()
        self._yara   = YaraEngine()

    def detect(self, path: str) -> DetectionResult:
        result = DetectionResult()

        # 1. 识别文件格式
        fmt = identify_format(path)
        result.file_format = fmt
        log.debug(f"文件格式: {fmt}")

        # ELF 快速路径
        if fmt in ('ELF32', 'ELF64'):
            if is_upx_elf(path):
                result.is_packed = True
                result.packer = "UPX"
                result.confidence = 0.97
                result.all_candidates = {"UPX": 0.97}
            return result

        if fmt not in ('PE32', 'PE64', 'PE', 'DOTNET'):
            log.warning(f"不支持的文件格式: {fmt}")
            return result

        # 2. 获取 PE 信息
        pe_info = get_pe_info(path)
        if pe_info:
            result.section_info = pe_info.get("sections", [])
            result.ep = pe_info.get("ep", 0)
            result.ep_section = pe_info.get("ep_section")
            # 计算熵评分
            entropies = [s["entropy"] for s in result.section_info]
            if entropies:
                result.entropy_score = sum(entropies) / len(entropies)

        # 3. 运行各引擎
        static_hits = self._static.analyze(path)
        yara_hits   = self._yara.analyze(path)

        log.debug(f"静态引擎: {static_hits}")
        log.debug(f"YARA 引擎: {yara_hits}")

        # 4. 加权融合
        combined: Dict[str, float] = {}
        all_packers = set(static_hits) | set(yara_hits)

        for packer in all_packers:
            s = static_hits.get(packer, 0.0) * WEIGHT_STATIC
            y = yara_hits.get(packer, 0.0)   * WEIGHT_YARA
            combined[packer] = s + y

        # 熵加成：高熵时对所有候选加分
        if result.entropy_score > 7.0:
            for p in combined:
                combined[p] = min(combined[p] + WEIGHT_ENTROPY * 0.8, 1.0)
        elif result.entropy_score > 6.5:
            for p in combined:
                combined[p] = min(combined[p] + WEIGHT_ENTROPY * 0.4, 1.0)

        result.all_candidates = dict(
            sorted(combined.items(), key=lambda x: x[1], reverse=True)
        )

        # 5. 选出最高置信度的壳
        if combined:
            best_packer = max(combined, key=combined.get)
            best_conf   = combined[best_packer]

            if best_conf >= CONFIDENT_THRESHOLD:
                result.is_packed   = True
                result.packer      = best_packer
                result.confidence  = best_conf
            elif best_conf >= POSSIBLE_THRESHOLD:
                result.is_packed   = True
                result.packer      = best_packer
                result.confidence  = best_conf
                log.debug(f"低置信度检测: {best_packer} ({best_conf:.1%})")

        return result
