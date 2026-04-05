"""
SmartUnpacker - Shannon 熵计算工具
"""
import math
from typing import List, Tuple


def calculate_entropy(data: bytes) -> float:
    """计算 Shannon 熵，范围 [0, 8]"""
    if not data:
        return 0.0
    freq = [0] * 256
    for b in data:
        freq[b] += 1
    n = len(data)
    entropy = 0.0
    for c in freq:
        if c:
            p = c / n
            entropy -= p * math.log2(p)
    return entropy


def classify_entropy(e: float) -> str:
    if e < 1.0:   return "空/零填充"
    if e < 4.0:   return "正常代码/数据"
    if e < 6.0:   return "轻度混淆"
    if e < 7.0:   return "高度可疑（压缩/加密）"
    if e < 7.5:   return "很可能加密/压缩"
    return "极高熵（加密/随机）"


def is_packed_by_entropy(sections: List[Tuple[str, bytes]],
                          threshold: float = 7.0) -> bool:
    """根据节熵判断是否加壳"""
    if not sections:
        return False
    high = sum(1 for _, d in sections if calculate_entropy(d) >= threshold)
    return high / len(sections) >= 0.5


def packing_score(sections: List[Tuple[str, bytes]]) -> float:
    """返回 0-100 的加壳评分"""
    if not sections:
        return 0.0
    entropies = [calculate_entropy(d) for _, d in sections]
    avg = sum(entropies) / len(entropies)
    high_ratio = sum(1 for e in entropies if e >= 7.0) / len(entropies)
    score = (avg / 8.0) * 60 + high_ratio * 40
    return round(min(score, 100.0), 2)
