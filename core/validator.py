"""
SmartUnpacker - 脱壳结果验证模块

验证维度：
  1. 格式校验：输出是否是有效 PE/ELF
  2. 大小对比：脱壳后应比加壳前更大
  3. 熵对比：脱壳后熵值应下降
  4. 重检测：脱壳后不应再被检测为同一壳
  5. 导入表：应有合理数量的导入
"""
import os
from typing import Optional, Dict
from utils.entropy import calculate_entropy
from utils.pe_utils import identify_format, get_pe_info
from utils.logger import get_logger

log = get_logger()


class ValidationResult:
    def __init__(self):
        self.valid_format: bool = False
        self.size_increased: bool = False
        self.entropy_decreased: bool = False
        self.not_repacked: bool = True
        self.has_imports: bool = False
        self.original_entropy: float = 0.0
        self.unpacked_entropy: float = 0.0
        self.original_size: int = 0
        self.unpacked_size: int = 0
        self.score: float = 0.0   # 0~100
        self.details: Dict[str, str] = {}

    @property
    def is_success(self) -> bool:
        return self.score >= 50.0

    def __repr__(self):
        return (f"<ValidationResult: score={self.score:.1f} "
                f"valid={self.valid_format} entropy={self.original_entropy:.2f}→{self.unpacked_entropy:.2f}>")


def validate(original_path: str, unpacked_path: str,
             original_packer: Optional[str] = None) -> ValidationResult:
    """
    验证脱壳结果
    
    Args:
        original_path:  原始加壳文件
        unpacked_path:  脱壳后文件
        original_packer: 检测到的壳名称（用于重检测）
    
    Returns:
        ValidationResult
    """
    result = ValidationResult()

    if not os.path.exists(unpacked_path):
        result.details["error"] = "输出文件不存在"
        return result

    # 1. 格式校验
    fmt = identify_format(unpacked_path)
    result.valid_format = fmt in ('PE32', 'PE64', 'ELF32', 'ELF64', 'DOTNET', 'PE')
    result.details["format"] = f"{fmt} ({'✅' if result.valid_format else '❌'})"

    # 2. 大小对比
    result.original_size = os.path.getsize(original_path)
    result.unpacked_size = os.path.getsize(unpacked_path)
    result.size_increased = result.unpacked_size > result.original_size
    result.details["size"] = (
        f"{result.original_size:,} → {result.unpacked_size:,} bytes "
        f"({'✅ 增大' if result.size_increased else '⚠️ 未增大'})"
    )

    # 3. 熵对比
    try:
        with open(original_path, 'rb') as f:
            orig_data = f.read()
        with open(unpacked_path, 'rb') as f:
            unpack_data = f.read()

        result.original_entropy = calculate_entropy(orig_data)
        result.unpacked_entropy = calculate_entropy(unpack_data)
        result.entropy_decreased = result.unpacked_entropy < result.original_entropy - 0.3

        result.details["entropy"] = (
            f"{result.original_entropy:.4f} → {result.unpacked_entropy:.4f} "
            f"({'✅ 下降' if result.entropy_decreased else '⚠️ 未明显下降'})"
        )
    except Exception as e:
        result.details["entropy"] = f"❌ 熵计算失败: {e}"

    # 4. 导入表检查
    pe_info = get_pe_info(unpacked_path)
    if pe_info:
        imports = pe_info.get("imports", {})
        total = sum(len(v) for v in imports.values())
        result.has_imports = total >= 3
        result.details["imports"] = (
            f"{len(imports)} 个 DLL，{total} 个函数 "
            f"({'✅' if result.has_imports else '⚠️ 导入过少'})"
        )
    else:
        result.details["imports"] = "⚠️ 无法解析导入表"

    # 5. 重检测（简单字符串检测）
    if original_packer:
        result.not_repacked = not _quick_detect(unpacked_path, original_packer)
        result.details["redetect"] = (
            f"{'✅ 未再检测到 ' + original_packer if result.not_repacked else '⚠️ 仍检测到 ' + original_packer}"
        )

    # 6. 综合评分
    score = 0.0
    if result.valid_format:     score += 30
    if result.size_increased:   score += 20
    if result.entropy_decreased: score += 25
    if result.has_imports:       score += 15
    if result.not_repacked:      score += 10
    result.score = score

    return result


def _quick_detect(path: str, packer: str) -> bool:
    """快速检测文件是否仍含有指定壳的特征"""
    packer_sigs = {
        "UPX":       [b"UPX0", b"UPX1", b"UPX!"],
        "ASPack":    [b".aspack", b"ASPack"],
        "Themida":   [b"Themida", b"WinLicense"],
        "VMProtect": [b"VMProtect", b".vmp"],
        "MPRESS":    [b".MPRESS1", b".MPRESS2"],
        "NsPack":    [b"nsp0", b"nsp1"],
        "PEtite":    [b".petite"],
    }
    sigs = packer_sigs.get(packer, [])
    if not sigs:
        return False
    try:
        with open(path, 'rb') as f:
            data = f.read()
        return any(s in data for s in sigs)
    except Exception:
        return False
