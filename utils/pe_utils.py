"""
SmartUnpacker - PE 文件工具
"""
import os
import struct
from typing import Optional, List, Dict, Tuple
import pefile
from utils.entropy import calculate_entropy, classify_entropy
from utils.logger import get_logger

log = get_logger()

# 已知壳的节名特征
PACKER_SECTION_NAMES = {
    "UPX":        ["UPX0", "UPX1", "UPX2"],
    "ASPack":     [".aspack", ".adata"],
    "FSG":        [".FSG"],
    "MPRESS":     [".MPRESS1", ".MPRESS2"],
    "PEtite":     [".petite"],
    "NsPack":     ["nsp0", "nsp1", "nsp2"],
    "Themida":    [".themida", ".winlicense"],
    "VMProtect":  [".vmp0", ".vmp1", ".vmp2"],
    "Obsidium":   [".obsidium"],
    "PECompact":  ["PEC2", "PEC2TO"],
    "MEW":        ["MEW"],
    "Packman":    [".packman"],
    "ExeStealth": [".exestealth"],
}

# 入口点特征字节（前16字节）
EP_SIGNATURES = {
    "UPX":    [b'\x60\xbe', b'\x60\x89\xe5'],          # PUSHAD + MOV ESI,...
    "ASPack": [b'\x60\xe8\x00\x00\x00\x00'],            # PUSHAD CALL+0
    "FSG":    [b'\xbe\x00\x10\x40\x00\xad'],
    "MEW":    [b'\xe9'],                                 # JMP (短跳)
    "MPRESS": [b'\x00\x00\x00\x00\x00\x00\x00\x00'
               b'\x00\x00\x00\x00\x00\x00\x00\x00'],
    "NsPack": [b'\x9c\x60\xe8\x00\x00\x00\x00'],        # PUSHFD PUSHAD CALL
}


def identify_format(path: str) -> str:
    """识别文件格式: PE32 / PE64 / ELF32 / ELF64 / DOTNET / UNKNOWN"""
    try:
        with open(path, 'rb') as f:
            hdr = f.read(64)
        if hdr[:4] == b'\x7fELF':
            return 'ELF64' if hdr[4] == 2 else 'ELF32'
        if hdr[:2] == b'MZ':
            pe = pefile.PE(path, fast_load=True)
            # .NET CLR 目录
            try:
                clr = pe.OPTIONAL_HEADER.DATA_DIRECTORY[14]
                if clr.VirtualAddress:
                    pe.close(); return 'DOTNET'
            except Exception:
                pass
            m = pe.FILE_HEADER.Machine
            pe.close()
            if m == 0x014c: return 'PE32'
            if m == 0x8664: return 'PE64'
            return 'PE'
    except Exception:
        pass
    return 'UNKNOWN'


def get_pe_info(path: str) -> Optional[Dict]:
    """返回 PE 文件的详细信息字典"""
    try:
        pe = pefile.PE(path)
        sections = []
        for s in pe.sections:
            name = s.Name.rstrip(b'\x00').decode('utf-8', errors='replace')
            data = s.get_data()
            ent  = calculate_entropy(data)
            sections.append({
                "name":      name,
                "vaddr":     s.VirtualAddress,
                "vsize":     s.Misc_VirtualSize,
                "raw_off":   s.PointerToRawData,
                "raw_size":  s.SizeOfRawData,
                "entropy":   round(ent, 4),
                "label":     classify_entropy(ent),
                "exec":      bool(s.Characteristics & 0x20000000),
                "write":     bool(s.Characteristics & 0x80000000),
            })

        ep = pe.OPTIONAL_HEADER.AddressOfEntryPoint
        ep_sec = None
        for s in pe.sections:
            if s.VirtualAddress <= ep < s.VirtualAddress + s.Misc_VirtualSize:
                ep_sec = s.Name.rstrip(b'\x00').decode('utf-8', errors='replace')
                break

        imports = {}
        if hasattr(pe, 'DIRECTORY_ENTRY_IMPORT'):
            for e in pe.DIRECTORY_ENTRY_IMPORT:
                dll = e.dll.decode('utf-8', errors='replace')
                imports[dll] = [
                    i.name.decode('utf-8', errors='replace')
                    for i in e.imports if i.name
                ]

        info = {
            "path":        path,
            "machine":     pe.FILE_HEADER.Machine,
            "ep":          ep,
            "ep_section":  ep_sec,
            "image_base":  pe.OPTIONAL_HEADER.ImageBase,
            "size_image":  pe.OPTIONAL_HEADER.SizeOfImage,
            "sections":    sections,
            "imports":     imports,
            "file_size":   os.path.getsize(path),
        }
        pe.close()
        return info
    except Exception as e:
        log.debug(f"get_pe_info 失败: {e}")
        return None


def get_ep_bytes(path: str, n: int = 32) -> bytes:
    """读取入口点处的 n 个字节"""
    try:
        pe = pefile.PE(path)
        ep  = pe.OPTIONAL_HEADER.AddressOfEntryPoint
        off = pe.get_offset_from_rva(ep)
        pe.close()
        with open(path, 'rb') as f:
            f.seek(off); return f.read(n)
    except Exception:
        return b''


def ep_in_last_section(path: str) -> bool:
    """入口点是否在最后一个节（加壳常见特征）"""
    try:
        pe = pefile.PE(path, fast_load=True)
        ep = pe.OPTIONAL_HEADER.AddressOfEntryPoint
        last = pe.sections[-1]
        result = last.VirtualAddress <= ep < last.VirtualAddress + last.Misc_VirtualSize
        pe.close()
        return result
    except Exception:
        return False


def match_section_names(path: str) -> Dict[str, float]:
    """
    检查节名，返回 {packer_name: confidence} 字典
    """
    hits: Dict[str, float] = {}
    try:
        pe = pefile.PE(path, fast_load=True)
        names = [s.Name.rstrip(b'\x00').decode('utf-8', errors='replace').upper()
                 for s in pe.sections]
        pe.close()
    except Exception:
        return hits

    for packer, sigs in PACKER_SECTION_NAMES.items():
        for sig in sigs:
            if sig.upper() in names:
                hits[packer] = hits.get(packer, 0) + 0.95
    return hits


def match_ep_signature(path: str) -> Dict[str, float]:
    """匹配入口点字节特征"""
    hits: Dict[str, float] = {}
    ep_bytes = get_ep_bytes(path, 16)
    if not ep_bytes:
        return hits
    for packer, sigs in EP_SIGNATURES.items():
        for sig in sigs:
            if ep_bytes[:len(sig)] == sig:
                hits[packer] = hits.get(packer, 0) + 0.85
    return hits


def rebuild_pe(mem: bytes, image_base: int) -> bytes:
    """从内存数据重建 PE，修正节对齐"""
    if mem[:2] != b'MZ':
        idx = mem.find(b'MZ')
        if idx == -1:
            return mem
        mem = mem[idx:]
    try:
        pe = pefile.PE(data=mem)
        out = bytes(pe.write())
        pe.close()
        return out
    except Exception:
        return mem


def fix_checksum(data: bytes) -> bytes:
    try:
        pe = pefile.PE(data=data)
        pe.OPTIONAL_HEADER.CheckSum = pe.generate_checksum()
        out = bytes(pe.write())
        pe.close()
        return out
    except Exception:
        return data
