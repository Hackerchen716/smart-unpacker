"""
SmartUnpacker - Unicorn 通用模拟脱壳引擎

策略：
  1. 加载 PE 到 Unicorn 内存
  2. Hook 所有内存写入，记录被写入的区域
  3. Hook 代码执行，检测：
     a) ESP 定律：PUSHAD 后 ESP 值，POPAD 后跳转
     b) 节跳转：执行流从高熵节跳到低熵节
     c) 写后执行：曾被写入的页被执行
  4. Hook 常见 Windows API（反反调试 + 基本功能模拟）
  5. 检测到 OEP 后 dump 内存，重建 PE
"""
import os
import struct
from typing import Optional, Tuple, Dict, Set
from utils.logger import get_logger
from utils.entropy import calculate_entropy

log = get_logger()

# Unicorn 常量
try:
    from unicorn import *
    from unicorn.x86_const import *
    UNICORN_AVAILABLE = True
except ImportError:
    UNICORN_AVAILABLE = False
    log.warning("unicorn 未安装，通用模拟引擎不可用")

# 模拟内存布局
STACK_BASE   = 0x00100000
STACK_SIZE   = 0x00100000   # 1 MB
API_STUB_BASE = 0x77000000  # 伪造 API 地址空间
API_STUB_SIZE = 0x01000000

# 最大模拟指令数（防止死循环）
MAX_INSTRUCTIONS = 5_000_000


class UnicornEngine:
    """基于 Unicorn 的通用模拟脱壳引擎（支持 PE32）"""

    def __init__(self, verbose: bool = False):
        self.verbose = verbose
        self._oep: Optional[int] = None
        self._written_pages: Set[int] = set()
        self._pushad_esp: Optional[int] = None
        self._section_map: Dict[Tuple[int,int], Tuple[str, float]] = {}
        self._image_base: int = 0
        self._image_size: int = 0
        self._mu: Optional[object] = None
        self._stop_reason: str = ""
        self._instruction_count: int = 0

    def unpack(self, path: str) -> Optional[bytes]:
        """
        对 PE32 文件进行模拟脱壳
        返回脱壳后的 PE 字节，失败返回 None
        """
        if not UNICORN_AVAILABLE:
            log.error("Unicorn 引擎不可用，请安装 unicorn 包")
            return None

        try:
            import pefile
            pe = pefile.PE(path)
        except Exception as e:
            log.error(f"PE 加载失败: {e}")
            return None

        # 仅支持 PE32
        if pe.FILE_HEADER.Machine != 0x014c:
            log.warning("Unicorn 引擎目前仅支持 PE32 (x86)")
            pe.close()
            return None

        self._image_base = pe.OPTIONAL_HEADER.ImageBase
        self._image_size = pe.OPTIONAL_HEADER.SizeOfImage
        ep_rva = pe.OPTIONAL_HEADER.AddressOfEntryPoint
        ep_va  = self._image_base + ep_rva

        # 构建节信息（用于节跳转检测）
        self._section_map = {}
        for s in pe.sections:
            va_start = self._image_base + s.VirtualAddress
            va_end   = va_start + s.Misc_VirtualSize
            data     = s.get_data()
            ent      = calculate_entropy(data)
            name     = s.Name.rstrip(b'\x00').decode('utf-8', errors='replace')
            self._section_map[(va_start, va_end)] = (name, ent)

        # 初始化 Unicorn
        mu = Uc(UC_ARCH_X86, UC_MODE_32)
        self._mu = mu

        # 映射 PE 镜像
        aligned_size = (self._image_size + 0xFFF) & ~0xFFF
        mu.mem_map(self._image_base, aligned_size)

        # 写入各节数据
        for s in pe.sections:
            va = self._image_base + s.VirtualAddress
            data = s.get_data()
            # 补齐到节虚拟大小
            vsize = s.Misc_VirtualSize
            if len(data) < vsize:
                data = data + b'\x00' * (vsize - len(data))
            try:
                mu.mem_write(va, data[:vsize])
            except Exception as e:
                log.debug(f"节写入失败 {s.Name}: {e}")

        pe.close()

        # 映射栈
        mu.mem_map(STACK_BASE, STACK_SIZE)
        esp_init = STACK_BASE + STACK_SIZE // 2
        mu.reg_write(UC_X86_REG_ESP, esp_init)
        mu.reg_write(UC_X86_REG_EBP, esp_init)

        # 映射 API stub 区域（伪造 kernel32/ntdll 地址）
        mu.mem_map(API_STUB_BASE, API_STUB_SIZE)
        self._api_map = self._setup_api_stubs(mu)

        # 写入 fake IAT（把 PE 导入表中的地址替换为 stub 地址）
        self._patch_iat(mu, path)

        # 设置寄存器
        mu.reg_write(UC_X86_REG_EAX, 0)
        mu.reg_write(UC_X86_REG_EBX, 0)
        mu.reg_write(UC_X86_REG_ECX, 0)
        mu.reg_write(UC_X86_REG_EDX, 0)
        mu.reg_write(UC_X86_REG_ESI, 0)
        mu.reg_write(UC_X86_REG_EDI, 0)

        # 安装 Hook
        mu.hook_add(UC_HOOK_MEM_WRITE, self._hook_mem_write)
        mu.hook_add(UC_HOOK_CODE,       self._hook_code)
        mu.hook_add(UC_HOOK_MEM_INVALID, self._hook_mem_invalid)

        # 开始模拟
        log.debug(f"开始模拟，EP=0x{ep_va:08x}，最大 {MAX_INSTRUCTIONS} 条指令")
        try:
            mu.emu_start(ep_va, ep_va + self._image_size,
                         count=MAX_INSTRUCTIONS)
        except UcError as e:
            if self._oep:
                log.debug(f"模拟停止（已找到 OEP）: {e}")
            else:
                log.debug(f"模拟异常: {e} | 原因: {self._stop_reason}")

        if not self._oep:
            log.warning("未能定位 OEP，尝试使用最后执行地址")
            try:
                self._oep = mu.reg_read(UC_X86_REG_EIP)
            except Exception:
                return None

        log.debug(f"OEP = 0x{self._oep:08x}，开始 dump 内存")

        # Dump 内存
        try:
            mem = bytes(mu.mem_read(self._image_base, self._image_size))
        except Exception as e:
            log.error(f"内存读取失败: {e}")
            return None

        # 修正 PE 头中的 AddressOfEntryPoint
        oep_rva = self._oep - self._image_base
        mem = self._fix_oep_in_header(mem, oep_rva)

        return mem

    # ------------------------------------------------------------------ #
    #  Hook 回调
    # ------------------------------------------------------------------ #

    def _hook_mem_write(self, uc, access, address, size, value, user_data):
        """记录所有内存写入（用于写后执行检测）"""
        page = address & ~0xFFF
        self._written_pages.add(page)

    def _hook_code(self, uc, address, size, user_data):
        """代码执行 hook：OEP 检测核心"""
        self._instruction_count += 1

        # 超时保护
        if self._instruction_count > MAX_INSTRUCTIONS:
            uc.emu_stop()
            self._stop_reason = "超过最大指令数"
            return

        # --- 策略 1：写后执行检测 ---
        page = address & ~0xFFF
        if page in self._written_pages:
            # 确认当前地址在 PE 镜像范围内
            if self._image_base <= address < self._image_base + self._image_size:
                # 不是壳的入口点区域
                if address != self._image_base + self._get_original_ep_rva():
                    if not self._oep:
                        log.debug(f"[写后执行] 疑似 OEP: 0x{address:08x}")
                        self._oep = address
                        uc.emu_stop()
                        self._stop_reason = "写后执行"
                        return

        # --- 策略 2：节跳转检测 ---
        if self._instruction_count > 100:  # 跳过前几条指令
            cur_section = self._get_section_at(address)
            if cur_section:
                name, ent = cur_section
                # 跳转到低熵节（原始代码节）
                if ent < 6.5 and not self._oep:
                    # 验证：不是壳的第一个节
                    if not name.upper().startswith(('UPX0', 'UPX1', '.MPRESS1')):
                        log.debug(f"[节跳转] 疑似 OEP: 0x{address:08x} (节={name}, 熵={ent:.2f})")
                        self._oep = address
                        uc.emu_stop()
                        self._stop_reason = "节跳转"
                        return

        # --- 策略 3：ESP 定律 ---
        try:
            # 读取当前指令字节
            code = bytes(uc.mem_read(address, min(size, 2)))
            esp  = uc.reg_read(UC_X86_REG_ESP)

            # PUSHAD = 0x60
            if code and code[0] == 0x60:
                self._pushad_esp = esp
                log.debug(f"[ESP定律] 检测到 PUSHAD，ESP=0x{esp:08x}")

            # POPAD = 0x61，且 ESP 接近 PUSHAD 时的值
            if (code and code[0] == 0x61 and self._pushad_esp is not None
                    and abs(esp - self._pushad_esp) < 0x100):
                log.debug(f"[ESP定律] 检测到 POPAD，ESP=0x{esp:08x}")
                # 下一条指令很可能是 JMP OEP
                self._pending_esp_oep = True

            # 如果上一条是 POPAD，当前是 JMP/CALL → 这就是 OEP 跳转
            if getattr(self, '_pending_esp_oep', False):
                if code and code[0] in (0xE9, 0xFF, 0xEB):
                    log.debug(f"[ESP定律] 检测到跳转，疑似 OEP 跳转: 0x{address:08x}")
                    # 不立即停，让它跳过去
                    self._pending_esp_oep = False
                elif code and code[0] not in (0x61, 0x60):
                    # 跳转后的第一条指令就是 OEP
                    if not self._oep:
                        log.debug(f"[ESP定律] OEP = 0x{address:08x}")
                        self._oep = address
                        uc.emu_stop()
                        self._stop_reason = "ESP定律"
                        return
        except Exception:
            pass

    def _hook_mem_invalid(self, uc, access, address, size, value, user_data):
        """处理无效内存访问"""
        log.debug(f"无效内存访问: 0x{address:08x} (access={access})")
        # 尝试映射新页面（处理动态分配）
        try:
            page = address & ~0xFFF
            uc.mem_map(page, 0x1000)
            uc.mem_write(page, b'\x00' * 0x1000)
            return True  # 继续执行
        except Exception:
            uc.emu_stop()
            self._stop_reason = f"无效内存访问 0x{address:08x}"
            return False

    # ------------------------------------------------------------------ #
    #  辅助方法
    # ------------------------------------------------------------------ #

    def _get_section_at(self, va: int) -> Optional[Tuple[str, float]]:
        for (start, end), info in self._section_map.items():
            if start <= va < end:
                return info
        return None

    def _get_original_ep_rva(self) -> int:
        """从 PE 头读取原始 EP RVA（已在 mem 中）"""
        try:
            mu = self._mu
            # PE 头偏移在 MZ+0x3c
            e_lfanew = struct.unpack_from('<I',
                bytes(mu.mem_read(self._image_base + 0x3c, 4)))[0]
            # AddressOfEntryPoint 在 PE 头 +0x28
            ep_rva = struct.unpack_from('<I',
                bytes(mu.mem_read(self._image_base + e_lfanew + 0x28, 4)))[0]
            return ep_rva
        except Exception:
            return 0

    def _fix_oep_in_header(self, mem: bytes, oep_rva: int) -> bytes:
        """修正内存 dump 中 PE 头的 AddressOfEntryPoint"""
        try:
            mem = bytearray(mem)
            e_lfanew = struct.unpack_from('<I', mem, 0x3c)[0]
            struct.pack_into('<I', mem, e_lfanew + 0x28, oep_rva)
            return bytes(mem)
        except Exception:
            return mem

    def _setup_api_stubs(self, mu) -> Dict[str, int]:
        """
        在 API_STUB_BASE 区域写入 RET 指令作为 API stub
        返回 {api_name: address} 映射
        """
        api_names = [
            # 反反调试
            "IsDebuggerPresent", "CheckRemoteDebuggerPresent",
            "NtQueryInformationProcess", "OutputDebugStringA",
            # 内存
            "VirtualAlloc", "VirtualAllocEx", "VirtualFree",
            "VirtualProtect", "VirtualQuery",
            # 库加载
            "LoadLibraryA", "LoadLibraryW", "GetProcAddress",
            "FreeLibrary",
            # 时间（反时序检测）
            "GetTickCount", "GetTickCount64",
            "QueryPerformanceCounter", "QueryPerformanceFrequency",
            "GetSystemTimeAsFileTime",
            # 堆
            "HeapAlloc", "HeapFree", "HeapCreate",
            "RtlAllocateHeap", "RtlFreeHeap",
            # 其他
            "ExitProcess", "GetLastError", "SetLastError",
            "CloseHandle", "CreateFileA", "CreateFileW",
            "GetFileSize", "ReadFile", "WriteFile",
            "GetModuleHandleA", "GetModuleHandleW",
            "GetModuleFileNameA",
        ]

        api_map: Dict[str, int] = {}
        offset = 0

        for name in api_names:
            addr = API_STUB_BASE + offset
            # 写入 RETN (0xC3) + NOP padding
            stub = b'\xc3' + b'\x90' * 15
            try:
                mu.mem_write(addr, stub)
            except Exception:
                pass
            api_map[name] = addr
            offset += 16

        return api_map

    def _patch_iat(self, mu, path: str):
        """将 PE 的 IAT 中的地址替换为 stub 地址"""
        try:
            import pefile
            pe = pefile.PE(path)
            if not hasattr(pe, 'DIRECTORY_ENTRY_IMPORT'):
                pe.close()
                return

            for entry in pe.DIRECTORY_ENTRY_IMPORT:
                for imp in entry.imports:
                    if imp.name and imp.address:
                        name = imp.name.decode('utf-8', errors='replace')
                        stub_addr = self._api_map.get(name)
                        if stub_addr and imp.address:
                            va = imp.address
                            try:
                                mu.mem_write(va, struct.pack('<I', stub_addr))
                            except Exception:
                                pass
            pe.close()
        except Exception as e:
            log.debug(f"IAT patch 失败: {e}")
