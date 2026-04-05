"""
SmartUnpacker - ASPack 专用脱壳器
使用 Unicorn 模拟 + ASPack 特定 OEP 检测逻辑
"""
import struct
from typing import Optional
from utils.logger import get_logger
from engines.unicorn_engine import UnicornEngine, UNICORN_AVAILABLE

log = get_logger()


class ASPackUnpacker:
    """ASPack 专用脱壳器"""

    def unpack(self, input_path: str, output_path: str) -> bool:
        if not UNICORN_AVAILABLE:
            log.error("Unicorn 不可用，无法脱 ASPack")
            return False

        engine = ASPackUnicornEngine()
        mem = engine.unpack(input_path)

        if mem:
            try:
                with open(output_path, 'wb') as f:
                    f.write(mem)
                return True
            except Exception as e:
                log.error(f"写入失败: {e}")

        return False


class ASPackUnicornEngine(UnicornEngine):
    """ASPack 定制 Unicorn 引擎"""

    def __init__(self):
        super().__init__()
        self._call_count = 0
        self._aspack_call_target: Optional[int] = None

    def _hook_code(self, uc, address, size, user_data):
        """ASPack 特定：CALL+0 模式检测"""
        self._instruction_count += 1

        if self._instruction_count > 5_000_000:
            uc.emu_stop()
            return

        try:
            code = bytes(uc.mem_read(address, min(size, 6)))

            # ASPack 特征：CALL $+5 (E8 00 00 00 00)
            if code[:5] == b'\xe8\x00\x00\x00\x00':
                self._call_count += 1
                log.debug(f"[ASPack] CALL+0 at 0x{address:08x} (第{self._call_count}次)")

            # POPAD (61) 后跟 JMP → OEP
            if code[0] == 0x61:  # POPAD
                self._pending_popad = True

            if getattr(self, '_pending_popad', False) and code[0] not in (0x61,):
                if code[0] in (0xE9, 0xFF, 0xEB, 0xE8):
                    self._pending_popad = False
                elif not self._oep:
                    # 跳转后的第一条指令
                    log.debug(f"[ASPack] OEP = 0x{address:08x}")
                    self._oep = address
                    uc.emu_stop()
                    return

        except Exception:
            pass

        # 调用父类 hook
        super()._hook_code(uc, address, size, user_data)
