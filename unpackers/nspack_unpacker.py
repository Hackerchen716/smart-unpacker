"""
SmartUnpacker - NsPack 专用脱壳器
NsPack 特征：PUSHFD PUSHAD CALL+0 (9C 60 E8 00 00 00 00)
"""
from utils.logger import get_logger
from engines.unicorn_engine import UnicornEngine, UNICORN_AVAILABLE

log = get_logger()


class NSPackUnpacker:
    def unpack(self, input_path: str, output_path: str) -> bool:
        if not UNICORN_AVAILABLE:
            return False
        engine = NSPackUnicornEngine()
        mem = engine.unpack(input_path)
        if mem:
            try:
                with open(output_path, 'wb') as f:
                    f.write(mem)
                return True
            except Exception as e:
                log.error(f"NsPack 写入失败: {e}")
        return False


class NSPackUnicornEngine(UnicornEngine):
    """NsPack 定制引擎：处理 PUSHFD/POPFD 模式"""

    def __init__(self):
        super().__init__()
        self._pushfd_esp: int = 0

    def _hook_code(self, uc, address, size, user_data):
        self._instruction_count += 1
        if self._instruction_count > 5_000_000:
            uc.emu_stop()
            return

        try:
            code = bytes(uc.mem_read(address, 2))
            esp  = uc.reg_read(0x1c)  # UC_X86_REG_ESP

            # PUSHFD = 0x9C
            if code[0] == 0x9C:
                self._pushfd_esp = esp

            # POPFD = 0x9D，且 ESP 接近 PUSHFD 时的值
            if (code[0] == 0x9D and self._pushfd_esp
                    and abs(esp - self._pushfd_esp) < 0x200):
                self._pending_popfd = True

            if getattr(self, '_pending_popfd', False):
                if code[0] not in (0x9D, 0x61, 0x9C):
                    if not self._oep:
                        log.debug(f"[NsPack] OEP = 0x{address:08x}")
                        self._oep = address
                        uc.emu_stop()
                        return
                    self._pending_popfd = False
        except Exception:
            pass

        super()._hook_code(uc, address, size, user_data)
