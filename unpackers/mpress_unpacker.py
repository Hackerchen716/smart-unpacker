"""SmartUnpacker - MPRESS 专用脱壳器"""
from utils.logger import get_logger
from engines.unicorn_engine import UnicornEngine, UNICORN_AVAILABLE

log = get_logger()


class MPRESSUnpacker:
    def unpack(self, input_path: str, output_path: str) -> bool:
        if not UNICORN_AVAILABLE:
            return False
        engine = UnicornEngine()
        mem = engine.unpack(input_path)
        if mem:
            try:
                with open(output_path, 'wb') as f:
                    f.write(mem)
                return True
            except Exception as e:
                log.error(f"MPRESS 写入失败: {e}")
        return False
