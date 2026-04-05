"""
SmartUnpacker - 通用模拟脱壳器
对于未知壳或无专用脱壳器的情况，使用 Unicorn 通用引擎
"""
from utils.logger import get_logger
from engines.unicorn_engine import UnicornEngine, UNICORN_AVAILABLE

log = get_logger()


class GenericUnpacker:
    """通用 Unicorn 模拟脱壳器"""

    def unpack(self, input_path: str, output_path: str) -> bool:
        if not UNICORN_AVAILABLE:
            log.error("Unicorn 不可用，通用脱壳器无法运行")
            return False

        log.debug("使用通用模拟引擎脱壳...")
        engine = UnicornEngine(verbose=True)
        mem = engine.unpack(input_path)

        if mem and len(mem) > 0x1000:
            try:
                with open(output_path, 'wb') as f:
                    f.write(mem)
                log.debug(f"通用脱壳完成，dump 大小: {len(mem):,} bytes")
                return True
            except Exception as e:
                log.error(f"写入失败: {e}")
        else:
            log.warning("通用模拟脱壳未能获取有效内存 dump")

        return False
