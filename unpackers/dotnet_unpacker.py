"""
SmartUnpacker - .NET 反混淆/脱壳器
调用 de4dot 工具处理 .NET 混淆
"""
import os
import shutil
import subprocess
from typing import Optional
from utils.logger import get_logger

log = get_logger()

DE4DOT_PATHS = [
    '/usr/local/bin/de4dot',
    '/opt/de4dot/de4dot',
    shutil.which('de4dot') or '',
    './de4dot',
]


class DotNetUnpacker:
    """调用 de4dot 处理 .NET 混淆/加壳"""

    def unpack(self, input_path: str, output_path: str) -> bool:
        de4dot = self._find_de4dot()
        if not de4dot:
            log.warning("未找到 de4dot，.NET 脱壳跳过")
            log.info("安装 de4dot: https://github.com/de4dot/de4dot")
            return False

        try:
            cmd = [de4dot, input_path, '-o', output_path]
            result = subprocess.run(cmd, capture_output=True, text=True, timeout=120)
            if result.returncode == 0 and os.path.exists(output_path):
                log.debug("de4dot 处理成功")
                return True
            else:
                log.warning(f"de4dot 失败: {result.stderr[:200]}")
        except subprocess.TimeoutExpired:
            log.error("de4dot 超时")
        except Exception as e:
            log.error(f"de4dot 异常: {e}")
        return False

    def _find_de4dot(self) -> Optional[str]:
        for p in DE4DOT_PATHS:
            if p and os.path.exists(p):
                return p
        return None
