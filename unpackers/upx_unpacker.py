"""
SmartUnpacker - UPX 专用脱壳器
支持 PE32 / PE64 / ELF，调用 upx -d 命令行工具
"""
import os
import shutil
import subprocess
import tempfile
from typing import Optional
from utils.logger import get_logger

log = get_logger()


class UPXUnpacker:
    """UPX 专用脱壳器（调用 upx -d）"""

    def unpack(self, input_path: str, output_path: str) -> bool:
        """
        脱壳 UPX 加壳文件
        
        Returns:
            True 表示成功
        """
        # 检查 upx 是否可用
        upx_bin = self._find_upx()
        if not upx_bin:
            log.warning("未找到 upx 命令，尝试安装...")
            if not self._install_upx():
                log.error("upx 安装失败，无法使用 UPX 专用脱壳器")
                return False
            upx_bin = self._find_upx()

        # 复制到临时文件（upx -d 会原地修改）
        with tempfile.NamedTemporaryFile(suffix='.exe', delete=False) as tmp:
            tmp_path = tmp.name

        try:
            shutil.copy2(input_path, tmp_path)

            cmd = [upx_bin, '-d', '-o', output_path, input_path]
            log.debug(f"执行: {' '.join(cmd)}")

            result = subprocess.run(
                cmd,
                capture_output=True,
                text=True,
                timeout=60
            )

            if result.returncode == 0:
                log.debug(f"UPX 脱壳成功\n{result.stdout.strip()}")
                return os.path.exists(output_path)
            else:
                # 某些变种 UPX 需要 --force-overwrite
                cmd2 = [upx_bin, '-d', '--force-overwrite', '-o', output_path, input_path]
                result2 = subprocess.run(cmd2, capture_output=True, text=True, timeout=60)
                if result2.returncode == 0:
                    return os.path.exists(output_path)

                log.warning(f"UPX 脱壳失败: {result.stderr.strip()}")
                # 尝试修复变种 UPX（某些 CTF 题目会修改 UPX 头）
                return self._unpack_modified_upx(input_path, output_path)

        except subprocess.TimeoutExpired:
            log.error("UPX 脱壳超时")
            return False
        except Exception as e:
            log.error(f"UPX 脱壳异常: {e}")
            return False
        finally:
            if os.path.exists(tmp_path):
                os.unlink(tmp_path)

    def _find_upx(self) -> Optional[str]:
        """查找 upx 可执行文件"""
        upx = shutil.which('upx')
        if upx:
            return upx
        # 常见安装路径
        for path in ['/usr/bin/upx', '/usr/local/bin/upx', '/opt/upx/upx']:
            if os.path.exists(path):
                return path
        return None

    def _install_upx(self) -> bool:
        """尝试自动安装 upx"""
        try:
            result = subprocess.run(
                ['sudo', 'apt-get', 'install', '-y', 'upx-ucl'],
                capture_output=True, text=True, timeout=120
            )
            return result.returncode == 0
        except Exception:
            try:
                result = subprocess.run(
                    ['sudo', 'apt-get', 'install', '-y', 'upx'],
                    capture_output=True, text=True, timeout=120
                )
                return result.returncode == 0
            except Exception:
                return False

    def _unpack_modified_upx(self, input_path: str, output_path: str) -> bool:
        """
        处理被修改过的 UPX（CTF 常见手法：修改 UPX! 魔数）
        策略：恢复 UPX 魔数后再脱壳
        """
        log.debug("尝试修复变种 UPX 魔数...")
        try:
            with open(input_path, 'rb') as f:
                data = bytearray(f.read())

            modified = False

            # 常见修改：将 UPX! 改为其他字符
            # 搜索 UPX 节名（UPX0/UPX1）
            upx0_pos = data.find(b'UPX0')
            upx1_pos = data.find(b'UPX1')

            if upx0_pos == -1 or upx1_pos == -1:
                # 节名也被修改了，搜索 UPX 特征字节
                # UPX 压缩数据前的魔数通常在文件末尾附近
                # 搜索 0x00 0x00 0x00 0x00 0x00 0x00 0x00 0x00 后的 4 字节
                log.debug("UPX 节名被修改，尝试暴力恢复")
                # 尝试恢复节名
                for i in range(len(data) - 4):
                    # 查找可能的节名位置（PE 节表偏移）
                    pass

            # 搜索并恢复 UPX! 魔数（通常在文件末尾）
            # UPX 在文件末尾有 "UPX!" 标记
            for magic_candidate in [b'\x55\x50\x58\x00',  # UPX\0
                                     b'\x55\x50\x58\x21',  # UPX!
                                     ]:
                pos = data.rfind(magic_candidate)
                if pos != -1:
                    data[pos:pos+4] = b'UPX!'
                    modified = True
                    log.debug(f"在偏移 0x{pos:x} 恢复 UPX! 魔数")
                    break

            if not modified:
                # 搜索 UPX 版本字符串
                for ver_str in [b'3.', b'2.', b'4.']:
                    pos = data.find(b'UPX ' + ver_str)
                    if pos == -1:
                        pos = data.find(b'upx ' + ver_str)
                    if pos != -1:
                        log.debug(f"找到 UPX 版本字符串于 0x{pos:x}")
                        break

            if modified:
                with tempfile.NamedTemporaryFile(suffix='.exe', delete=False) as tmp:
                    tmp.write(bytes(data))
                    tmp_path = tmp.name

                try:
                    upx_bin = self._find_upx()
                    if upx_bin:
                        cmd = [upx_bin, '-d', '-o', output_path, tmp_path]
                        result = subprocess.run(cmd, capture_output=True,
                                                text=True, timeout=60)
                        if result.returncode == 0:
                            return os.path.exists(output_path)
                finally:
                    os.unlink(tmp_path)

        except Exception as e:
            log.debug(f"变种 UPX 修复失败: {e}")

        return False
