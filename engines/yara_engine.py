"""
SmartUnpacker - YARA 签名引擎
加载 PEiD 风格签名库，对目标文件进行扫描
"""
import os
from typing import Dict, Optional
from utils.logger import get_logger

log = get_logger()

# 签名文件路径（相对于项目根目录）
SIG_DIR = os.path.join(os.path.dirname(os.path.dirname(__file__)), "signatures")


class YaraEngine:
    def __init__(self):
        self._rules = None
        self._load_rules()

    def _load_rules(self):
        """加载所有 YARA 规则文件"""
        try:
            import yara
            rule_files = {}
            for fname in os.listdir(SIG_DIR):
                if fname.endswith('.yar') or fname.endswith('.yara'):
                    key = os.path.splitext(fname)[0]
                    rule_files[key] = os.path.join(SIG_DIR, fname)

            if rule_files:
                # 逐个编译，跳过有语法错误的文件
                compiled = []
                for key, fpath in rule_files.items():
                    try:
                        r = yara.compile(filepath=fpath)
                        compiled.append(r)
                    except yara.SyntaxError as e:
                        log.debug(f"YARA 规则语法错误 [{key}]: {e}")
                self._rules = compiled
                log.debug(f"YARA: 加载了 {len(compiled)} 个规则文件")
        except ImportError:
            log.warning("yara-python 未安装，YARA 引擎禁用")
        except Exception as e:
            log.debug(f"YARA 规则加载失败: {e}")

    def analyze(self, path: str) -> Dict[str, float]:
        """
        扫描文件，返回 {packer_name: confidence}
        """
        if not self._rules:
            return {}

        results: Dict[str, float] = {}
        try:
            for rules in self._rules:
                matches = rules.match(path)
                for m in matches:
                    packer = m.meta.get('packer', m.rule)
                    conf   = float(m.meta.get('confidence', 70)) / 100.0
                    results[packer] = max(results.get(packer, 0.0), conf)
        except Exception as e:
            log.debug(f"YARA 扫描失败: {e}")

        return results
