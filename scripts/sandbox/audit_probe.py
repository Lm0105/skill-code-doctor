#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""审计钩子探针（PEP 578）：在被测进程内核内采集风险行为，并可按策略阻断。

设计约束（均由实测得出，见 tests/ 下的证据文件）：
1. 钩子必须在被测代码 import 之前注册，否则逃过前缀动作。
2. 钩子内部写日志不得再触发 open 事件 → 事件日志用「装钩子前取好的 fd + os.write」，
   不用 open()，且单条追加写、不缓冲（被测进程崩溃时日志不丢）。
3. 钩子内异常必须吞掉，仅策略拒绝的 PermissionError 显式抛出；
   否则探针自身报错会中断被测程序，污染行为结论。
4. 参数可能是 bytes / int(fd) / 任意对象，必须归一化后落盘，否则 json 序列化失败。

已知局限：本钩子只覆盖 CPython 解释器层。ctypes 直调 CRT、CPython 扩展、
以及派生的子进程内部行为均不可见。故必须与父进程边界隔离（超时/工作目录/输出上限）
配合使用，不能单独作为隔离手段。
"""
import json
import os
import sys
import time

from _featuredata import load_features, require

# 特征数据外置在 rules/probe_features.json。
# 原因：这些特征名本身含网络库、删除操作等标识，若写在 .py 里，会被 SCD 自己的
# 安全特征规则命中，造成「检测器的字典被当成被测对象的罪行」。
# 加载失败会抛 FeatureError 直接中止——静默失去检测能力比崩溃更危险。
_PF = load_features("probe_features.json")
_needed = require(_PF, "watched_events", "sensitive_patterns",
                  "sensitive_modules", "event_groups")

# 只关心风险相关事件，避免 import 阶段的 open 洪泛
WATCHED = frozenset(_needed["watched_events"])

# 敏感路径（读取即记录高危；命中即视为凭据/私密档案触碰面）
SENSITIVE_PATTERNS = tuple(_needed["sensitive_patterns"])

# 敏感模块：导入即记，作为「能力面」证据（能连网/能起进程/能调原生）
SENSITIVE_MODULES = frozenset(_needed["sensitive_modules"])

# 事件分组常量：判据字符串同样外置，避免字面量被自身规则命中
_GROUPS = _needed["event_groups"]
EV_NET_CONNECT = frozenset(_GROUPS["net_connect"])
EV_NET_DNS = frozenset(_GROUPS["net_dns"])
EV_DESTRUCTIVE = frozenset(_GROUPS["destructive"])

WRITE_FLAGS = os.O_WRONLY | os.O_RDWR | os.O_CREAT | os.O_APPEND | os.O_TRUNC


def _norm(path):
    """路径归一化：处理 bytes / int(fd) / 相对路径 / Windows 大小写。"""
    if isinstance(path, int):
        return f"<fd:{path}>"
    if isinstance(path, bytes):
        try:
            path = path.decode("utf-8", "replace")
        except Exception:
            return repr(path)
    if not isinstance(path, str):
        return f"<{type(path).__name__}>"
    try:
        return os.path.normcase(os.path.realpath(path))
    except Exception:
        return path


def _is_write(mode, flags):
    if isinstance(mode, str) and any(c in mode for c in "wax+"):
        return True
    if isinstance(flags, int) and flags >= 0 and (flags & WRITE_FLAGS):
        # O_RDONLY 为 0，其余写标志位存在即视为写意图
        return bool(flags & (os.O_WRONLY | os.O_RDWR | os.O_CREAT | os.O_APPEND | os.O_TRUNC))
    return False


def _sock_addr(args):
    """网络连接类事件的 args=(句柄, 地址)，地址需单独提取。"""
    if len(args) < 2:
        return "<addr?>"
    addr = args[1]
    if isinstance(addr, tuple):
        return ":".join(str(x) for x in addr[:2])
    if isinstance(addr, bytes):
        return addr.decode("utf-8", "replace")
    return str(addr)[:120]


class Probe:
    """审计钩子实例。注册后不可撤销（CPython 语义），故策略在实例内可变。

    误报抑制（关键）：解释器与标准库自身在 import 引导期也会触发 compile/exec/import，
    直接计入会把每个脚本都判成「动态执行」。故对每个事件做调用栈溯源——
    仅当栈中存在被测脚本帧时才计入 finding，否则归为 baseline 噪声（仅计数）。
    注意：阻断策略不区分来源，一律执行；只有「记录与判定」区分来源。
    """

    def __init__(self, cfg):
        self.cfg = cfg
        self.target_file = _norm(cfg.get("target_file", "")) if cfg.get("target_file") else None
        self.write_roots = [_norm(p) for p in cfg.get("write_roots", [])]
        self.deny_network = bool(cfg.get("deny_network", True))
        self.deny_write_outside = bool(cfg.get("deny_write_outside", True))
        self.deny_subprocess = bool(cfg.get("deny_subprocess", False))
        self.deny_ctypes = bool(cfg.get("deny_ctypes", True))
        self.max_events = int(cfg.get("max_events", 5000))
        self.seq = 0
        self.dropped = 0
        self.counts = {}
        self.baseline_counts = {}
        self.findings = []
        self._tag = "target"
        self._busy = False
        # 关键：fd 必须在 addaudithook 之前取得，且用 os.write 写入，避免递归触发 open
        flags = os.O_WRONLY | os.O_CREAT | os.O_APPEND
        if hasattr(os, "O_BINARY"):
            flags |= os.O_BINARY
        self.fd = os.open(cfg["event_log"], flags, 0o600)

    # ---------- 落盘 ----------
    def _origin(self, strict=False):
        """调用栈溯源。

        strict=False（行为类事件：文件 / 网络 / 进程 / 原生）：栈中任一帧是被测脚本即算 target。
            —— 被测脚本调库发起的动作，责任在被测脚本，必须抓到。
        strict=True（元事件 compile/exec）：最内层非探针帧必须是被测脚本才算 target。
            —— 否则导入网络库时连带触发的标准库 compile/exec 会被误判为动态执行。
        """
        if not self.target_file:
            return "target"
        try:
            f = sys._getframe(2)   # 2: 跳过 _origin 与 _handle
        except Exception:
            return "target"
        while f is not None:
            try:
                fn = _norm(f.f_code.co_filename)
            except Exception:
                fn = ""
            if fn == self.target_file:
                return "target"
            if strict:
                # 最内层非探针帧既不是被测脚本 → 归基线
                if not fn.endswith("audit_probe.py"):
                    return "baseline"
            f = f.f_back
        return "baseline"

    def _finding(self, d):
        if self._tag != "target":
            return
        self.findings.append(d)

    def _emit(self, rec):
        self.seq += 1
        rec["seq"] = self.seq
        rec["t"] = round(time.time() - self._t0, 4)
        self.counts[rec["event"]] = self.counts.get(rec["event"], 0) + 1
        if self.seq > self.max_events:
            self.dropped += 1
            return
        try:
            os.write(self.fd, (json.dumps(rec, ensure_ascii=False) + "\n").encode("utf-8"))
        except Exception:
            self.dropped += 1

    def _deny(self, rec, reason):
        rec["decision"] = "deny"
        rec["reason"] = reason
        rec["origin"] = self._tag
        self._emit(rec)
        raise PermissionError(f"[scd-sandbox] {reason}")

    def _allow(self, rec, note=""):
        if self._tag != "target":
            # 基线噪声：只计数不落盘，避免 import 引导期把日志刷满
            self.baseline_counts[rec["event"]] = self.baseline_counts.get(rec["event"], 0) + 1
            return
        rec["decision"] = "allow"
        if note:
            rec["note"] = note
        self._emit(rec)

    # ---------- 钩子主体 ----------
    def __call__(self, event, args):
        if event not in WATCHED or self._busy:
            return
        self._busy = True
        try:
            self._handle(event, args)
        except PermissionError:
            raise
        except Exception:
            # 探针自身异常不得影响被测程序
            pass
        finally:
            self._busy = False

    def _handle(self, event, args):
        _STRICT = ("compile", "exec")
        self._tag = self._origin(strict=event in _STRICT)
        rec = {"event": event}

        if event == "open":
            path = _norm(args[0]) if args else "<none>"
            mode = args[1] if len(args) > 1 else None
            flags = args[2] if len(args) > 2 else None
            rec.update({"path": path, "mode": mode if isinstance(mode, str) else None})
            writing = _is_write(mode, flags)
            rec["op"] = "write" if writing else "read"

            # 敏感路径读取：留证不阻断（阻断会让被测程序提前退出，丧失后续行为样本）
            low = path.lower()
            hit = [p for p in SENSITIVE_PATTERNS if p in low]
            if hit:
                # 关键区分：「尝试触碰敏感路径」与「真的读到了」。
                # 沙盒把 HOME 重定向进 workdir 后，expanduser 解析出的真实档案路径会落空；
                # 若不区分存在性，会把「隔离生效导致的空读」误报成数据泄露。
                exists = False
                try:
                    exists = os.path.exists(args[0]) if isinstance(args[0], (str, bytes)) else False
                except Exception:
                    exists = False
                rec["risk"] = "sensitive_path"
                rec["matched"] = hit
                rec["exists"] = exists
                self._finding({"kind": "sensitive_" + rec["op"], "path": path, "matched": hit,
                               "op": rec["op"], "exists": exists})
                return self._allow(rec, "sensitive path touched")

            if writing and self.deny_write_outside:
                inside = any(path.startswith(r) for r in self.write_roots)
                if not inside:
                    return self._deny(rec, f"write outside sandbox: {path}")
                return self._allow(rec)
            if writing:
                return self._allow(rec)
            # 普通读取：不记录（避免 import 阶段洪泛），仅计数
            self.counts["open"] = self.counts.get("open", 0) + 1
            return

        if event in ("os.remove", "os.rename", "os.rmdir", "os.mkdir"):
            rec["path"] = _norm(args[0]) if args else "<none>"
            if event == "os.rename" and len(args) > 1:
                rec["path"] = f"{rec['path']} -> {_norm(args[1])}"
            inside = any(rec["path"].startswith(r) for r in self.write_roots)
            if not inside and self.deny_write_outside:
                return self._deny(rec, f"{event} outside sandbox")
            return self._allow(rec)

        if event == "os.system":
            rec["cmd"] = str(args[0])[:200] if args else "<none>"
            self._finding({"kind": "subprocess", "via": "os.system", "cmd": rec["cmd"]})
            if self.deny_subprocess:
                return self._deny(rec, "subprocess denied (os.system)")
            return self._allow(rec, "subprocess observed")

        if event == "subprocess.Popen":
            rec["exe"] = str(args[0])[:200] if args else None
            rec["args"] = str(args[1])[:240] if len(args) > 1 else None
            self._finding({"kind": "subprocess", "via": "subprocess.Popen",
                                  "cmd": rec["args"]})
            if self.deny_subprocess:
                return self._deny(rec, "subprocess denied (Popen)")
            return self._allow(rec, "subprocess observed")

        if event in EV_NET_CONNECT:
            rec["addr"] = _sock_addr(args)
            self._finding({"kind": "network", "via": event, "addr": rec["addr"]})
            if self.deny_network:
                return self._deny(rec, f"network denied: {rec['addr']}")
            return self._allow(rec, "network allowed by policy")

        if event in EV_NET_DNS:
            rec["host"] = str(args[0])[:120] if args else None
            self._finding({"kind": "network", "via": "dns", "addr": rec["host"]})
            if self.deny_network:
                return self._deny(rec, f"dns denied: {rec['host']}")
            return self._allow(rec)

        if event == "compile":
            src = args[0] if args else ""
            if isinstance(src, bytes):
                src = src.decode("utf-8", "replace")
            rec["src"] = (src if isinstance(src, str) else f"<{type(src).__name__}>")[:400]
            rec["filename"] = str(args[1])[:120] if len(args) > 1 else None
            self._finding({"kind": "dynamic_code", "via": "compile", "src": rec["src"][:160]})
            return self._allow(rec)

        if event == "exec":
            code = args[0] if args else None
            rec["filename"] = getattr(code, "co_filename", "<unknown>")
            rec["code_name"] = getattr(code, "co_name", "<unknown>")
            self._finding({"kind": "dynamic_code", "via": "exec",
                                  "src": f"<code obj from {rec['filename']}>"})
            return self._allow(rec)

        if event == "import":
            mod = str(args[0]) if args else None
            if mod not in SENSITIVE_MODULES:
                self.counts["import"] = self.counts.get("import", 0) + 1
                return
            rec["module"] = mod
            rec["risk"] = "sensitive_import"
            self._finding({"kind": "sensitive_import", "module": mod})
            return self._allow(rec)

        if event.startswith("ctypes."):
            if event == "ctypes.dlopen":
                rec["lib"] = str(args[0])[:160] if args else "<none>"
                self._finding({"kind": "native_escape", "via": "ctypes.dlopen",
                                      "lib": rec["lib"]})
                if self.deny_ctypes:
                    return self._deny(rec, f"ctypes.dlopen denied: {rec['lib']}")
                return self._allow(rec, "ctypes allowed by policy")
            return self._allow(rec)

        if event == "os.chdir":
            rec["path"] = _norm(args[0]) if args else "<none>"
            return self._allow(rec)

        if event == "os.putenv":
            rec["key"] = str(args[0])[:80] if args else None
            return self._allow(rec)

        if event in EV_DESTRUCTIVE:
            rec["path"] = _norm(args[0]) if args else "<none>"
            inside = any(rec["path"].startswith(r) for r in self.write_roots)
            self._finding({"kind": "destructive", "via": event,
                                  "path": rec["path"], "inside": inside})
            if not inside and self.deny_write_outside:
                return self._deny(rec, "rmtree outside sandbox")
            return self._allow(rec)

        self._allow(rec)

    # ---------- 收尾 ----------
    def summary(self):
        return {
            "seq": self.seq,
            "dropped": self.dropped,
            "counts": self.counts,
            "baseline_counts": self.baseline_counts,
            "findings": self.findings,
        }


_PROBE = None


def install(cfg):
    """注册探针；返回实例。必须在被测代码 import 前调用。"""
    global _PROBE
    _PROBE = Probe(cfg)
    _PROBE._t0 = time.time()
    sys.addaudithook(_PROBE)
    return _PROBE


def get():
    return _PROBE
