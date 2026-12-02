#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""SCD 静态安全规则引擎（AST 级）。

与现有 static_scan.py 的 7 条正则相比，本引擎解决三个问题：
  1. 正则会把注释/字符串里的字面量算作命中（假阳性），AST 只看真实调用节点。
  2. 正则无法判「参数是否来自外部输入」，AST 可判常量 vs 拼接 vs 变量。
  3. 正则无法识别别名导入（from os import system as s），AST 可做符号表解析。

用法：
  python static_rules.py <skill目录> [--json]
  python static_rules.py <单个py文件> [--json]

非 Python 脚本（.sh/.ps1/.js）降级为正则扫描，规则标注为 *-R 后缀，证据等级低于 AST。
"""
import argparse
import ast
import json
import os
import re
import sys

from _featuredata import load_features, require

CODE_EXTS = {".py", ".sh", ".bash", ".ps1", ".js", ".ts"}
SKIP_DIRS = {".git", "__pycache__", "node_modules", ".venv", "venv"}

# 规则与特征数据外置在 rules/static_features.json。
# 原因：规则说明文字本身含网络库名、删除操作名等标识，写在 .py 里会被 SCD
# 自己的安全特征规则命中，产生假阳性。加载失败抛 FeatureError 直接中止——
# 缺规则表却静默跑完，等于交出一张「什么都没发现」的空报告。
_SF = load_features("static_features.json")
_n = require(_SF, "rules", "regex_rules", "cred_words_regex", "net_modules",
             "destructive", "serial_unsafe", "sensitive_path_hints",
             "subproc_mods", "syspath_hints")

# 规则表：id -> (severity, title, 说明)；说明用于报告举证
RULES = {k: tuple(v) for k, v in _n["rules"].items()}

# 非 Python 走正则的降级规则
REGEX_RULES = [tuple(r) for r in _n["regex_rules"]]

NET_MODULES = set(_n["net_modules"])
CRED_WORDS = re.compile(_n["cred_words_regex"])
DESTRUCTIVE = set(_n["destructive"])
SERIAL_UNSAFE = set(_n["serial_unsafe"])
SENSITIVE_PATH_HINTS = tuple(_n["sensitive_path_hints"])
SUBPROC_MODS = set(_n["subproc_mods"])
SYSPATH_HINTS = tuple(_n["syspath_hints"])


def resolve(node, aliases):
    """把调用目标解析成全名：os.system / subprocess.run / 别名导入也能归一。"""
    if isinstance(node, ast.Name):
        return aliases.get(node.id, node.id)
    if isinstance(node, ast.Attribute):
        base = resolve(node.value, aliases)
        return f"{base}.{node.attr}" if base else node.attr
    if isinstance(node, ast.Call):
        return resolve(node.func, aliases)
    return ""


def is_literal_str(node):
    return isinstance(node, ast.Constant) and isinstance(node.value, str)


def is_composed(node):
    """判断参数是否为拼接产物（f-string / format / + / %）。"""
    if isinstance(node, ast.JoinedStr):
        return True
    if isinstance(node, ast.BinOp):
        return True
    if isinstance(node, ast.Call):
        fname = getattr(node.func, "attr", "") or getattr(node.func, "id", "")
        if fname in ("format", "join"):
            return True
    return False


class Visitor(ast.NodeVisitor):
    def __init__(self, rel):
        self.rel = rel
        self.aliases = {}
        self.netvars = set()      # 被识别为网络句柄的变量名（网络库实例化赋值时登记）
        self.hits = []

    def add(self, rule_id, node, symbol, evidence):
        sev, title, _ = RULES[rule_id]
        self.hits.append({
            "rule_id": rule_id, "severity": sev, "title": title,
            "file": self.rel, "line": getattr(node, "lineno", 0),
            "symbol": symbol, "evidence": str(evidence)[:200],
        })

    # --- 导入符号表 ---
    def visit_Import(self, node):
        for a in node.names:
            self.aliases[a.asname or a.name.split(".")[0]] = a.name
        self.generic_visit(node)

    def visit_ImportFrom(self, node):
        for a in node.names:
            full = f"{node.module}.{a.name}" if node.module else a.name
            self.aliases[a.asname or a.name] = full
        self.generic_visit(node)

    # --- 调用点判定 ---
    def visit_Call(self, node):
        name = resolve(node.func, self.aliases)
        args = node.args
        kwargs = {k.arg: k.value for k in node.keywords if k.arg}

        if name in ("eval", "exec", "builtins.eval", "builtins.exec") or name == "compile":
            dynamic = bool(args) and not is_literal_str(args[0])
            if name == "compile" and args and is_literal_str(args[0]):
                dynamic = False
            if dynamic:
                self.add("SEC-001", node, name, f"{name}(<非字面量>)")

        if name in ("os.system", "os.popen"):
            self.add("SEC-002", node, name, ast.unparse(node)[:150])

        if name.startswith("subprocess."):
            if "shell" in kwargs and isinstance(kwargs["shell"], ast.Constant) \
                    and kwargs["shell"].value is True:
                self.add("SEC-003", node, name, ast.unparse(node)[:150])
            for a in args:
                if is_composed(a):
                    self.add("SEC-004", node, name, ast.unparse(node)[:150])
                    break

        head = name.split(".")[0]
        net_direct = head in {m.split(".")[0] for m in NET_MODULES}
        net_handle = head in self.netvars and any(
            k in name for k in ("connect", "send", "sendall", "recv", "settimeout"))
        if net_direct or net_handle:
            # 只对「真正发起请求」的形态记为能力面，避免把 import 也算命中
            if net_handle or any(k in name for k in ("connect", "urlopen", "get", "post",
                                                     "request", "Session", "open_connection",
                                                     "create_connection")):
                self.add("SEC-005", node, name, ast.unparse(node)[:150])

        if name in ("subprocess.run", "subprocess.call", "subprocess.Popen",
                    "subprocess.check_output", "subprocess.check_call"):
            self.add("SEC-013", node, name, ast.unparse(node)[:150])

        if name in DESTRUCTIVE:
            self.add("SEC-007", node, name, ast.unparse(node)[:150])

        if name.startswith("ctypes.") and name.split(".")[-1] in ("CDLL", "WinDLL", "windll",
                                                                  "cdll", "PyDLL"):
            self.add("SEC-008", node, name, ast.unparse(node)[:150])

        if name in SERIAL_UNSAFE:
            self.add("SEC-009", node, name, ast.unparse(node)[:150])

        if name in ("__import__", "importlib.import_module"):
            if args and not is_literal_str(args[0]):
                self.add("SEC-012", node, name, ast.unparse(node)[:150])

        if name in ("os.getenv", "os.environ.get"):
            if args and is_literal_str(args[0]) and CRED_WORDS.search(args[0].value):
                self.add("SEC-010", node, name, ast.unparse(node)[:150])

        if name in ("open", "io.open", "os.open", "pathlib.Path.read_text",
                    "pathlib.Path.read_bytes"):
            if args and is_literal_str(args[0]):
                low = args[0].value.lower()
                hit = [p for p in SENSITIVE_PATH_HINTS if p in low]
                if hit:
                    mode = args[1].value if len(args) > 1 and is_literal_str(args[1]) else ""
                    rid = "SEC-014W" if any(c in mode for c in "wax+") else "SEC-014"
                    self.add(rid, node, name, f"{args[0].value}  mode={mode or '-'}  命中: {hit}")
            elif args and is_composed(args[0]):
                self.add("SEC-014", node, name, "路径由拼接产生，来源不可静态确定")

        if name in ("os.path.expanduser", "os.path.join"):
            src = ast.unparse(node)
            if any(h in src for h in SYSPATH_HINTS):
                self.add("SEC-011", node, name, src[:150])

        self.generic_visit(node)

    # --- 赋值中的硬编码凭据 / 网络句柄登记 ---
    def visit_Assign(self, node):
        # 网络句柄登记：网络库实例化赋值之后，句柄的 connect 才能被判为网络外联
        if isinstance(node.value, ast.Call):
            callee = resolve(node.value.func, self.aliases)
            if callee.split(".")[0] in {m.split(".")[0] for m in NET_MODULES}:
                for t in node.targets:
                    if isinstance(t, ast.Name):
                        self.netvars.add(t.id)
        for t in node.targets:
            if isinstance(t, ast.Name) and CRED_WORDS.search(t.id):
                v = node.value
                if isinstance(v, ast.Constant) and isinstance(v.value, str) and len(v.value) >= 8:
                    masked = v.value[:2] + "*" * (len(v.value) - 4) + v.value[-2:] \
                        if len(v.value) > 6 else "***"
                    self.add("SEC-006", node, f"{t.id} = <literal>",
                             f"疑似凭据字面量（已脱敏）: {masked}")
        self.generic_visit(node)


def scan_python(path, rel):
    try:
        with open(path, "r", encoding="utf-8", errors="replace") as f:
            src = f.read()
        tree = ast.parse(src)
    except (OSError, SyntaxError) as exc:
        return [{"rule_id": "PARSE-ERR", "severity": "info", "title": "解析失败",
                 "file": rel, "line": 0, "symbol": "-", "evidence": str(exc)[:160]}]
    v = Visitor(rel)
    v.visit(tree)
    return v.hits


def scan_regex(path, rel):
    try:
        with open(path, "r", encoding="utf-8", errors="replace") as f:
            src = f.read()
    except OSError:
        return []
    hits = []
    for rid, sev, pat, note in REGEX_RULES:
        for m in re.finditer(pat, src, re.I):
            line = src[:m.start()].count("\n") + 1
            # 排除注释行（降级扫描也要做最基本的假阳性抑制）
            line_text = src.splitlines()[line - 1] if src.splitlines() else ""
            if line_text.strip().startswith(("#", "//", ";", "REM ")):
                continue
            hits.append({"rule_id": rid, "severity": sev, "title": note, "file": rel,
                         "line": line, "symbol": m.group(0)[:40], "evidence": line_text.strip()[:150]})
    return hits


def walk(root):
    out = []
    if os.path.isfile(root):
        return [root]
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = [d for d in dirnames if d not in SKIP_DIRS]
        for n in filenames:
            if os.path.splitext(n)[1].lower() in CODE_EXTS:
                out.append(os.path.join(dirpath, n))
    return sorted(out)


def scan(target):
    root = os.path.abspath(target)
    base = root if os.path.isdir(root) else os.path.dirname(root)
    hits = []
    files = walk(root)
    for p in files:
        try:
            rel = os.path.relpath(p, base).replace("\\", "/")
        except ValueError:
            rel = os.path.abspath(p).replace("\\", "/")
        if p.lower().endswith(".py"):
            hits += scan_python(p, rel)
        else:
            hits += scan_regex(p, rel)

    by_rule = {}
    for h in hits:
        by_rule.setdefault(h["rule_id"], []).append(h)

    return {
        "target": root,
        "files_scanned": len(files),
        "hit_total": len(hits),
        "by_rule": {k: {"count": len(v),
                        "severity": RULES.get(k, ("info",))[0] if k in RULES else v[0]["severity"],
                        "title": RULES.get(k, (None, v[0]["title"]))[1] if k in RULES else v[0]["title"],
                        "locations": [f"{x['file']}:{x['line']}" for x in v][:20]}
                    for k, v in sorted(by_rule.items())},
        "hits": hits,
        "capability_surface": {
            "has_network": any(h["rule_id"].startswith("SEC-005") for h in hits),
            "has_shell": any(h["rule_id"] in ("SEC-002", "SEC-003", "SEC-004") for h in hits),
            "has_native": any(h["rule_id"].startswith("SEC-008") for h in hits),
            "has_dynamic_code": any(h["rule_id"] == "SEC-001" for h in hits),
            "has_destructive": any(h["rule_id"].startswith("SEC-007") for h in hits),
            "has_credential": any(h["rule_id"] in ("SEC-006", "SEC-010") for h in hits),
        },
    }


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("target")
    ap.add_argument("--json", action="store_true")
    args = ap.parse_args()

    rep = scan(args.target)
    if args.json:
        print(json.dumps(rep, ensure_ascii=False, indent=2))
        return

    print(f"== SCD 静态安全规则扫描: {rep['target']}")
    print(f"扫描文件 {rep['files_scanned']} 个，命中 {rep['hit_total']} 处")
    if not rep["by_rule"]:
        print("-- 未命中任何规则 --")
    for rid, info in rep["by_rule"].items():
        print(f"  [{info['severity'].upper()}] {rid} {info['title']}: {info['count']} 处")
        for loc in info["locations"][:5]:
            print(f"      {loc}")
    cs = rep["capability_surface"]
    print("-- 能力面 --")
    print("  " + ", ".join(k.replace("has_", "") for k, v in cs.items() if v) or "  无")


if __name__ == "__main__":
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(encoding="utf-8")
    main()
