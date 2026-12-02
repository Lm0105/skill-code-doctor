#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""static_scan 的支撑层：特征表加载 + 能力面声明校验。

为什么独立成模块：
1. **控制主扫描器体量**。static_scan.py 曾是本技能唯一的代码文件，加上这些逻辑
   后会越过 300 行单文件巨石阈值——体检工具自己犯巨石问题不可接受。
2. **职责分离**。主扫描器只管遍历与取证；配置加载、声明校验属支撑层，
   改动频率与影响面都不同。

外置特征表的原因见 rules/scan_patterns.json 的 _note。
"""
import json
import os
import sys

# 主扫描器的安全特征表位置（相对技能根）
SCAN_PATTERNS_REL = os.path.join("rules", "scan_patterns.json")

# 能力面声明位置（相对技能根）
DECLARED_CAPS_REL = "scripts/rules/declared_capabilities.json"

# 可被声明降级的命中类型 -> 声明中的能力键。
# 硬编码凭据与动态执行刻意不在表内：前者是明确红线，后者无法用「检测需要」正当化。
CAP_TYPE_MAP = {
    "外联网络请求": "network",
    "subprocess 调用": "subprocess",
    "危险删除命令": "destructive",
}


def load_scan_patterns():
    """加载入口级特征表。

    缺失即中止：用空特征表继续扫描会交出一份「未发现安全风险」的假报告，
    比直接失败危险得多。技能包完整性由安装流程保证，此处只负责不静默。
    """
    here = os.path.dirname(os.path.abspath(__file__))
    path = os.path.join(here, SCAN_PATTERNS_REL)
    try:
        with open(path, "r", encoding="utf-8") as f:
            data = json.load(f)
    except FileNotFoundError:
        sys.stderr.write(
            "[static_scan] 特征表缺失: %s\n"
            "  技能包不完整，请重新安装 skill-code-doctor。\n"
            "  说明: 以空特征表继续扫描会得出「未发现风险」的假结论，故此处中止。\n" % path)
        sys.exit(2)
    except (OSError, ValueError) as exc:
        sys.stderr.write("[static_scan] 特征表不可读: %s (%s)\n" % (path, exc))
        sys.exit(2)
    pats = data.get("security_patterns") if isinstance(data, dict) else None
    if not isinstance(pats, list) or not pats:
        sys.stderr.write("[static_scan] 特征表格式错误: %s\n" % path)
        sys.exit(2)
    return [(str(p), str(label)) for p, label in pats]


def declared_owner(skill_md):
    """取被测技能的标识，用于校验声明归属。"""
    if not skill_md:
        return None
    fm = skill_md.get("front_matter") or {}
    return fm.get("slug") or fm.get("name")


def load_declaration(root, skill_md):
    """读取执行器能力面声明，返回 (声明或 None, 状态说明)。

    拒绝不等于报错——被测对象可能根本没有沙盒执行器，这是正常情况。
    但三种拒绝情形都要留痕，便于人工核查。
    """
    path = os.path.join(root, DECLARED_CAPS_REL)
    if not os.path.isfile(path):
        return None, "未提供声明（纯静态体检）"
    try:
        with open(path, "r", encoding="utf-8") as f:
            decl = json.load(f)
    except (OSError, ValueError) as exc:
        return None, "声明文件不可读，已忽略: %s" % exc
    if not isinstance(decl, dict):
        return None, "声明文件格式错误，已忽略（顶层非对象）"
    owner = decl.get("declared_by")
    actual = declared_owner(skill_md)
    if not owner or owner != actual:
        return None, ("声明被拒绝: declared_by=%r 与目录标识=%r 不一致"
                      "（防外部技能自带声明洗白）" % (owner, actual))
    return decl, "已生效（declared_by=%s）" % owner


def split_by_declaration(hits, decl):
    """把命中分为「未声明」与「已声明能力面」两组。

    已声明项仅降级（不计入风险计数），但仍须在报告中列出——静默消除等于
    给检测器开后门，违反「特征命中须人工判读」原则。
    """
    if not decl:
        for h in hits:
            h["declared"] = False
        return hits, []
    paths = decl.get("paths") or []
    caps = decl.get("capabilities") or {}
    never = set(decl.get("never_exempt") or [])
    undeclared, declared = [], []
    for h in hits:
        cap = CAP_TYPE_MAP.get(h.get("type"))
        in_scope = any(str(h.get("file", "")).startswith(str(p)) for p in paths)
        ok = bool(cap and cap in caps and in_scope and h.get("type") not in never)
        h["declared"] = ok
        if ok:
            h["declared_capability"] = cap
            declared.append(h)
        else:
            undeclared.append(h)
    return undeclared, declared
