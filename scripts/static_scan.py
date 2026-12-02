#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""skill-code-doctor 静态扫描器：为代码工程体检收集计数类证据。

只读分析，不修改、不运行被测 skill 的任何代码。
用法: python static_scan.py <skill_dir> [--json]
输出: 人类可读证据报告（--json 时输出 JSON）。
"""
import argparse
import hashlib
import json
import os
import re
import sys

CODE_EXTS = {".py", ".sh", ".bash", ".ps1", ".js", ".ts", ".node"}
TEXT_EXTS = CODE_EXTS | {".md", ".txt", ".json", ".yaml", ".yml", ".csv"}

# 安装残留示例文件（skill-creator init 模板产物）
LEFTOVER_FILES = {"example.py", "example_asset.txt", "api_reference.md", "example.md"}

# 安全底线入口级特征（仅提示，深度扫描交给 skill-safety-vetter）。
# 特征表外置在 rules/scan_patterns.json：正则里的网络库名与删除操作名会被本扫描器
# 自身的规则命中，形成「扫描器把自己的字典当成被测对象的罪行」这类自指误报。
# 加载与能力面声明校验统一放在 scan_support.py，兼以控制本文件体量。
try:
    from scan_support import (load_scan_patterns, load_declaration,
                              split_by_declaration)
except ImportError:  # 被作为模块从他处导入时，补齐同目录搜索路径
    sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
    from scan_support import (load_scan_patterns, load_declaration,
                              split_by_declaration)

SECURITY_PATTERNS = load_scan_patterns()

WINDOWS = 8          # 重复代码块滑窗行数
MIN_CODE_LINE = 4    # 有效代码行最小长度（字符，去空白后）


def is_code(path):
    return os.path.splitext(path)[1].lower() in CODE_EXTS


def read_text(path):
    for enc in ("utf-8-sig", "utf-8", "gbk", "latin-1"):
        try:
            with open(path, "r", encoding=enc) as f:
                return f.read()
        except UnicodeDecodeError:
            continue
        except OSError:
            return None
    return None


def walk_files(root):
    out = []
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = [d for d in dirnames if d not in {".git", "__pycache__", "node_modules"}]
        for name in filenames:
            if os.path.splitext(name)[1].lower() in TEXT_EXTS or name == "SKILL.md":
                out.append(os.path.join(dirpath, name))
    return sorted(out)


def parse_front_matter(text):
    if not text.startswith("---"):
        return {}, False
    parts = text.split("---", 2)
    if len(parts) < 3:
        return {}, False
    fields = {}
    for line in parts[1].splitlines():
        m = re.match(r"^([A-Za-z_][\w-]*)\s*:\s*(.*)$", line.strip())
        if m:
            fields[m.group(1)] = m.group(2).strip()
    return fields, True


def non_trivial_lines(text):
    out = []
    for i, raw in enumerate(text.splitlines(), 1):
        line = raw.strip()
        if not line or line.startswith("#") or len(line) < MIN_CODE_LINE:
            continue
        norm = re.sub(r"\s+", " ", line)
        out.append((i, norm))
    return out


def find_duplicates(files_text):
    """滑窗哈希找跨文件/文件内重复代码块。返回 {block_hash: [(file, start_line, [lines])]}"""
    seen = {}
    result = {}
    for rel, text in files_text.items():
        if not is_code(rel):
            continue
        lines = non_trivial_lines(text)
        for idx in range(len(lines) - WINDOWS + 1):
            window = lines[idx:idx + WINDOWS]
            # 窗口必须连续（行号递增 1 才算同一代码块）
            contiguous = all(window[j + 1][0] - window[j][0] == 1 for j in range(WINDOWS - 1))
            if not contiguous:
                continue
            blob = "\n".join(n for _, n in window)
            h = hashlib.md5(blob.encode("utf-8")).hexdigest()
            entry = (rel, window[0][0], blob)
            seen.setdefault(h, []).append(entry)
    for h, entries in seen.items():
        files = sorted({e[0] for e in entries})
        starts = [e[1] for e in entries]
        # 报告条件：跨文件重复，或同文件内存在不重叠的重复窗口
        cross_file = len(files) >= 2
        same_file_nonoverlap = len(files) == 1 and len(starts) >= 2 and (
            max(starts) - min(starts) >= WINDOWS)
        if cross_file or same_file_nonoverlap:
            result[h] = entries
    return result


def scan_file(rel, text, base):
    info = {
        "file": rel,
        "lines": text.count("\n") + (1 if text and not text.endswith("\n") else 0),
        "bytes": len(text.encode("utf-8")),
    }
    if is_code(rel):
        code_lines = non_trivial_lines(text)
        info["code_lines"] = len(code_lines)
        max_indent = 0
        for raw in text.splitlines():
            stripped = raw.rstrip()
            if not stripped.strip():
                continue
            indent = (len(stripped) - len(stripped.lstrip(" \t")))
            indent = indent // 4 + indent % 4
            max_indent = max(max_indent, indent)
        info["max_indent_levels"] = max_indent
        info["has_error_handling"] = bool(re.search(r"\b(try|except|catch|trap|\|\s*Err)\b", text))
        info["functions"] = len(re.findall(r"^\s*(def |function |fn |func )", text, re.M))
    if rel.lower().endswith("skill.md"):
        fm, ok = parse_front_matter(text)
        body = text
        if ok:
            body = text.split("---", 2)[2]
        info["front_matter"] = fm
        info["front_matter_ok"] = ok
        info["body_chars"] = len(body)
        info["body_words"] = len(re.findall(r"\S+", body))
        info["todo_placeholders"] = len(re.findall(r"\[TODO|TODO:|FIXME|待补[:：]", text))
        info["headings"] = len(re.findall(r"^#{1,6}\s", body, re.M))
        info["leftover_todos"] = re.findall(r"(?:\[TODO|TODO:|FIXME)[^\n]{0,60}", text)[:10]
    # 安全特征（仅入口级提示；只扫代码文件，.md 文档中的描述性提及不算）
    hits = []
    if is_code(rel):
        for pat, label in SECURITY_PATTERNS:
            for m in re.finditer(pat, text, re.I):
                line_no = text[:m.start()].count("\n") + 1
                hits.append({"type": label, "file": rel, "line": line_no})
    info["security_hits"] = hits
    return info


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("skill_dir")
    ap.add_argument("--json", action="store_true")
    args = ap.parse_args()

    root = os.path.abspath(args.skill_dir)
    if not os.path.isdir(root):
        print(json.dumps({"error": f"目录不存在: {root}"}, ensure_ascii=False))
        sys.exit(1)

    files = walk_files(root)
    files_text = {}
    for p in files:
        rel = os.path.relpath(p, root).replace("\\", "/")
        t = read_text(p)
        if t is not None:
            files_text[rel] = t

    scanned = [scan_file(rel, t, root) for rel, t in files_text.items()]
    dups = find_duplicates(files_text)
    leftovers = [rel for rel in files_text if os.path.basename(rel) in LEFTOVER_FILES]
    skill_md = next((s for s in scanned if s["file"].lower() == "skill.md"), None)

    # 目录结构摘要
    dirs = sorted({os.path.dirname(rel) for rel in files_text})
    # 单文件巨石检测：仅 1 个代码文件且 >300 行
    code_files = [s for s in scanned if is_code(s["file"])]
    monolith = (len(code_files) == 1 and code_files[0].get("code_lines", 0) > 300)

    decl, decl_status = load_declaration(root, skill_md)
    all_hits = [h for s in scanned for h in s.get("security_hits", [])]
    undeclared_hits, declared_hits = split_by_declaration(all_hits, decl)

    report = {
        "skill_dir": root,
        "file_count": len(files_text),
        "dirs": dirs,
        "files": scanned,
        "duplicates": [
            {"files": sorted({e[0] for e in entries}), "window": WINDOWS,
             "sample": entries[0][2][:200], "locations": [{"file": e[0], "line": e[1]} for e in entries]}
            for entries in dups.values()
        ],
        "leftover_examples": leftovers,
        "monolith_suspect": bool(monolith),
        "skill_md_summary": {
            k: skill_md[k] for k in ("front_matter", "front_matter_ok", "body_words", "body_chars",
                                     "todo_placeholders", "headings", "leftover_todos")
        } if skill_md else None,
        "security_hits": all_hits,
        "capability_declaration": {
            "status": decl_status,
            "undeclared_count": len(undeclared_hits),
            "declared_count": len(declared_hits),
            "declared_items": [
                {"type": h["type"], "file": h["file"], "line": h["line"],
                 "capability": h.get("declared_capability", "")}
                for h in declared_hits
            ],
        },
    }

    if args.json:
        print(json.dumps(report, ensure_ascii=False, indent=2))
        return

    # 人类可读输出
    out = []
    out.append(f"== skill-code-doctor 静态扫描: {root}")
    out.append(f"文件数: {report['file_count']}  目录: {', '.join(dirs) or '(根目录)'}")
    if skill_md:
        fm = skill_md["front_matter"]
        out.append(f"SKILL.md: 正文 {skill_md['body_words']} 词 / {skill_md['body_chars']} 字符, "
                   f"front matter {'完整' if skill_md['front_matter_ok'] else '缺失或格式错误'}, "
                   f"字段: {', '.join(fm.keys()) or '无'}")
        out.append(f"  TODO/占位残留: {skill_md['todo_placeholders']}  标题数: {skill_md['headings']}")
        for t in skill_md["leftover_todos"]:
            out.append(f"  [TODO] {t}")
    out.append("-- 文件清单 --")
    for s in scanned:
        extra = ""
        if "code_lines" in s:
            extra = (f", 代码行 {s['code_lines']}, 函数 {s['functions']}, "
                     f"最深嵌套 {s['max_indent_levels']} 层, "
                     f"错误处理 {'有' if s['has_error_handling'] else '无'}")
        out.append(f"  {s['file']}: {s['lines']} 行 / {s['bytes']}B{extra}")
    if report["duplicates"]:
        out.append(f"-- 疑似重复代码块: {len(report['duplicates'])} 处 --")
        for d in report["duplicates"][:10]:
            locs = "; ".join(f"{l['file']}:{l['line']}" for l in d["locations"])
            out.append(f"  {locs}")
    else:
        out.append("-- 疑似重复代码块: 无 --")
    if report["leftover_examples"]:
        out.append(f"-- 模板残留文件: {', '.join(report['leftover_examples'])}")
    if monolith:
        out.append("-- [架构] 疑似单文件巨石（唯一代码文件超 300 行）--")
    cap_decl = report["capability_declaration"]
    if undeclared_hits:
        out.append(f"-- 安全入口级特征: {len(undeclared_hits)} 处（提示，需人工判读）--")
        for h in undeclared_hits[:15]:
            out.append(f"  [{h['type']}] {h['file']}:{h['line']}")
    if declared_hits:
        out.append(f"-- 已声明能力面: {len(declared_hits)} 处（不计入风险计数，"
                   f"须人工复核声明是否合理）--")
        out.append(f"   声明状态: {cap_decl['status']}")
        for h in declared_hits[:15]:
            out.append(f"  [{h['type']}] {h['file']}:{h['line']}"
                       f"  <- 能力 {h.get('declared_capability', '')}")
    if not all_hits:
        out.append("-- 安全入口级特征: 无 --")
    print("\n".join(out))


if __name__ == "__main__":
    if sys.stdout and hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(encoding="utf-8")
        sys.stderr.reconfigure(encoding="utf-8")
    main()
