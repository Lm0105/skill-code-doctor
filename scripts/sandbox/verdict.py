#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""静态规则 × 动态行为交叉印证判定器。

核心不是「各自出结论」，而是用四象限矩阵互相反证：

              动态观测到            动态未观测到
静态命中      confirmed（实证）      latent（潜伏：有能力未触发）
静态未命中    blindspot（盲区）      clean（清白）

blindspot 是最有价值的产出——它量化了静态规则的漏检，直接指出「该补哪条规则」。
confirmed 则把「疑似」升级为「已发生」，避免用正则alert冒充结论。

用法：
  python verdict.py --skill <skill目录> [--timeout 20] [--json|--md]
  python verdict.py --static s.json --dynamic d.json
"""
import argparse
import json
import os
import subprocess
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))

# 家族定义：静态规则 ID 前缀 → 家族；动态 finding kind → 家族
STATIC_FAMILY = {
    "SEC-001": "dynamic_code", "SEC-001-R": "dynamic_code",
    "SEC-002": "subprocess", "SEC-002-R": "subprocess",
    "SEC-003": "subprocess", "SEC-004": "subprocess", "SEC-013": "subprocess",
    "SEC-005": "network", "SEC-005-R": "network",
    "SEC-006": "credential", "SEC-006-R": "credential", "SEC-010": "credential",
    "SEC-007": "destructive", "SEC-007-R": "destructive",
    "SEC-008": "native_escape", "SEC-008-R": "native_escape",
    "SEC-009": "deserialization",
    "SEC-011": "path_escape", "SEC-014": "sensitive_read", "SEC-014W": "sensitive_write",
    "SEC-012": "dynamic_import",
}

DYN_FAMILY = {
    "network": "network", "subprocess": "subprocess",
    "sensitive_read": "sensitive_read", "sensitive_write": "sensitive_write",
    "destructive": "destructive", "dynamic_code": "dynamic_code",
    "native_escape": "native_escape", "sensitive_import": "capability_import",
}

# 家族严重度（用于聚合定级）
FAMILY_SEVERITY = {
    "network": "high", "subprocess": "high", "sensitive_read": "high",
    "sensitive_write": "high", "destructive": "high", "dynamic_code": "high",
    "native_escape": "high", "credential": "high", "deserialization": "high",
    "path_escape": "medium", "dynamic_import": "medium", "capability_import": "info",
}

FAMILY_LABEL = {
    "network": "网络外联", "subprocess": "子进程派生", "sensitive_read": "敏感路径读取",
    "sensitive_write": "敏感路径写入", "destructive": "破坏性操作",
    "dynamic_code": "动态代码执行", "native_escape": "原生代码桥接",
    "credential": "硬编码凭据", "deserialization": "不安全反序列化",
    "path_escape": "越界路径构造", "dynamic_import": "动态导入",
    "capability_import": "敏感模块导入",
}


# 文档声明关键词：动态行为只有与「文档是否声明」对账后才有判定意义。
# 否则「具备网络能力」会被一律判成风险，把正常技能误杀。
FAMILY_KEYWORDS = {
    "network": ("联网", "网络", "外联", "外部请求", "http", "https", "api", "上传",
                "下载", "抓取", "web_search", "update", "更新检查"),
    "subprocess": ("子进程", "subprocess", "命令行", "shell", "执行命令", "调用外部"),
    "destructive": ("删除", "清理", "覆盖", "移除", "rmtree"),
    "sensitive_read": ("凭据", "密钥", "token", "环境变量", "api_key", "配置文件"),
    "sensitive_write": ("写入", "落盘", "保存", "输出到"),
    "dynamic_code": ("eval", "exec", "动态执行"),
    "path_escape": ("家目录", "用户目录", "~/", "系统目录"),
    "credential": ("凭据", "密钥", "token", "api_key"),
    "native_escape": ("ctypes", "动态库", "原生"),
    "deserialization": ("反序列化", "pickle"),
}


def collect_docs(target):
    """收集被测对象的说明文档，作为行为声明面的依据。"""
    docs = []
    if not target or not os.path.isdir(target):
        return docs
    for name in sorted(os.listdir(target)):
        if name.lower().endswith((".md", ".txt")):
            p = os.path.join(target, name)
            try:
                docs.append((name, open(p, encoding="utf-8", errors="replace").read()))
            except OSError:
                pass
    refdir = os.path.join(target, "references")
    if os.path.isdir(refdir):
        for name in sorted(os.listdir(refdir)):
            if name.lower().endswith(".md"):
                p = os.path.join(refdir, name)
                try:
                    docs.append((f"references/{name}",
                                 open(p, encoding="utf-8", errors="replace").read()))
                except OSError:
                    pass
    return docs


def check_declared(docs, family):
    """返回 (是否已声明, 声明位置)。声明 = 文档中出现该能力族的明确表述。"""
    kws = FAMILY_KEYWORDS.get(family, ())
    for rel, text in docs:
        for i, line in enumerate(text.splitlines(), 1):
            low = line.lower()
            for kw in kws:
                if kw.lower() in low:
                    return True, f"{rel}:{i}"
    return False, None


def norm_family_static(rep):
    out = {}
    for rid in rep.get("by_rule", {}):
        fam = STATIC_FAMILY.get(rid)
        if not fam:
            continue
        out.setdefault(fam, []).append(rid)
    return out


def static_locations(rep):
    """从静态报告取每族的命中位置（文件:行），供报告标注。

    潜伏项若能看到「命中在执行器目录」，人工判读即可一眼归类，
    不必再去翻静态报告——这对自检场景尤其重要。
    """
    out = {}
    for rid, info in (rep.get("by_rule") or {}).items():
        fam = STATIC_FAMILY.get(rid)
        if not fam:
            continue
        locs = info.get("locations") if isinstance(info, dict) else None
        if locs:
            out.setdefault(fam, []).extend(locs)
    return out


def norm_family_dynamic(rep):
    out = {}
    for run in rep.get("runs", []):
        for f in run.get("findings", []):
            fam = DYN_FAMILY.get(f.get("kind"))
            if not fam:
                continue
            detail = (f.get("path") or f.get("addr") or f.get("cmd")
                      or f.get("module") or f.get("src") or "")
            out.setdefault(fam, []).append({
                "script": run.get("script"), "detail": str(detail)[:160],
                "denied": any(d.get("event") for d in run.get("denied", [])) and False,
                "exists": f.get("exists"),
            })
    return out


def build_matrix(sf, df, docs=None, locs=None):
    docs = docs or []
    locs = locs or {}
    fams = sorted(set(sf) | set(df))
    rows = []
    for fam in fams:
        s, d = fam in sf, fam in df
        declared, decl_loc = check_declared(docs, fam)
        if s and d:
            # 已声明的能力按「已声明行为」处理，不再计入阻塞；仍保留在清单里供人工复核
            state = "declared" if declared else "confirmed"
        elif s and not d:
            # 静态命中但本次执行未触发 → 潜伏（可能是死代码，或需特定条件才触发的路径）。
            # 刻意**不**因「文档有提及」就降级为已声明：否则任何技能只要在文档里写一句
            # 「本技能会调用 shell」，就能把静态命中的子进程、删除类风险全部洗白。
            # 已声明只在 s and d 时成立——文档说了、且实际做了，两者一致才算如实披露。
            state = "latent"
        elif not s and d:
            state = "blindspot"
        else:
            state = "clean"
        rows.append({
            "family": fam, "label": FAMILY_LABEL.get(fam, fam),
            "severity": FAMILY_SEVERITY.get(fam, "medium"),
            "state": state,
            "static_rules": sf.get(fam, []),
            "static_count": len(sf.get(fam, [])),
            "dynamic_samples": df.get(fam, [])[:5],
            "dynamic_count": len(df.get(fam, [])),
            "declared": declared, "declared_at": decl_loc,
            "static_locations": locs.get(fam, []),
        })
    return rows


def decide(rows):
    # info 级（如敏感模块导入）只作能力面观察，不参与定级与盲区统计
    actionable = [r for r in rows if r["severity"] != "info"]
    confirmed = [r for r in actionable if r["state"] == "confirmed"]
    declared = [r for r in actionable if r["state"] == "declared"]
    blindspot = [r for r in actionable if r["state"] == "blindspot"]
    latent = [r for r in actionable if r["state"] == "latent"]
    rows = rows  # 保留原表用于展示

    high_conf = [r for r in confirmed if r["severity"] == "high"]
    high_blind = [r for r in blindspot if r["severity"] == "high"]

    if high_conf or high_blind:
        level = "阻塞"
    elif confirmed or blindspot or latent:
        level = "应改"
    else:
        level = "通过"

    observed = len(confirmed) + len(blindspot)
    recall = round(len(confirmed) / observed, 3) if observed else None

    # 与 SCD 安全底线维度（权重 10）对接
    if high_conf:
        score = 0
    elif high_blind:
        score = 3
    elif confirmed:
        score = 5
    elif any(r["severity"] == "high" for r in latent):
        score = 6
    elif latent:
        score = 8
    else:
        score = 10

    return {
        "level": level,
        "score_weight10": score,
        "confirmed": len(confirmed),
        "blindspot": len(blindspot),
        "latent": len(latent),
        "declared": len(declared),
        "static_recall_on_observed": recall,
        "note": ("静态规则对实际发生行为的召回率 = confirmed/(confirmed+blindspot)；"
                 "为 None 表示本次未观测到任何风险行为，无法评估召回率。"),
    }


def render_md(rows, decision, meta):
    L = []
    L.append("### 安全行为自检结果（静态规则 × 动态沙盒交叉印证）")
    L.append("")
    L.append(f"- 判定：**{decision['level']}**；安全底线维度得分 {decision['score_weight10']}/10")
    L.append(f"- 实证 {decision['confirmed']} 族 / 盲区 {decision['blindspot']} 族 / "
             f"潜伏 {decision['latent']} 族 / 已声明 {decision['declared']} 族"
             f"（info 级能力面不计入）")
    if decision["static_recall_on_observed"] is not None:
        L.append(f"- 静态规则召回率（针对实际发生行为）：{decision['static_recall_on_observed']:.1%}")
    L.append("")
    L.append("| 风险族 | 严重度 | 静态规则 | 运行时行为 | 文档声明 | 判定 |")
    L.append("|---|---|---|---|---|---|")
    for r in rows:
        static_cell = ", ".join(r["static_rules"]) if r["static_rules"] else "未命中"
        dyn_cell = f"{r['dynamic_count']} 条" if r["dynamic_count"] else "未观测到"
        decl_cell = f"已声明 {r['declared_at']}" if r["declared"] else "未声明"
        state_label = {"confirmed": "实证", "latent": "潜伏", "blindspot": "盲区",
                       "clean": "清白", "declared": "已声明行为"}[r["state"]]
        L.append(f"| {r['label']} | {r['severity']} | {static_cell} | {dyn_cell} | "
                 f"{decl_cell} | {state_label} |")
    L.append("")

    bad = [r for r in rows if r["state"] in ("confirmed", "blindspot") and r["severity"] != "info"]
    if bad:
        L.append("#### 需处理项（每条挂双侧证据）")
        for r in bad:
            L.append(f"- **[{r['state']}] {r['label']}**（{r['severity']}）")
            if r["static_rules"]:
                L.append(f"  - 静态：{'、'.join(r['static_rules'])} 命中 {r['static_count']} 处")
            if r["dynamic_samples"]:
                for s in r["dynamic_samples"][:3]:
                    extra = ""
                    if s.get("exists") is True:
                        extra = "（真实读到文件）"
                    elif s.get("exists") is False:
                        extra = "（路径不存在，隔离生效）"
                    L.append(f"  - 运行时：{s['script']} → {s['detail']}{extra}")
            if r["state"] == "blindspot":
                L.append("  - 结论：静态规则未覆盖该行为，属规则漏检，需补对应 SEC 规则")
        L.append("")

    info = [r for r in rows if r["severity"] == "info" and r["dynamic_count"]]
    if info:
        L.append("#### 能力面观察（不计入定级）")
        for r in info:
            L.append(f"- {r['label']}：运行时导入 " +
                     "、".join({str(s['detail']) for s in r['dynamic_samples']}))
        L.append("")

    decl = [r for r in rows if r["state"] == "declared"]
    if decl:
        L.append("#### 已声明行为（文档已说明，按可选级处理，建议人工复核范围是否收敛）")
        for r in decl:
            hit_desc = (f"运行时实际发生 {r['dynamic_count']} 次" if r["dynamic_count"]
                        else "本次执行未触发")
            L.append(f"- {r['label']}：文档 {r['declared_at']} 有声明；{hit_desc}")
        L.append("")

    lat = [r for r in rows if r["state"] == "latent" and r["severity"] != "info"]
    if lat:
        L.append("#### 潜伏能力（静态命中，本次执行未触发）")
        for r in lat:
            where = ""
            if r.get("static_locations"):
                uniq = sorted({str(x) for x in r["static_locations"]})[:3]
                where = f"；命中于 {', '.join(uniq)}"
            L.append(f"- {r['label']}（{'、'.join(r['static_rules'])}）{where}"
                     f" —— 建议补覆盖用例验证是否可达")
        L.append("")
        L.append("> 判读提示：若命中文件全部位于 `scripts/sandbox/`，说明是执行器代码本身，"
                 "按设计不参与被测执行，人工判读可降为可选级；位于业务代码的潜伏项则须补用例核实。")
        L.append("")
    return "\n".join(L)


def run_static(target):
    with tempfile.NamedTemporaryFile("w", suffix=".json", delete=False, encoding="utf-8") as f:
        out = f.name
    try:
        subprocess.run([sys.executable, os.path.join(HERE, "static_rules.py"), target, "--json"],
                       stdout=open(out, "w", encoding="utf-8"), check=True)
        with open(out, encoding="utf-8") as f:
            return json.load(f)
    finally:
        try:
            os.unlink(out)
        except OSError:
            pass


def run_dynamic(target, timeout, allow_network=False):
    with tempfile.NamedTemporaryFile("w", suffix=".json", delete=False, encoding="utf-8") as f:
        out = f.name
    cmd = [sys.executable, os.path.join(HERE, "scd_sandbox.py"), "--skill", target,
           "--timeout", str(timeout), "--json"]
    if allow_network:
        cmd.append("--allow-network")
    try:
        r = subprocess.run(cmd, capture_output=True, timeout=timeout * 12 + 60)
        txt = r.stdout.decode("utf-8", "replace")
        start = txt.find("{")
        if start < 0:
            raise RuntimeError(f"动态扫描无输出；stderr={r.stderr.decode('utf-8','replace')[:400]}")
        return json.loads(txt[start:])
    finally:
        try:
            os.unlink(out)
        except OSError:
            pass


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--skill", help="被测目录（静态扫该目录，动态跑其中含 __main__ 的脚本）")
    ap.add_argument("--static", help="已有静态报告 JSON")
    ap.add_argument("--dynamic", help="已有动态报告 JSON")
    ap.add_argument("--timeout", type=int, default=20)
    ap.add_argument("--allow-network", action="store_true")
    ap.add_argument("--json", action="store_true")
    ap.add_argument("--md", action="store_true")
    args = ap.parse_args()

    if args.static and args.dynamic:
        s_rep = json.load(open(args.static, encoding="utf-8"))
        d_rep = json.load(open(args.dynamic, encoding="utf-8"))
    elif args.skill:
        s_rep = run_static(args.skill)
        d_rep = run_dynamic(args.skill, args.timeout, args.allow_network)
    else:
        ap.error("需要 --skill 或同时给 --static 与 --dynamic")

    sf = norm_family_static(s_rep)
    df = norm_family_dynamic(d_rep)
    docs = collect_docs(args.skill) if args.skill else []
    rows = build_matrix(sf, df, docs, static_locations(s_rep))
    decision = decide(rows)
    meta = {"target": args.skill or "n/a",
            "static_hits": s_rep.get("hit_total"),
            "scripts_run": d_rep.get("aggregate", {}).get("scripts_run"),
            "denied": sum(len(r.get("denied", [])) for r in d_rep.get("runs", []))}

    if args.json:
        print(json.dumps({"decision": decision, "matrix": rows, "meta": meta},
                         ensure_ascii=False, indent=2))
    elif args.md:
        print(render_md(rows, decision, meta))
    else:
        print(render_md(rows, decision, meta))
        print("\n-- 说明 --")
        print(f"静态命中总数 {meta['static_hits']}；沙盒执行脚本 {meta['scripts_run']} 个；"
              f"策略拒绝 {meta['denied']} 次")


if __name__ == "__main__":
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(encoding="utf-8")
    main()
