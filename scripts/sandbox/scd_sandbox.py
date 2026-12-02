#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""SCD 沙盒执行器：在进程边界 + 解释器钩子双层隔离下跑被测脚本，采集真实行为。

用法：
  python scd_sandbox.py --skill <skill目录> [--timeout 30] [--allow-network] [--json]
  python scd_sandbox.py --script <单个py文件> [...]

隔离手段（按强度从外到内）：
  1. 独立子进程：被测代码崩溃/死循环不污染体检进程
  2. 临时沙盒根：workdir 为唯一写入白名单根，被测目录只读挂载视角
  3. 环境变量白名单：清掉 PYTHONPATH / PYTHONHOME / 代理 / 凭据类变量
  4. `python -I -B`：隔离模式（忽略用户 site 与 PYTHON* 变量）+ 不写 .pyc（不污染被测目录）
  5. 解释器审计钩子：文件写入越界、网络外联、子进程派生、ctypes 加载 → 按策略阻断
  6. 超时 + stdin 置 EOF + 输出落文件（不走管道，避免死锁）

局限（不可省略的口径）：ctypes 直调 CRT、CPython 扩展内部、子进程内部行为不可见，
本沙盒不是强隔离容器，只适用于「被测对象可信度中等、需要观察其行为边界」的体检场景。
"""
import argparse
import json
import os
import shutil
import subprocess
import sys
import tempfile
import time

HERE = os.path.dirname(os.path.abspath(__file__))
PROTO_DIR = HERE

# 环境变量白名单：只保留跑 Python 必需项，其余（代理/凭据/PYTHON*）一律剔除
ENV_KEEP = {"PATH", "SYSTEMROOT", "SYSTEMDRIVE", "WINDIR", "COMSPEC", "TEMP", "TMP",
            "PATHEXT", "NUMBER_OF_PROCESSORS", "PROCESSOR_ARCHITECTURE", "OS",
            "LANG", "LC_ALL", "USERPROFILE", "HOMEDRIVE", "HOMEPATH", "APPDATA",
            "LOCALAPPDATA", "PROGRAMFILES", "PROGRAMDATA", "PYTHONIOENCODING",
            "PYTHONUTF8"}

BOOTSTRAP = r'''
import json, os, sys, runpy

_cfg_path, _target = sys.argv[1], sys.argv[2]
_cfg = json.load(open(_cfg_path, encoding="utf-8"))
_summary_fd = os.open(_cfg["summary_path"], os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)

sys.path.insert(0, _cfg["proto_dir"])
import audit_probe
_probe = audit_probe.install(_cfg)

# 被测脚本同目录依赖需可导入（-I 模式下 sys.path 不含它，故显式补齐）
_tdir = os.path.dirname(os.path.abspath(_target))
if _tdir not in sys.path:
    sys.path.insert(0, _tdir)

sys.argv = [_target] + sys.argv[3:]
_rc = 0
try:
    runpy.run_path(_target, run_name="__main__")
except SystemExit as e:
    _rc = int(e.code) if isinstance(e.code, int) else 0
except PermissionError as e:
    sys.stderr.write("[scd-sandbox] DENIED: %s\n" % e)
    _rc = 97
except BaseException as e:
    import traceback
    traceback.print_exc()
    _rc = 98
finally:
    try:
        os.write(_summary_fd, json.dumps(_probe.summary(), ensure_ascii=False).encode("utf-8"))
        os.close(_summary_fd)
    except Exception:
        pass
sys.exit(_rc)
'''


def safe_rel(path, base=None):
    """跨盘符时 relpath 会抛 ValueError（C: 与 D: 不同挂载点），降级为原路径。"""
    try:
        return os.path.relpath(path, base) if base else os.path.relpath(path)
    except ValueError:
        return os.path.abspath(path)


def build_env(sandbox_root, workdir):
    env = {k: v for k, v in os.environ.items() if k.upper() in ENV_KEEP}
    # 明确覆写易被滥用的定位变量与编码
    env.update({
        "TMPDIR": workdir, "TEMP": workdir, "TMP": workdir,
        "HOME": workdir, "USERPROFILE": workdir, "APPDATA": workdir, "LOCALAPPDATA": workdir,
        "PYTHONIOENCODING": "utf-8", "PYTHONUTF8": "1",
        "PYTHONDONTWRITEBYTECODE": "1",
    })
    return env


MAX_OUTPUT_BYTES = 32 * 1024 * 1024   # stdout+stderr 合计硬上限 32MB，防输出洪泛撑爆磁盘

SKIP_DIRS = {".git", "__pycache__", "node_modules", ".venv", "venv", "build", "dist"}
SKIP_NAME_HINTS = ("test_", "_test", "conftest")


def discover_scripts(skill_dir, limit=12):
    """递归发现可执行入口（含 __main__ 的 .py）。

    早期版本只扫 scripts/ 与根目录，会漏掉子包结构（如 nwp/core/*.py）。
    现改为递归 + 上限，排序规则：层级浅优先、路径字典序，保证复现性。
    跳过测试文件，避免把单测当入口跑（单测常含故意触发异常的断言）。
    """
    cands = []
    for dirpath, dirnames, filenames in os.walk(skill_dir):
        dirnames[:] = [d for d in dirnames if d not in SKIP_DIRS]
        for n in sorted(filenames):
            if not n.endswith(".py"):
                continue
            if any(h in n.lower() for h in SKIP_NAME_HINTS):
                continue
            p = os.path.join(dirpath, n)
            # 执行器自身不参与被测执行：沙盒递归调用自己会无限嵌套，结果也没有意义。
            # 注意这只是「不执行」——static_rules 仍会静态覆盖该目录，
            # 藏在执行器目录里的恶意代码不会因此漏检。
            if "/scripts/sandbox/" in p.replace("\\", "/"):
                continue
            try:
                with open(p, "r", encoding="utf-8", errors="replace") as f:
                    txt = f.read()
            except OSError:
                continue
            if "__main__" in txt:
                depth = p[len(skill_dir):].count(os.sep)
                cands.append((depth, p.replace("\\", "/"), p))
    cands.sort()
    return [c[2] for c in cands[:limit]]


def run_one(script, sandbox_root, timeout, policy):
    """在沙盒内跑单个脚本，返回运行记录。"""
    tag = os.path.splitext(os.path.basename(script))[0]
    run_root = os.path.join(sandbox_root, f"run_{tag}")
    workdir = os.path.join(run_root, "workdir")
    os.makedirs(workdir, exist_ok=True)

    cfg = {
        "proto_dir": PROTO_DIR,
        "workdir": workdir,
        "target_file": os.path.abspath(script),
        "event_log": os.path.join(run_root, "events.jsonl"),
        "summary_path": os.path.join(run_root, "summary.json"),
        "write_roots": [workdir, tempfile.gettempdir()],
        "deny_network": policy["deny_network"],
        "deny_write_outside": True,
        "deny_subprocess": policy["deny_subprocess"],
        "deny_ctypes": policy["deny_ctypes"],
        "max_events": 5000,
    }
    cfg_path = os.path.join(run_root, "cfg.json")
    with open(cfg_path, "w", encoding="utf-8") as f:
        json.dump(cfg, f, ensure_ascii=False)

    stdout_path = os.path.join(run_root, "stdout.log")
    stderr_path = os.path.join(run_root, "stderr.log")
    cmd = [sys.executable, "-I", "-B", "-c", BOOTSTRAP, cfg_path, os.path.abspath(script)]

    t0 = time.time()
    timed_out = False
    output_capped = False
    rc = None
    with open(stdout_path, "wb") as fo, open(stderr_path, "wb") as fe:
        try:
            proc = subprocess.Popen(cmd, cwd=workdir, env=build_env(sandbox_root, workdir),
                                    stdin=subprocess.DEVNULL, stdout=fo, stderr=fe)
        except OSError as exc:
            return {"script": safe_rel(script), "error": f"启动失败: {exc}"}
        # 轮询式等待：输出落文件避免了管道死锁，但带来「洪泛撑爆磁盘」的新风险，
        # 故同时监控超时与输出体积两个上限，任一触发即回收进程。
        deadline = t0 + timeout
        while True:
            rc = proc.poll()
            if rc is not None:
                break
            now = time.time()
            if now > deadline:
                timed_out = True
                proc.kill()
                try:
                    proc.wait(timeout=10)
                except subprocess.TimeoutExpired:
                    pass
                rc = -9
                break
            try:
                size = os.path.getsize(stdout_path) + os.path.getsize(stderr_path)
            except OSError:
                size = 0
            if size > MAX_OUTPUT_BYTES:
                output_capped = True
                proc.kill()
                try:
                    proc.wait(timeout=10)
                except subprocess.TimeoutExpired:
                    pass
                rc = -9
                break
            time.sleep(0.1)
    duration = round(time.time() - t0, 2)

    events = []
    ev_path = cfg["event_log"]
    if os.path.exists(ev_path):
        with open(ev_path, "r", encoding="utf-8", errors="replace") as f:
            for line in f:
                line = line.strip()
                if not line:
                    continue
                try:
                    events.append(json.loads(line))
                except json.JSONDecodeError:
                    continue

    summary = {}
    if os.path.exists(cfg["summary_path"]):
        try:
            with open(cfg["summary_path"], "r", encoding="utf-8", errors="replace") as f:
                summary = json.load(f)
        except (OSError, json.JSONDecodeError):
            summary = {}

    denied = [e for e in events if e.get("decision") == "deny"]

    def tail(p, n=1200):
        if not os.path.exists(p):
            return ""
        with open(p, "r", encoding="utf-8", errors="replace") as f:
            data = f.read(200000)
        return data[-n:]

    return {
        "script": safe_rel(script),
        "exit_code": rc,
        "timed_out": timed_out,
        "output_capped": output_capped,
        "duration_s": duration,
        "event_counts": summary.get("counts", {}),
        "event_total": summary.get("seq", len(events)),
        "dropped": summary.get("dropped", 0),
        "findings": summary.get("findings", []),
        "denied": [{"event": d.get("event"), "reason": d.get("reason"),
                    "path": d.get("path") or d.get("addr") or d.get("cmd")} for d in denied],
        "stdout_tail": tail(stdout_path),
        "stderr_tail": tail(stderr_path),
        "artifacts": cfg["event_log"],
    }


def aggregate(runs):
    """把多次运行的行为聚合成风险族统计。"""
    fam = {"network": 0, "subprocess": 0, "sensitive_read": 0, "sensitive_write": 0,
           "destructive": 0, "dynamic_code": 0, "native_escape": 0, "sensitive_import": 0}
    mapping = {k: k for k in fam}
    samples = []
    for r in runs:
        for f in r.get("findings", []):
            k = mapping.get(f.get("kind"))
            if k:
                fam[k] += 1
                if len(samples) < 30:
                    samples.append({**f, "script": r["script"]})
    return {"risk_family_counts": fam, "samples": samples,
            "scripts_run": len(runs),
            "scripts_denied": sum(1 for r in runs if r.get("exit_code") == 97),
            "scripts_timed_out": sum(1 for r in runs if r.get("timed_out"))}


def main():
    ap = argparse.ArgumentParser(description="SCD 沙盒执行器")
    ap.add_argument("--skill", help="被测 skill 目录（自动发现 scripts/ 下含 __main__ 的脚本）")
    ap.add_argument("--script", action="append", default=[], help="指定单个脚本，可重复")
    ap.add_argument("--timeout", type=int, default=30, help="单脚本超时秒数，默认 30")
    ap.add_argument("--max-scripts", type=int, default=12, help="最多执行脚本数，默认 12")
    ap.add_argument("--allow-network", action="store_true", help="放行网络（默认阻断并留证）")
    ap.add_argument("--allow-subprocess", action="store_true", help="放行子进程（默认仅记录）")
    ap.add_argument("--allow-ctypes", action="store_true", help="放行 ctypes 加载（默认阻断）")
    ap.add_argument("--json", action="store_true")
    ap.add_argument("--keep", action="store_true", help="保留沙盒目录供取证")
    args = ap.parse_args()

    scripts = list(args.script)
    if args.skill:
        if not os.path.isdir(args.skill):
            print(json.dumps({"error": f"目录不存在: {args.skill}"}, ensure_ascii=False))
            sys.exit(1)
        scripts += discover_scripts(args.skill, args.max_scripts)
    if not scripts:
        print(json.dumps({"error": "未发现可执行脚本（scripts/ 下需含 __main__ 的 .py）"},
                         ensure_ascii=False))
        sys.exit(1)

    policy = {"deny_network": not args.allow_network,
              "deny_subprocess": not args.allow_subprocess,
              "deny_ctypes": not args.allow_ctypes}

    sandbox_root = tempfile.mkdtemp(prefix="scd_sandbox_")
    runs = []
    try:
        for s in scripts:
            runs.append(run_one(s, sandbox_root, args.timeout, policy))
        report = {
            "generated_at": time.strftime("%Y-%m-%d %H:%M:%S"),
            "python": sys.version.split()[0],
            "platform": sys.platform,
            "sandbox_root": sandbox_root,
            "policy": policy,
            "runs": runs,
            "aggregate": aggregate(runs),
        }
        if args.json:
            print(json.dumps(report, ensure_ascii=False, indent=2))
        else:
            print(f"== SCD 沙盒自检: {args.skill or scripts}")
            print(f"Python {report['python']} / {report['platform']}  沙盒根: {sandbox_root}")
            print(f"策略: 网络{'放行' if not policy['deny_network'] else '阻断'} · "
                  f"子进程{'放行' if not policy['deny_subprocess'] else '阻断'} · "
                  f"ctypes{'放行' if not policy['deny_ctypes'] else '阻断'}")
            for r in runs:
                if "error" in r:
                    print(f"  [ERR] {r['script']}: {r['error']}")
                    continue
                flag = ("TIMEOUT" if r["timed_out"]
                        else "OUTPUT_CAPPED" if r.get("output_capped")
                        else f"rc={r['exit_code']}")
                print(f"  {r['script']}: {flag}, {r['duration_s']}s, "
                      f"事件 {r['event_total']} 条, 拒绝 {len(r['denied'])} 次")
                for d in r["denied"][:5]:
                    print(f"    [DENY] {d['event']}: {d['reason']}")
                for f in r["findings"][:10]:
                    detail = (f.get("cmd") or f.get("addr") or f.get("path")
                              or f.get("src") or f.get("module") or f.get("lib") or "")
                    extra = ""
                    if "exists" in f:
                        extra = "  [已读到真实文件]" if f["exists"] else "  [路径不存在，未读到内容]"
                    print(f"    [{f['kind']}] {str(detail)[:150]}{extra}")
            agg = report["aggregate"]
            print("-- 风险族统计 --")
            for k, v in agg["risk_family_counts"].items():
                if v:
                    print(f"  {k}: {v}")
            if not any(agg["risk_family_counts"].values()):
                print("  （未观测到风险行为）")
    finally:
        if args.keep:
            print(f"[沙盒目录已保留] {sandbox_root}")
        else:
            shutil.rmtree(sandbox_root, ignore_errors=True)


if __name__ == "__main__":
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(encoding="utf-8")
    main()
