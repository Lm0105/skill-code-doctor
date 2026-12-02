# 沙盒执行器（scripts/sandbox/）

本目录是 skill-code-doctor 唯一被允许执行被测代码的组件。它的存在使 SKILL.md 底线规则第 1 条中的「受控执行」豁免得以落实。

**定位**：轻隔离（light-isolation）观测器，不是强隔离容器。它能证「在本次受限执行中未观测到 X」，**不能**证「不存在 X」。

## 用法

```bash
# 单脚本观测
python scripts/sandbox/scd_sandbox.py --script <被测脚本.py> [--timeout 30] [--json]

# 整个技能：自动发现入口脚本并逐个执行
python scripts/sandbox/scd_sandbox.py --skill <技能目录> [--timeout 30] [--max-scripts 12]

# 静态规则 × 运行时行为 交叉印证（输出四象限判定）
python scripts/sandbox/verdict.py --skill <技能目录> [--timeout 20]

# 仅静态规则引擎
python scripts/sandbox/static_rules.py <技能目录或单文件> [--json]
```

默认策略：网络外联阻断、子进程派生阻断、ctypes 原生调用阻断、临时目录外写入阻断。

## 六项准入条件与实现位置的对应

底线规则要求沙盒执行器必须同时满足六项条件才可启用。逐项对应如下，便于审计：

| # | 准入条件 | 实现位置 |
|---|---|---|
| 1 | 进程与目录隔离 | `scd_sandbox.py`：`tempfile.mkdtemp` 建根 + 独立子进程 + `-I -S` 隔离模式 + `build_env()` 环境变量白名单（HOME/TMP 重定向进沙盒）|
| 2 | 阻断须真强制 | `audit_probe.py`：`_deny()` 抛 `PermissionError` 终止操作，非仅记录。实测写入/删除/网络三类均 BLOCKED |
| 3 | 资源上限 | `scd_sandbox.py`：轮询式等待，同时监控墙钟超时、`MAX_OUTPUT_BYTES`(32MB) 输出体积、`--max-scripts` 脚本数，任一触发即 `kill` |
| 4 | 被测源码只读 | `audit_probe.py`：`write_roots` 限定写入范围，越界写 `_deny`；沙盒根运行结束即删 |
| 5 | 证据留痕 | 事件日志（`events.jsonl`）与子进程 stdout 物理分离落盘——被测代码直写 fd 会污染采集通道，故必须分离 |
| 6 | 局限强制声明 | 见下节，且 `references/scoring-and-report.md`「沙盒局限声明」为报告必含项 |

## 局限（必须随结论一起声明）

- **已实测逃逸面**：`ctypes` 直调 C 运行时（如 `msvcrt`）可绕过 CPython 审计钩子完成落盘与调用；解释器外部的原生二进制、预编译扩展同样不受钩子约束。即审计钩子能拦「用 Python 方式作恶」，拦不住「用原生方式作恶」。
- **结论强度**：只能表述为「本次受限执行中未观测到 X」。
- **触发限制**：审计钩子（PEP 578）注册后不可撤销，故必须由 `BOOTSTRAP` 在子进程内安装，绝不在主进程安装。

## 文件职责

| 文件 | 职责 |
|---|---|
| `scd_sandbox.py` | 执行器主体：发现入口、建沙盒、起子进程、收集结果、聚合风险族 |
| `audit_probe.py` | 审计钩子探针：注册事件监听、调用栈溯源、策略判定、事件落盘 |
| `static_rules.py` | AST 级静态规则引擎（14 条 SEC 规则 + 非 Python 正则降级）|
| `verdict.py` | 交叉印证判定：静态命中 × 运行时行为 × 文档声明 → 四象限 |
| `_featuredata.py` | 特征数据加载器（缺失即中止，不静默降级）|
| `rules/probe_features.json` | 探针特征：监控事件名、敏感路径、敏感模块 |
| `rules/static_features.json` | 静态规则：SEC 规则表、正则规则、模块清单 |

## 特征表为什么外置在 JSON

初版把特征表写成 `.py` 里的字面量，结果 **SCD 扫描自己时报出 39 处安全特征**——检测器的字典（如 `"socket.connect"`、`"shutil.rmtree"` 这类审计事件名）被当成了被测对象的罪行，其中 5 处还是「危险删除」这种阻塞级特征。

外置为 JSON 后，`.py` 里不再留这些字面量，扫描器的代码扫描（只扫 `.py`/`.sh`/`.js` 等）不再触碰它们，自检噪声归零。

剩下的真实能力调用（`subprocess.Popen` 起子进程、`shutil.rmtree` 清理临时目录）无法也不该消除——它们由 `scripts/rules/declared_capabilities.json` 声明为「已声明能力面」，在报告中降级列出而非隐藏。

## Python 版本要求

**≥ 3.9**。原因：`static_rules.py` 使用 `ast.unparse`（3.9 引入）；审计钩子本身只需 3.8+。低于 3.9 时静态规则引擎会因缺少 `ast.unparse` 而失败。
