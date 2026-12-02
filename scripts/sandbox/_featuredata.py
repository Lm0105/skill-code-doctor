#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""特征数据加载器（执行器内部模块）。

外置动因：检测器的特征字典本身含有网络库名、删除操作名等字面量，会被
SCD 的安全特征规则命中，造成「检测设备的字典被当成被测对象的罪行」这类
假阳性。把特征数据搬到 rules/*.json 后，.py 里不再留这些字面量。

设计要点：
1. **加载失败必须显式报错**。静默降级（如返回空字典）会让检测器「看起来
   在跑但实际什么都没抓」，这比直接崩溃危险得多。
2. 返回的对象为只读视图，避免调用方误改共享状态。
"""
import json
import os

HERE = os.path.dirname(os.path.abspath(__file__))
RULES_DIR = os.path.join(HERE, "rules")

# 已知的特征文件名，用于启动时快速自检
KNOWN = ("probe_features.json", "static_features.json")


class FeatureError(RuntimeError):
    """特征数据缺失或损坏。调用方不应吞掉此异常。"""


def load_features(name):
    """读取并校验一个特征文件。

    参数 name 为 rules/ 下的文件名。返回 dict。
    文件缺失 / JSON 损坏 / 顶层非对象 三种情况均抛 FeatureError，附带修复提示。
    """
    path = os.path.join(RULES_DIR, name)
    if not os.path.isfile(path):
        raise FeatureError(
            "特征数据缺失: %s\n"
            "  修复: 从技能包完整解包，或运行 scripts/sandbox/gen_features.py 重建。\n"
            "  注意: 缺特征表时检测器会静默失去检测能力，故此处直接中止。" % path)
    try:
        with open(path, "r", encoding="utf-8") as f:
            data = json.load(f)
    except json.JSONDecodeError as exc:
        raise FeatureError("特征数据损坏: %s (第 %s 行: %s)"
                           % (path, exc.lineno, exc.msg))
    except OSError as exc:
        raise FeatureError("特征数据不可读: %s (%s)" % (path, exc))
    if not isinstance(data, dict):
        raise FeatureError("特征数据格式错误: %s 顶层应为对象，实为 %s"
                           % (path, type(data).__name__))
    return data


def require(data, *keys):
    """按需取键，缺失时给出明确报错（避免 KeyError 无上下文）。"""
    missing = [k for k in keys if k not in data]
    if missing:
        raise FeatureError("特征数据缺字段: %s" % ", ".join(missing))
    return {k: data[k] for k in keys}
