#!/usr/bin/env python3
"""按任务定制的报告字段解析器（unified_report / daily_report / discord_notify 共用）。

背景：此前统一报告用一套全局启发式（daily_report._extract_fields）解析所有脚本输出，
站点字段大量失配（2libra 余额、CloudStudio 机时、agentrouter 余额额度、ai_router USD、
dji 积分变化、workbuddy 算力/能量等），且近期脚本新增的 [diag]/[keepalive]/🔑 SSO 续票/
🧪 跨站触碰/☁️ state 同步等过程行混进卡片正文，信息混乱。

本模块为每个任务注册专属解析器（锚定各自脚本当前的输出格式），统一产出：

    {
      "lines":      [str]        每账号一行紧凑摘要（成功 / 幂等 / 冷却等正常态）
      "fail_lines": [str]        失败账号行（名字 + 原因）
      "error_lines":[str]        错误相关原始行（失败卡正文；无则回退 fail_lines）
      "badges":     [(group, text)]   group ∈ reward/asset/streak/info/summary
      "gains":      [(unit, float)]   数值化奖励（「今日概览」按单位聚合）
      "assets":     [(label, float)]  数值化资产（「今日概览」与昨日归档对比）
      "streak":     int               最高连签天数
      "summary":    str               多账号「成功 X/Y」
    }

未注册脚本回退 fallback_extract()（启发式 + 过程噪音过滤），保证新增站点不炸报告。
"""
from __future__ import annotations

import re
from typing import Any, Dict, List, Tuple

# 数字：容忍千分位/小数
NUM = r"\d[\d,]*(?:\.\d+)?"
_NUM_RE = re.compile(NUM)


def _f(text: str) -> float:
    """'12,345.6' → 12345.6；解析失败返回 0.0。"""
    m = _NUM_RE.search(text or "")
    if not m:
        return 0.0
    try:
        return float(m.group().replace(",", ""))
    except ValueError:
        return 0.0


def _d(text: str) -> str:
    """保留千分位原样的展示值。"""
    m = _NUM_RE.search(text or "")
    return m.group() if m else (text or "").strip()


def _clean(text: str, limit: int = 46) -> str:
    """截短过长的状态描述（兑换进度 / 猫咪来信等），压平空白。"""
    text = re.sub(r"\s+", " ", (text or "").strip())
    return text if len(text) <= limit else text[: limit - 1] + "…"


def _int(text: str) -> str:
    """去千分位后按千分位重新格式化（展示统一）。"""
    return f"{int(_f(text)):,}" if _f(text) else _d(text)


# 过程噪音行（兜底过滤用；各专属解析器只认结果行，天然不命中）
_NOISE_RE = re.compile(
    r"^\s*(?:"
    r"\[(?:diag|sched|keepalive|DEBUG|workbuddy)\]"
    r"|▶️|💾|📡|☁️|🔖|🧪|🆕|🔑|📦|🧩"
    r"|TRAVEL_EVENT"
    r"|🔄 (?:Refresh Token|账号|服务器自动延长|缓存)"
    r"|✅ 账号 #\d+ 成功刷新令牌"
    r"|📜 最近交易明细"
    r"|⚠️ .*持久化失败"
    r")"
)

# 错误关键词（失败卡正文筛选 + 兜底扫描）
_ERROR_KW = ("失败", "失效", "异常", "错误", "401", "403", "超时", "无法", "Traceback")


def _new_result() -> Dict[str, Any]:
    return {
        "lines": [],
        "fail_lines": [],
        "error_lines": [],
        "badges": [],
        "gains": [],
        "assets": [],
        "streak": 0,
        "summary": "",
    }


class _Block:
    """多账号块式输出的累积器（extractor 结束时统一落成字符串行）。"""

    def __init__(self, name: str):
        self.name = name
        self.parts: List[str] = []

    def flush(self, res: Dict[str, Any]) -> None:
        if self.parts:
            res["lines"].append(_acc_line(self.name, self.parts))


def _acc_line(name: str, parts: List[str]) -> str:
    """把账号名与各段摘要拼成一行（用 " · " 连接，空段丢弃）。"""
    segs = [p for p in (s.strip() for s in parts) if p]
    return (f"{name}  " if name else "") + " · ".join(segs)


def _finalize(res: Dict[str, Any]) -> None:
    """兜底：既没有账号摘要行也没有错误行时，做一次降噪错误扫描。"""
    if not res["error_lines"] and not res["fail_lines"]:
        for raw in (res.get("_output") or "").splitlines():
            ln = raw.strip()
            if (
                ln
                and not _NOISE_RE.match(ln)
                and not ln.startswith(("🎉", "✅"))
                and any(kw in ln for kw in _ERROR_KW)
            ):
                res["error_lines"].append(ln)
    res.pop("_output", None)


def _add_summary(res: Dict[str, Any], output: str) -> None:
    """从输出里抓最后的「成功 X/Y」作为汇总；单账号（Y=1）不设 summary。"""
    m = re.findall(r"成功\s+(\d+)\s*/\s*(\d+)", output)
    if m:
        ok, total = m[-1]
        if int(total) > 1:
            res["summary"] = f"成功 {ok}/{total}"
            res["badges"].append(("summary", f"✅ {ok}/{total}"))


# =====================================================================
# 各任务解析器（锚定 scripts/<task>.py 当前 print 格式）
# =====================================================================

def _keepalive_badge(output: str, res: Dict[str, Any]) -> None:
    """把 keepalive 保活结果转成一个 info 徽标（换新带到期日 / 失败）。"""
    if "[keepalive] ✅" in output:
        m = re.search(r"\[keepalive\] ✅ token 已换新并持久化，新 access_token 到期 ([\d-]+)", output)
        res["badges"].append(("info", f"Token已换新{('，到期 ' + m.group(1)) if m else ''}"))
    elif "[keepalive] ⚠️" in output:
        res["badges"].append(("info", "Token换新失败"))


def ex_glados(output: str, res: Dict[str, Any]) -> None:
    """【GLaDOS / Railgun 签到兑换】：📧 账号 块。"""
    cur: Any = None
    for raw in output.splitlines():
        ln = raw.strip()
        m = re.match(r"📧 账号:\s*(.+)", ln)
        if m:
            if cur:
                cur.flush(res)
            acc_name = m.group(1).split(" | ")[0].strip()
            cur = _Block(acc_name)
            continue
        if cur is None:
            continue
        mm = re.search(r"签到状态: 签到成功 \(\+(\d+) 积分\)", ln)
        if mm:
            cur.parts.append(f"+{mm.group(1)}积分")
            res["gains"].append(("积分", _f(mm.group(1))))
            res["badges"].append(("reward", f"+{mm.group(1)} 积分"))
            continue
        if ln.startswith("🔄 签到状态: 今日已签到"):
            cur.parts.append("今日已签")
            continue
        mm = re.search(r"❌ 签到状态: 签到失败 \((.+)\)", ln)
        if mm:
            if cur:
                cur.flush(res)
                cur = None
            res["fail_lines"].append(_acc_line("", [f"签到失败：{_clean(mm.group(1))}"]))
            res["error_lines"].append(ln)
            continue
        mm = re.search(r"📅 剩余天数: (.+)", ln)
        if mm:
            cur.parts.append(f"剩余 {_clean(mm.group(1), 20)}")
            continue
        mm = re.search(r"💰 当前积分: (\d+) 积分", ln)
        if mm:
            cur.parts.append(f"积分 {int(mm.group(1)):,}")
            res["assets"].append(("积分", _f(mm.group(1))))
            continue
        mm = re.search(r"🎯 兑换进度: (.+)", ln)
        if mm:
            cur.parts.append(f"兑换：{_clean(mm.group(1), 40)}")
            res["badges"].append(("info", _clean(mm.group(1), 40)))
    if cur:
        cur.flush(res)
    _add_summary(res, output)


ex_railgun = ex_glados


def ex_bianjie_ai(output: str, res: Dict[str, Any]) -> None:
    """【边界 AI 签到】：[i/N] 用户名：xx，签到成功，已连续签到N天，奖励：X，累计积分：Y。"""
    for raw in output.splitlines():
        m = re.match(r"\[(\d+)/(\d+)\] 用户名：(\S+?)，(.+)$", raw.strip())
        if not m:
            continue
        name, body = m.group(3), m.group(4)
        if "签到失败" in body:
            res["fail_lines"].append(_acc_line(name, [_clean(body)]))
            res["error_lines"].append(raw.strip())
            continue
        parts = []
        mm = re.search(r"已连续签到(\d+)天", body)
        if mm:
            parts.append(f"连签 {mm.group(1)} 天")
            res["streak"] = max(res["streak"], int(mm.group(1)))
            res["badges"].append(("streak", f"连签 {mm.group(1)} 天"))
        if "今日已签到" in body:
            parts.append("今日已签")
        mm = re.search(r"奖励：([^，。]+)", body)
        if mm:
            parts.append(f"奖励 {mm.group(1)}")
            res["badges"].append(("reward", f"+{mm.group(1)}"))
        mm = re.search(r"累计积分：(\d+)", body)
        if mm:
            parts.append(f"积分 {int(mm.group(1)):,}")
            res["assets"].append(("积分", _f(mm.group(1))))
        res["lines"].append(_acc_line(name, parts))
    _add_summary(res, output)


def ex_dji(output: str, res: Dict[str, Any]) -> None:
    """【DJI 大疆社区签到】：【个人信息】块。"""
    cur: Any = None
    for raw in output.splitlines():
        ln = raw.strip()
        m = re.search(r"【个人信息】用户：【(.+?)】 UID：【(.+?)】", ln)
        if m:
            if cur:
                cur.flush(res)
            cur = _Block(m.group(1))
            cur.parts.append(f"UID {m.group(2)}")
            continue
        if cur is None:
            continue
        mm = re.search(r"连签天数：【(\d+)】", ln)
        if mm:
            cur.parts.append(f"连签 {mm.group(1)} 天")
            res["streak"] = max(res["streak"], int(mm.group(1)))
            res["badges"].append(("streak", f"连签 {mm.group(1)} 天"))
            continue
        if "签到失败" in ln:
            if cur:
                cur.flush(res)
                cur = None
            res["fail_lines"].append(_clean(ln))
            res["error_lines"].append(ln)
            continue
        mm = re.search(r"签到：【成功】\s*\+(\d+)", ln)
        if mm:
            cur.parts.append(f"+{mm.group(1)}积分")
            res["gains"].append(("积分", _f(mm.group(1))))
            res["badges"].append(("reward", f"+{mm.group(1)} 积分"))
        elif "签到：【已签到】" in ln:
            cur.parts.append("今日已签")
        mm = re.search(r"他人空间：【成功(\d+)次】", ln)
        if mm:
            cur.parts.append(f"浏览 {mm.group(1)} 篇")
        mm = re.search(r"积分变化：【([^】]*) -> ([^】]*)】", ln)
        if mm:
            cur.parts.append(f"积分 {_d(mm.group(2))}")
            res["assets"].append(("积分", _f(mm.group(2))))
    if cur:
        cur.flush(res)
    _add_summary(res, output)


def ex_monkeycode(output: str, res: Dict[str, Any]) -> None:
    """【MonKeyCode 签到】：[i/N] 用户【xx】签到成功，获得 100 积分 + 💰/⚡ 行（📜 明细跳过）。"""
    cur: Any = None
    in_tx = False
    for raw in output.splitlines():
        ln = raw.strip()
        m = re.match(r"(?:\[(\d+)/(\d+)\] )?用户【(.+?)】(.+)$", ln)
        if m:
            in_tx = False
            if cur:
                cur.flush(res)
            name, body = m.group(3), m.group(4)
            if "签到失败" in body:
                res["fail_lines"].append(_acc_line(name, [_clean(body)]))
                res["error_lines"].append(ln)
                cur = None
                continue
            cur = _Block(name)
            mm = re.search(r"获得 (\d+) 积分", body)
            if mm:
                cur.parts.append(f"+{mm.group(1)}积分")
                res["gains"].append(("积分", _f(mm.group(1))))
                res["badges"].append(("reward", f"+{mm.group(1)} 积分"))
            elif "今日已签到" in body:
                cur.parts.append("今日已签")
            continue
        if cur is None:
            continue
        if ln.startswith("📜"):
            in_tx = True
            continue
        if in_tx:
            continue
        mm = re.search(r"💰 可用余额: ([\d,]+) 积分", ln)
        if mm:
            cur.parts.append(f"余额 {int(mm.group(1).replace(',', '')):,}")
            res["assets"].append(("积分", _f(mm.group(1))))
            continue
        mm = re.search(r"⚡ 每日免费 Token 额度: ([\d,]+) /", ln)
        if mm:
            cur.parts.append(f"免费额度 {_d(mm.group(1))}")
    if cur:
        cur.flush(res)
    _add_summary(res, output)


def ex_moxing_vip(output: str, res: Dict[str, Any]) -> None:
    """【moxing.vip 签到】：单行 用户名：xx 威望: N 软妹币: N ... 签到响应：xxx。"""
    for raw in output.splitlines():
        ln = raw.strip()
        m = re.search(r"用户名：(\S+)", ln)
        if not m:
            continue
        name = m.group(1)
        if "签到失败" in ln:
            res["fail_lines"].append(_acc_line(name, [_clean(ln)]))
            res["error_lines"].append(ln)
            continue
        parts = []
        for label, key in (("软妹币", "软妹币"), ("威望", "威望"), ("交易魔币", "魔币")):
            mm = re.search(label + r"[::]\s*(" + NUM + ")", ln)
            if mm and _f(mm.group(1)) > 0:
                parts.append(f"{key} {_d(mm.group(1))}")
                res["assets"].append((label, _f(mm.group(1))))
        mm = re.search(r"签到响应：(.+)$", ln)
        if mm:
            parts.append(_clean(mm.group(1), 40))
        res["lines"].append(_acc_line(name, parts))
    _add_summary(res, output)


def ex_naixi_forum(output: str, res: Dict[str, Any]) -> None:
    """【奶昔论坛 签到】：[i/N] 用户名：xx | 状态 | 连续签到：N天（累计M天） | 点数：a，经验：b，积分：c。"""
    for raw in output.splitlines():
        m = re.match(r"\[(\d+)/(\d+)\] 用户名：(\S+?) \| (.+)$", raw.strip())
        if not m:
            continue
        name, body = m.group(3), m.group(4)
        if "签到失败" in body:
            res["fail_lines"].append(_acc_line(name, [_clean(body)]))
            res["error_lines"].append(raw.strip())
            continue
        parts = []
        mm = re.search(r"连续签到：(\d+)天（累计(\d+)天）", body)
        if mm:
            parts.append(f"连签 {mm.group(1)} 天（累计 {mm.group(2)}）")
            res["streak"] = max(res["streak"], int(mm.group(1)))
            res["badges"].append(("streak", f"连签 {mm.group(1)} 天"))
        if "签到成功：" in body:
            parts.append("签到成功")
        elif "已签到" in body:
            parts.append("今日已签")
        mm = re.search(r"点数：(\S+)，经验：(\S+)，积分：(\S+)", body)
        if mm:
            parts.append(f"点数 {mm.group(1)} · 经验 {mm.group(2)} · 积分 {mm.group(3)}")
            res["assets"].append(("积分", _f(mm.group(3))))
        res["lines"].append(_acc_line(name, parts))
    _add_summary(res, output)


def ex_sophnet(output: str, res: Dict[str, Any]) -> None:
    """Sophnet：--- 处理第 N 个 --- 块（✅ 状态 / 💰 余额 / 📅 连签行）。"""
    cur: Any = None
    for raw in output.splitlines():
        ln = raw.strip()
        m = re.match(r"--- 处理第 (\d+) 个 Sophnet 账号 ---", ln)
        if m:
            if cur:
                cur.flush(res)
            cur = _Block(f"账号#{m.group(1)}")
            continue
        if cur is None:
            continue
        mm = re.search(r"账号 #\d+ Sophnet 签到成功！", ln)
        if mm:
            cur.parts.append("签到成功")
            continue
        mm = re.search(r"账号 #\d+ Sophnet 今日已完成签到", ln)
        if mm:
            cur.parts.append("今日已签")
            continue
        if "处理失败" in ln:
            if cur:
                cur.flush(res)
                cur = None
            res["fail_lines"].append(_clean(ln))
            res["error_lines"].append(ln)
            continue
        mm = re.search(r"账号 #\d+ 当前 Token 余额: ([\d,]+)", ln)
        if mm:
            cur.parts.append(f"余额 {int(mm.group(1).replace(',', '')):,}")
            res["assets"].append(("Token", _f(mm.group(1))))
            continue
        mm = re.search(r"连续签到: (\d+) 天 \| 累计签到: (\d+) 天", ln)
        if mm:
            cur.parts.append(f"连签 {mm.group(1)} 天（累计 {mm.group(2)}）")
            res["streak"] = max(res["streak"], int(mm.group(1)))
            res["badges"].append(("streak", f"连签 {mm.group(1)} 天"))
    if cur:
        cur.flush(res)
    mm = re.search(r"签到总结[：:]\s*(\d+)/(\d+) 成功", output) or re.search(
        r"签到总结[：:]\s*(\d+)/(\d+) 全部成功", output
    )
    if mm and int(mm.group(2)) > 1:
        res["summary"] = f"成功 {mm.group(1)}/{mm.group(2)}"
        res["badges"].append(("summary", f"✅ {mm.group(1)}/{mm.group(2)}"))


def ex_tencent_cloudstudio(output: str, res: Dict[str, Any]) -> None:
    """Tencent CloudStudio：用户 x {状态} + 机时资源行 + 🔑 SSO 续票行。"""
    for raw in output.splitlines():
        ln = raw.strip()
        m = re.match(
            r"用户 (\S+) (签到成功，获得 " + NUM + r" 机时"
            r"|今日已签到过（本次奖励 " + NUM + r" 机时）"
            r"|今日已签到过)$",
            ln,
        )
        if m:
            name, status = m.group(1), m.group(2)
            parts = []
            mm = re.search(r"(?:获得|本次奖励) (" + NUM + r") 机时", status)
            if mm:
                parts.append(f"+{_d(mm.group(1))}机时")
                res["gains"].append(("机时", _f(mm.group(1))))
                res["badges"].append(("reward", f"+{_d(mm.group(1))} 机时"))
            else:
                parts.append("今日已签")
            res["lines"].append(_acc_line(name, parts))
            continue
        mm = re.search(r"可用资源总计：剩余 (" + NUM + r") / (" + NUM + r") 机时", ln)
        if mm:
            res["lines"].append(f"资源  剩余 {_d(mm.group(1))} / {_d(mm.group(2))} 机时")
            res["assets"].append(("机时", _f(mm.group(1))))
            res["badges"].append(("asset", f"机时 {_d(mm.group(1))}/{_d(mm.group(2))}"))
            continue
        mm = re.match(
            r"• (.+?) \((\d+)个包\): 剩余 (" + NUM + r")/(" + NUM + r") 机时(?:，(\d{4}-\d{2}-\d{2}) 到期)?$",
            ln,
        )
        if mm:
            exp = f"，{mm.group(5)} 到期" if mm.group(5) else ""
            res["lines"].append(f"资源  {mm.group(1)}（{mm.group(2)}包）{_d(mm.group(3))}/{_d(mm.group(4))} 机时{exp}")
            continue
        if ln == "暂无可用资源包":
            res["lines"].append("资源  暂无可用资源包")
            continue
        if "🔑 SSO 主动续票成功" in ln or "🔑 SSO 换票成功" in ln or "🔑 SSO 续期成功" in ln:
            res["badges"].append(("info", "SSO 已续票"))
        elif "🔑 qcloud 授权换票成功" in ln:
            res["badges"].append(("info", "qcloud 已换票"))
        elif "🆕 检测到环境变量" in ln:
            res["badges"].append(("info", "凭据已更新"))
        if any(kw in ln for kw in _ERROR_KW) and not ln.startswith(("✅", "🔔")):
            res["error_lines"].append(ln)
    _add_summary(res, output)


def ex_ugnas_club(output: str, res: Dict[str, Any]) -> None:
    """绿联私有云：积分: N。"""
    for raw in output.splitlines():
        ln = raw.strip()
        if "签到失败" in ln:
            res["fail_lines"].append(_clean(ln))
            res["error_lines"].append(ln)
            continue
        m = re.search(r"积分[::]\s*(" + NUM + ")", ln)
        if m:
            res["lines"].append(_acc_line("账号", [f"积分 {_d(m.group(1))}"]))
            res["assets"].append(("积分", _f(m.group(1))))
    _add_summary(res, output)


def ex_ai_router(output: str, res: Dict[str, Any]) -> None:
    """AI-ROUTER：[i/N] 账号：xx | 签到成功 | 🎁 奖励：$X USD | 💰 资产：$Y USD (可用: $A / 冻结: $F)。"""
    for raw in output.splitlines():
        m = re.match(r"\[(\d+)/(\d+)\] 账号：(.+)$", raw.strip())
        if not m:
            continue
        body = m.group(3)
        name = re.split(r"\s*\|", body)[0].strip()
        if "签到失败" in body:
            res["fail_lines"].append(_acc_line(name, [_clean(body)]))
            res["error_lines"].append(raw.strip())
            continue
        parts = []
        if "签到成功" in body:
            parts.append("签到成功")
        elif "今日已签到过" in body:
            parts.append("今日已签")
        mm = re.search(r"🎁 奖励：\$(" + NUM + r") USD", body)
        if mm:
            parts.append(f"+${_d(mm.group(1))}")
            res["gains"].append(("USD", _f(mm.group(1))))
            res["badges"].append(("reward", f"+${_d(mm.group(1))}"))
        mm = re.search(
            r"💰 资产：\$(" + NUM + r") USD \(可用: \$(" + NUM + r") / 冻结: \$(" + NUM + r")\)", body
        )
        if mm:
            parts.append(f"资产 ${_d(mm.group(1))}（可用{_d(mm.group(2))}）")
            res["assets"].append(("USD", _f(mm.group(1))))
        res["lines"].append(_acc_line(name, parts))
    _add_summary(res, output)


def ex_agentrouter(output: str, res: Dict[str, Any]) -> None:
    """AgentRouter：[i/N] 账号：xx | 签到成功 | 💰 余额额度：N（已用 M）。"""
    for raw in output.splitlines():
        m = re.match(r"\[(\d+)/(\d+)\] 账号：(.+)$", raw.strip())
        if not m:
            continue
        body = m.group(3)
        name = re.split(r"\s*\|", body)[0].strip()
        if "签到失败" in body:
            res["fail_lines"].append(_acc_line(name, [_clean(body)]))
            res["error_lines"].append(raw.strip())
            continue
        parts = []
        if "签到成功" in body:
            parts.append("签到成功")
        elif "今日已签到过" in body:
            parts.append("今日已签")
        mm = re.search(r"余额额度：(" + NUM + r")（已用 (" + NUM + r")）", body)
        if mm:
            parts.append(f"额度 {int(_f(mm.group(1))):,}（已用 {int(_f(mm.group(2))):,}）")
            res["assets"].append(("额度", _f(mm.group(1))))
        res["lines"].append(_acc_line(name, parts))
    _add_summary(res, output)


def ex_juejin(output: str, res: Dict[str, Any]) -> None:
    """掘金社区：👤 用户：【xx】 (UID: xx) + • 签到 / 抽奖 / 沾喜气 / 资产 行。"""
    cur: Any = None
    for raw in output.splitlines():
        ln = raw.strip()
        m = re.search(r"👤 用户：【(.+?)】(?:\s*\(UID:\s*(\S+)\))?", ln)
        if m:
            if cur:
                cur.flush(res)
            cur = _Block(m.group(1))
            continue
        if "签到失败" in ln:
            if cur:
                cur.flush(res)
                cur = None
            res["fail_lines"].append(_clean(ln))
            res["error_lines"].append(ln)
            continue
        if cur is None:
            continue
        mm = re.search(r"• 签到：【(.+?)】(?:\s*连签天数：【(\d+)】天)?(?:\s*\(累计 (\d+) 天\))?(?:\s*\+(\d+)\s*矿石)?", ln)
        if mm:
            status, cont_d, sum_d, gain_ore = mm.group(1), mm.group(2), mm.group(3), mm.group(4)
            if status == "成功":
                if gain_ore:
                    cur.parts.append(f"+{gain_ore}矿石")
                    res["gains"].append(("矿石", _f(gain_ore)))
                    res["badges"].append(("reward", f"+{gain_ore} 矿石"))
                else:
                    cur.parts.append("签到成功")
            elif "已签" in status:
                cur.parts.append("今日已签")
            if cont_d:
                cur.parts.append(f"连签 {cont_d} 天")
                res["streak"] = max(res["streak"], int(cont_d))
                res["badges"].append(("streak", f"连签 {cont_d} 天"))
            continue
        mm = re.search(r"• 免费抽奖：【(.+?)】", ln)
        if mm:
            draw_res = mm.group(1)
            if "抽中" in draw_res:
                cur.parts.append(draw_res)
                m_ore = re.search(r"(\d+)\s*矿石", draw_res)
                if m_ore:
                    res["gains"].append(("矿石", _f(m_ore.group(1))))
                    res["badges"].append(("reward", f"抽奖+{m_ore.group(1)} 矿石"))
            elif "已抽" in draw_res:
                pass
            else:
                cur.parts.append(_clean(draw_res, 20))
            continue
        mm = re.search(r"• 沾喜气：【(.+?)】(?:\s*当前累计幸运值：【(\d+)】)?", ln)
        if mm:
            dip_res, total_l = mm.group(1), mm.group(2)
            if "成功" in dip_res or "+" in dip_res:
                cur.parts.append(dip_res)
            if total_l:
                cur.parts.append(f"幸运值 {total_l}")
            continue
        mm = re.search(r"• 资产：矿石 【(" + NUM + r")】", ln)
        if mm:
            cur.parts.append(f"矿石 {_d(mm.group(1))}")
            res["assets"].append(("矿石", _f(mm.group(1))))
            continue
    if cur:
        cur.flush(res)
    _add_summary(res, output)


def ex_nodeseek(output: str, res: Dict[str, Any]) -> None:
    """NodeSeek：👤 用户: 【xx】 (UID: xx) + • 签到 / 资产 行。"""
    cur: Any = None
    for raw in output.splitlines():
        ln = raw.strip()
        m = re.search(r"👤 用户:\s*【(.+?)】(?:\s*\(UID:\s*(\S+)\))?", ln)
        if m:
            if cur:
                cur.flush(res)
            cur = _Block(m.group(1))
            continue
        if "签到失败" in ln:
            if cur:
                cur.flush(res)
                cur = None
            res["fail_lines"].append(_clean(ln))
            res["error_lines"].append(ln)
            continue
        if cur is None:
            continue
        mm = re.search(r"• 签到:\s*【(.+?)】(?:\s*获得\s*🍗?\s*\+(\d+)\s*鸡腿)?", ln)
        if mm:
            status, gain = mm.group(1), mm.group(2)
            if status == "成功" or gain:
                if gain:
                    cur.parts.append(f"+{gain}鸡腿")
                    res["gains"].append(("鸡腿", _f(gain)))
                    res["badges"].append(("reward", f"+{gain} 鸡腿"))
                else:
                    cur.parts.append("签到成功")
            elif "已签" in status:
                cur.parts.append("今日已签")
            continue
        mm = re.search(r"• 资产:\s*鸡腿\s*【(" + NUM + r")】", ln)
        if mm:
            cur.parts.append(f"鸡腿 {_d(mm.group(1))}")
            res["assets"].append(("鸡腿", _f(mm.group(1))))
            continue
    if cur:
        cur.flush(res)
    _add_summary(res, output)


def ex_aistudio(output: str, res: Dict[str, Any]) -> None:
    """飞桨 AI Studio：👤 用户: 【xx】 (UID: xx) + • 签到 / 算力卡 / 资产 行。"""
    cur: Any = None
    for raw in output.splitlines():
        ln = raw.strip()
        m = re.search(r"👤 用户:\s*【(.+?)】(?:\s*\(UID:\s*(\S+)\))?", ln)
        if m:
            if cur:
                cur.flush(res)
            cur = _Block(m.group(1))
            continue
        if "签到失败" in ln or "失败：" in ln:
            if cur:
                cur.flush(res)
                cur = None
            res["fail_lines"].append(_clean(ln))
            res["error_lines"].append(ln)
            continue
        if cur is None:
            continue
        mm = re.search(r"• 签到:\s*【(.+?)】(?:\s*连签天数:\s*【(\d+)】天)?(?:\s*\+(\d+)\s*积分)?", ln)
        if mm:
            status, streak_d, gain_p = mm.group(1), mm.group(2), mm.group(3)
            if status == "成功":
                if gain_p:
                    cur.parts.append(f"+{gain_p}积分")
                    res["gains"].append(("积分", _f(gain_p)))
                    res["badges"].append(("reward", f"+{gain_p} 积分"))
                else:
                    cur.parts.append("签到成功")
            elif "已签" in status:
                cur.parts.append("今日已签")
            if streak_d:
                cur.parts.append(f"连签 {streak_d} 天")
                res["streak"] = max(res["streak"], int(streak_d))
                res["badges"].append(("streak", f"连签 {streak_d} 天"))
            continue
        mm = re.search(r"• 算力卡:\s*【(.+?)】", ln)
        if mm:
            card_stat = mm.group(1)
            if "+" in card_stat:
                cur.parts.append(f"算力卡 {card_stat}")
                c_gain = re.search(r"\+([\d.]+)", card_stat)
                if c_gain:
                    res["gains"].append(("算力卡", _f(c_gain.group(1))))
                    res["badges"].append(("reward", f"+{c_gain.group(1)}点算力"))
            elif "已" in card_stat or "成功" in card_stat:
                cur.parts.append(f"算力卡 {card_stat}")
            continue
        if ln.startswith("• 资产:"):
            m_pt = re.search(r"积分\s*【(" + NUM + r")】", ln)
            if m_pt:
                cur.parts.append(f"积分 {_d(m_pt.group(1))}")
                res["assets"].append(("积分", _f(m_pt.group(1))))
            m_card = re.search(r"算力卡\s*【([^】]+)】(?:\s*\(([^)]+)\))?", ln)
            if m_card:
                card_val, card_extra = m_card.group(1), m_card.group(2)
                if card_extra:
                    if "⚠️" in card_extra:
                        cur.parts.append(f"算力卡 {card_val}（{card_extra}）")
                        res["badges"].append(("warn", "算力卡即将过期"))
                    else:
                        m_exp = re.search(r"(\d{4}-\d{2}-\d{2})", card_extra)
                        exp_date = m_exp.group(1) if m_exp else card_extra
                        cur.parts.append(f"算力卡 {card_val}（至 {exp_date}）")
                else:
                    cur.parts.append(f"算力卡 {card_val}")
                c_num = re.search(r"([\d.]+)", card_val)
                if c_num:
                    res["assets"].append(("算力卡", _f(c_num.group(1))))
            m_tk = re.search(r"大模型 Token\s*【([^】]+)】", ln)
            if m_tk:
                cur.parts.append(f"Token {m_tk.group(1)}")
                t_num = re.search(r"([\d,]+)", m_tk.group(1))
                if t_num:
                    res["assets"].append(("Tokens", _f(t_num.group(1))))
            continue
    if cur:
        cur.flush(res)
    _add_summary(res, output)


def ex_alipan(output: str, res: Dict[str, Any]) -> None:
    """阿里云盘：👤 用户: 【xx】 (177***109) + • 签到 / 奖励 / 空间 行。"""
    cur: Any = None
    for raw in output.splitlines():
        ln = raw.strip()
        m = re.search(r"👤 用户:\s*【(.+?)】(?:\s*\(([^)]+)\))?", ln)
        if m:
            if cur:
                cur.flush(res)
            cur = _Block(m.group(1))
            continue
        if "签到失败" in ln:
            if cur:
                cur.flush(res)
                cur = None
            res["fail_lines"].append(_clean(ln))
            res["error_lines"].append(ln)
            continue
        if cur is None:
            continue
        mm = re.search(r"• 签到:\s*【(.+?)】(?:\s*本月累计签到:\s*【(\d+)】天)?(?:\s*\((.+?)\))?", ln)
        if mm:
            status, days, blessing = mm.group(1), mm.group(2), mm.group(3)
            if days:
                cur.parts.append(f"月签 {days} 天")
                res["streak"] = max(res["streak"], int(days))
                res["badges"].append(("streak", f"月签 {days} 天"))
            if status == "成功":
                cur.parts.append("签到成功")
            elif "已签" in status:
                cur.parts.append("今日已签")
            if blessing:
                cur.parts.append(blessing)
            continue
        mm = re.search(r"• 奖励:\s*【(.+?)】(?:\s*\((.+?)\))?", ln)
        if mm:
            rw_name = mm.group(1)
            if rw_name:
                cur.parts.append(f"奖励 {rw_name}")
                res["badges"].append(("reward", rw_name))
                m_gain_days = re.search(r"(\d+)天", rw_name)
                m_gain_mb = re.search(r"(\d+)\s*(?:M|MB|G|GB)", rw_name, re.I)
                if m_gain_days:
                    res["gains"].append(("天特权", _f(m_gain_days.group(1))))
                elif m_gain_mb:
                    res["gains"].append(("容量", _f(m_gain_mb.group(1))))
            continue
        mm = re.search(r"• 空间:\s*【([^】]+)】(?:\s*\(使用率\s*([^)]+)\))?", ln)
        if mm:
            space_val = mm.group(1)
            cur.parts.append(f"空间 {space_val}")
            m_total = re.search(r"/\s*([\d.]+)\s*(GB|TB|MB)", space_val)
            if m_total:
                res["assets"].append(("空间", _f(m_total.group(1))))
            continue
    if cur:
        cur.flush(res)
    _add_summary(res, output)


def ex_smzdm(output: str, res: Dict[str, Any]) -> None:
    """什么值得买：👤 用户: 【xx】 (UID: xx) + • 签到 / 资产 行。"""
    cur: Any = None
    for raw in output.splitlines():
        ln = raw.strip()
        m = re.search(r"👤 用户:\s*【(.+?)】(?:\s*\(UID:\s*([^)]+)\))?", ln)
        if m:
            if cur:
                cur.flush(res)
            cur = _Block(m.group(1))
            continue
        if "签到失败" in ln or "❌" in ln:
            if cur:
                cur.flush(res)
                cur = None
            res["fail_lines"].append(_clean(ln))
            res["error_lines"].append(ln)
            continue
        if cur is None:
            continue
        mm = re.search(r"• 签到:\s*【(.+?)】(?:\s*连签天数:\s*【(\d+)】天)?(?:\s*\((.+?)\))?(?:\s*\|\s*经验:\s*【([^】]+)】)?", ln)
        if mm:
            status, days, gain_str, exp_str = mm.group(1), mm.group(2), mm.group(3), mm.group(4)
            if days:
                cur.parts.append(f"连签 {days} 天")
                res["streak"] = max(res["streak"], int(days))
                res["badges"].append(("streak", f"连签 {days} 天"))
            if status == "成功":
                if gain_str and "+" in gain_str:
                    cur.parts.append(gain_str)
                    m_p = re.search(r"\+(\d+)", gain_str)
                    if m_p:
                        res["gains"].append(("积分", _f(m_p.group(1))))
                        res["badges"].append(("reward", f"+{m_p.group(1)} 积分"))
                else:
                    cur.parts.append("签到成功")
            elif "已签" in status:
                cur.parts.append("今日已签")
                if gain_str and "+" in gain_str:
                    m_p = re.search(r"\+(\d+)", gain_str)
                    if m_p:
                        res["gains"].append(("积分", _f(m_p.group(1))))
            if exp_str:
                cur.parts.append(f"经验 {exp_str}")
            continue
        if ln.startswith("• 资产:"):
            m_pt = re.search(r"积分\s*【(" + NUM + r")】", ln)
            if m_pt:
                cur.parts.append(f"积分 {_d(m_pt.group(1))}")
                res["assets"].append(("积分", _f(m_pt.group(1))))
            m_gd = re.search(r"金币\s*【(" + NUM + r")】", ln)
            if m_gd:
                cur.parts.append(f"金币 {_d(m_gd.group(1))}")
                res["assets"].append(("金币", _f(m_gd.group(1))))
            m_rk = re.search(r"等级\s*【([^】]+)】", ln)
            if m_rk:
                cur.parts.append(m_rk.group(1))
            continue
    if cur:
        cur.flush(res)
    _add_summary(res, output)


def ex_52pojie(output: str, res: Dict[str, Any]) -> None:
    """吾爱破解：👤 用户: 【xx】 (UID: xx) + • 签到 / 资产 行；有效期随卡片行尾展示。"""
    cur: Any = None
    pending_exp = ""

    def _flush_cur() -> None:
        nonlocal pending_exp
        if cur is not None:
            if pending_exp:
                cur.parts.append(pending_exp)
            cur.flush(res)
        pending_exp = ""

    for raw in output.splitlines():
        ln = raw.strip()
        m = re.search(r"👤 用户:\s*【(.+?)】(?:\s*\(UID:\s*([^)]+)\))?", ln)
        if m:
            _flush_cur()
            cur = _Block(m.group(1))
            m_exp = re.search(r"Cookie 剩余 (\d+) 天(?:（(\d{4}-\d{2}-\d{2}) 到期)?", ln)
            if m_exp:
                pending_exp = f"Cookie剩{m_exp.group(1)}天" + (f"（{m_exp.group(2)} 到期）" if m_exp.group(2) else "")
            elif "Cookie 有效期未知" in ln:
                pending_exp = "Cookie有效期未知"
            continue
        if "签到失败" in ln or "❌" in ln:
            _flush_cur()
            cur = None
            res["fail_lines"].append(_clean(ln))
            res["error_lines"].append(ln)
            continue
        if cur is None:
            continue
        mm = re.search(r"• 签到:\s*【(.+?)】(?:\s*\((.+?)\))?", ln)
        if mm:
            status, gain_desc = mm.group(1), mm.group(2) or ""
            if status == "成功":
                cur.parts.append("签到成功")
                res["badges"].append(("reward", "+2 吾爱币"))
                res["gains"].append(("吾爱币", 2.0))
            elif "已签" in status:
                cur.parts.append("今日已签")
            continue
        if ln.startswith("• 资产:"):
            m_cb = re.search(r"吾爱币\s*【(" + NUM + r")】", ln)
            if m_cb:
                cur.parts.append(f"吾爱币 {_d(m_cb.group(1))}")
                res["assets"].append(("吾爱币", _f(m_cb.group(1))))
            m_pt = re.search(r"积分\s*【(" + NUM + r")】", ln)
            if m_pt:
                cur.parts.append(f"积分 {_d(m_pt.group(1))}")
                res["assets"].append(("积分", _f(m_pt.group(1))))
            m_ct = re.search(r"贡献\s*【(" + NUM + r")】", ln)
            if m_ct:
                cur.parts.append(f"贡献 {_d(m_ct.group(1))}")
                res["assets"].append(("贡献", _f(m_ct.group(1))))
            m_ht = re.search(r"热心值\s*【(" + NUM + r")】", ln)
            if m_ht:
                cur.parts.append(f"热心值 {_d(m_ht.group(1))}")
                res["assets"].append(("热心值", _f(m_ht.group(1))))
            m_lv = re.search(r"等级\s*【([^】]+)】", ln)
            if m_lv:
                cur.parts.append(m_lv.group(1))
            continue
    _flush_cur()
    _add_summary(res, output)


def ex_workbuddy(output: str, res: Dict[str, Any]) -> None:
    """WorkBuddy：用户【xx】（UID: xx）+ • 八项 bullets。"""
    cur: Any = None
    for raw in output.splitlines():
        ln = raw.strip()
        m = re.match(r"(?:\[(\d+)/(\d+)\] )?用户【(.+?)】（UID: (.+?)）", ln)
        if m:
            if cur:
                cur.flush(res)
            cur = _Block(m.group(3))
            continue
        if cur is None:
            continue
        mm = re.search(r"• AI对话签到：(.+)$", ln)
        if mm:
            body = mm.group(1)
            sm = re.search(r"签到成功 \(\+(\d+) 算力，连签 (\d+) 天", body)
            if sm:
                cur.parts.append(f"+{sm.group(1)}算力 · 连签 {sm.group(2)} 天")
                res["gains"].append(("算力", _f(sm.group(1))))
                res["streak"] = max(res["streak"], int(sm.group(2)))
                res["badges"].append(("reward", f"+{sm.group(1)} 算力"))
                res["badges"].append(("streak", f"连签 {sm.group(2)} 天"))
            elif "今日已签到" in body:
                cur.parts.append("今日已签")
            elif "失败" in body:
                cur.parts.append(f"⚠️ {_clean(body, 40)}")
                res["error_lines"].append(ln)
            continue
        mm = re.search(r"• 成长等级：(.+)$", ln)
        if mm:
            tm = re.search(r"(.+?)\s*\(任务 (\d+)/(\d+)\)", mm.group(1))
            if tm:
                cur.parts.append(f"{_clean(tm.group(1), 12)} 任务{tm.group(2)}/{tm.group(3)}")
            else:
                cur.parts.append(_clean(mm.group(1), 14))
            continue
        mm = re.search(r"• 连登兑换：(.+)$", ln)
        if mm:
            body = mm.group(1)
            dm = re.search(r"当月连登 (\d+) 天", body)
            if dm:
                cur.parts.append(f"连登{dm.group(1)}天")
            dm = re.search(r"兑换【(.+?)】失败", body)
            if dm:
                cur.parts.append(f"⚠️ 兑换{dm.group(1)}失败")
                res["error_lines"].append(ln)
            else:
                dm = re.search(r"兑换【(.+?)】", body)
                if dm:
                    cur.parts.append(f"已兑{dm.group(1)}")
                elif "已兑:" in body:
                    dm = re.search(r"已兑: (.+?)\)", body)
                    cur.parts.append(f"已兑{dm.group(1)})" if dm else "已兑档位")
            continue
        mm = re.search(r"• 抽奖活动：完成 (\d+)/(\d+) 次抽奖", ln)
        if mm:
            cur.parts.append(f"抽奖{mm.group(1)}/{mm.group(2)}")
            continue
        if re.search(r"• 抽奖活动：抽奖机会 0 次", ln):
            cur.parts.append("抽奖0次")
            continue
        mm = re.search(r"• 猫咪放风：(.+)$", ln)
        if mm:
            body = mm.group(1)
            sm = re.search(r"已领取【(.+?)】放风奖励（\+(\d+) 积分", body)
            if sm:
                cur.parts.append(f"放风+{sm.group(2)}积分")
                res["gains"].append(("积分", _f(sm.group(2))))
            elif "派遣猫咪出发" in body:
                sm = re.search(r"【(.+?)】，预计时长 (\d+)小时", body)
                cur.parts.append(f"放风中({sm.group(1)},{sm.group(2)}h)" if sm else "放风中")
            else:
                cur.parts.append(_clean(body, 24))
            continue
        mm = re.search(r"• 积分\(算力\)余额 (" + NUM + r")", ln)
        if mm:
            cur.parts.append(f"算力 {_d(mm.group(1))}")
            res["assets"].append(("算力", _f(mm.group(1))))
            continue
        mm = re.search(r"• 算力到期：(.+)$", ln)
        if mm:
            cur.parts.append(_clean(mm.group(1), 32))
            continue
        mm = re.search(r"• 资产：能量 (\d+) \| 猫咪配额 (\d+) \| 徽章 (\d+)/(\d+)", ln)
        if mm:
            cur.parts.append(f"能量{mm.group(1)} · 配额{mm.group(2)} · 徽章{mm.group(3)}/{mm.group(4)}")
            res["assets"].append(("能量", _f(mm.group(1))))
            continue
        if "签到失败" in ln:
            if cur:
                cur.flush(res)
                cur = None
            res["fail_lines"].append(_clean(ln))
            res["error_lines"].append(ln)
    if cur:
        cur.flush(res)
    _add_summary(res, output)


def ex_modelscope(output: str, res: Dict[str, Any]) -> None:
    """ModelScope（国内/国际共用）：[i/N] tag 状态行；[diag]/🧪/☁️ 过程行全部忽略。"""
    for raw in output.splitlines():
        m = re.match(r"\s*\[(\d+)/(\d+)\] (.+)$", raw)
        if not m:
            continue
        body = m.group(3).strip()
        if "[diag]" in body:
            continue
        nm = re.match(r"(\S+) \[(Cookie|Token)\]", body)
        name = nm.group(1) if nm else ""
        if "签到失败" in body:
            res["fail_lines"].append(_clean(body))
            res["error_lines"].append(body)
            continue
        parts = []
        mm = re.search(r"今日已领取 (\d+) 魔粒", body)
        if mm:
            parts.append(f"+{mm.group(1)}魔粒")
            res["gains"].append(("魔粒", _f(mm.group(1))))
            res["badges"].append(("reward", f"+{mm.group(1)} 魔粒"))
        mm = re.search(r"完成点赞 (\d+)/(\d+) 次 \(\+(\d+) 魔粒\)", body)
        if mm:
            parts.append(f"点赞 {mm.group(1)}/{mm.group(2)}(+{mm.group(3)})")
            res["gains"].append(("魔粒", _f(mm.group(3))))
        else:
            mm2 = re.search(r"点赞已达上限 (\d+)/(\d+)", body)
            if mm2:
                parts.append(f"点赞 {mm2.group(1)}/{mm2.group(2)}")
        mm = re.search(r"完成AIGC发布 (\d+)/(\d+) 次 \(\+(\d+) 魔粒\)", body)
        if mm:
            parts.append(f"AIGC发布 {mm.group(1)}/{mm.group(2)}(+{mm.group(3)})")
            res["gains"].append(("魔粒", _f(mm.group(3))))
        else:
            mm_pending = re.search(r"完成AIGC发布 (\d+) 次\(待结算\)", body)
            if mm_pending:
                parts.append(f"AIGC已发{mm_pending.group(1)}篇(待结算)")
            else:
                mm2 = re.search(r"AIGC发布已达上限 (\d+)/(\d+)", body)
                if mm2:
                    parts.append(f"AIGC发布 {mm2.group(1)}/{mm2.group(2)}")
        mm_banner = re.search(r"主页置顶\(\+(\d+)\)", body)
        if mm_banner:
            parts.append(f"主页置顶(+{mm_banner.group(1)})")
            res["gains"].append(("魔粒", _f(mm_banner.group(1))))
        mm_exp = re.search(r"完善个人介绍\(\+(\d+)\)", body)
        if mm_exp:
            parts.append(f"完善个人介绍(+{mm_exp.group(1)})")
            res["gains"].append(("魔粒", _f(mm_exp.group(1))))
        mm_email = re.search(r"验证邮箱\(\+(\d+)\)", body)
        if mm_email:
            parts.append(f"验证邮箱(+{mm_email.group(1)})")
            res["gains"].append(("魔粒", _f(mm_email.group(1))))
        mm_ali = re.search(r"阿里云绑定\(\+(\d+)\)", body)
        if mm_ali:
            parts.append(f"阿里云绑定(+{mm_ali.group(1)})")
            res["gains"].append(("魔粒", _f(mm_ali.group(1))))
        mm_badge = re.search(r"勋章激励\(\+(\d+)\)", body)
        if mm_badge:
            parts.append(f"勋章激励(+{mm_badge.group(1)})")
            res["gains"].append(("魔粒", _f(mm_badge.group(1))))
        mm_bal = re.search(r"可用余额 (\d+) 魔粒", body)
        if mm_bal:
            parts.append(f"余{mm_bal.group(1)}")
        mm = re.search(r"24h 冷却中（上次到账 ([^）]+)）", body)
        if mm:
            em = re.search(r"预计 (\d+) 小时 (\d+) 分钟后可领", body)
            eta_txt = f"约{em.group(1)}h{em.group(2)}m后领" if em else "下次运行可领"
            parts.append(f"冷却中（上次 {mm.group(1)}，{eta_txt}）")
            res["badges"].append(("info", "24h 冷却中，登录态正常"))
        mm = re.search(r"，(?:魔粒 )?([\d-]+ [\d:]+) 过期$", body)
        if mm:
            # 该时间是本次到账魔粒奖励的有效期（非 Cookie 有效期），展示必须带「魔粒」主体
            parts.append(f"魔粒 {mm.group(1)} 过期")
        if "交易记录无今日 daily_active" in body:
            res["fail_lines"].append(_acc_line(name, [_clean(body)]))
            res["error_lines"].append(body)
            continue
        res["lines"].append(_acc_line(name + (" [Token]" if "[Token]" in body else ""), parts))
    mm = re.search(r"总结：成功 (\d+)/(\d+)", output)
    if mm and int(mm.group(2)) > 1:
        res["summary"] = f"成功 {mm.group(1)}/{mm.group(2)}"
        res["badges"].append(("summary", f"✅ {mm.group(1)}/{mm.group(2)}"))


def ex_cloud189(output: str, res: Dict[str, Any]) -> None:
    """天翼云盘：👤 用户: 【xx】 + • 签到 / 抽奖 / 空间 / 成长体系 行。"""
    cur: Any = None
    for raw in output.splitlines():
        ln = raw.strip()
        # 诊断行先跳过：_finalize 的兜底扫描只认「行首即 [diag]」，而任务脚本的
        # diag 行是「    [diag] ...」（带缩进），strip 后虽以 [diag] 开头，但
        # 文案里若带 401/403 等字样，_ERROR_KW 依然可能命中它。专属解析器自己
        # 先排掉是最稳的一道闸（CodeRabbit #14 指出的真实路径）。
        if ln.startswith("[diag]"):
            continue
        m = re.search(r"👤 用户:\s*【(.+?)】", ln)
        if m:
            if cur:
                cur.flush(res)
            cur = _Block(m.group(1))
            continue
        if "签到失败" in ln or "处理失败" in ln or "登录失败" in ln:
            if cur:
                cur.flush(res)
                cur = None
            res["fail_lines"].append(_clean(ln))
            res["error_lines"].append(ln)
            continue
        if cur is None:
            continue
        mm = re.search(r"• 签到:\s*(.+)", ln)
        if mm:
            s = mm.group(1)
            if "【成功】" in s:
                cur.parts.append("签到成功")
                m2 = re.search(r"\+(\d+)M", s)
                if m2:
                    cur.parts.append(f"+{m2.group(1)}M 空间")
            elif "已签到" in s:
                cur.parts.append("今日已签")
            else:
                cur.parts.append(_clean(s))
            continue
        mm = re.search(r"• 抽奖:\s*(.+)", ln)
        if mm:
            cur.parts.append(f"抽奖 {mm.group(1)}")
            continue
        mm = re.search(r"• 空间:\s*(.+)", ln)
        if mm:
            cur.parts.append(mm.group(1))
            continue
        # 绿色成长体系（等级/成长值属周期收益口径，只进 parts + badge，绝不进 assets）
        mm = re.search(r"• 成长任务:\s*(.+)", ln)
        if mm:
            body = mm.group(1)
            gm = re.search(r"完成 (\d+) 项 \(\+(\d+) 绿值\)", body)
            hm = re.search(r"待手动 (\d+) 项", body)
            seg: List[str] = []
            if gm:
                seg.append(f"成长 {gm.group(1)} 项 +{gm.group(2)} 绿值")
                res["badges"].append(("reward", f"成长任务 {gm.group(1)} 项"))
                res["gains"].append(("绿值", float(gm.group(2))))
            if hm:
                seg.append(f"待手动 {hm.group(1)} 项")
            # 绿色签到未达成、今日已签都是**独立状态**，不能依赖 not seg 分支：
            # 否则有任务进度时它们会被挤掉，日报看不到绿色签到到底成没成。
            if "绿色签到未达成" in body:
                seg.append("绿签未达成")
            if "今日已签" in body:
                seg.append("绿签已达成")
            if "未开启" in body and not seg:
                seg.append("成长体系未开启")
            # 「今日无需处理」也是独立状态：有绿签态时同样要显示，
            # 否则用户无法区分「任务已核查且无需处理」与「任务状态没展示」。
            if "今日无需处理" in body:
                seg.append("任务今日无需处理")
            # 未确认类状态独立追加，不能被 not seg 兜底吞掉成「成长 xxx」
            um = re.search(r"上报未确认 (\d+) 项", body)
            if um:
                seg.append(f"上报未确认 {um.group(1)} 项")
            lm = re.search(r"列表未确认 (\d+) 类", body)
            if lm:
                seg.append(f"列表未确认 {lm.group(1)} 类")
            if not seg:
                seg.append("成长 " + _clean(body, 30))
            cur.parts.append(" ".join(seg))
            continue
        mm = re.search(r"• 绿色等级:\s*(.+)", ln)
        if mm:
            body = mm.group(1)
            lm = re.search(r"^(LV\d+)\s*(\S*)", body)
            if lm:
                lvl = f"{lm.group(1)} {lm.group(2)}".strip()
                cur.parts.append(_clean(body, 34))
                res["badges"].append(("info", lvl))
            elif "未解锁" in body:
                cur.parts.append(_clean(body, 34))
            else:
                cur.parts.append(_clean(body, 34))
            continue
        mm = re.search(r"• 等级奖励:\s*(.+)", ln)
        if mm:
            body = mm.group(1)
            rm = re.search(r"已领 (\d+) 项", body)
            hm = re.search(r"待手动 (\d+) 项", body)
            um = re.search(r"领取未确认 (\d+) 项", body)
            seg = []
            if rm:
                seg.append(f"等级奖励 {rm.group(1)} 项")
                res["badges"].append(("reward", f"等级奖励 {rm.group(1)} 项"))
            if hm:
                seg.append(f"待手动 {hm.group(1)} 项")
            if um:
                seg.append(f"领取未确认 {um.group(1)} 项")
            if "无可领" in body and not seg:
                seg.append("等级奖励无可领")
            if "未开启" in body and not seg:
                seg.append("等级奖励未开启")
            if not seg:
                seg.append("等级奖励 " + _clean(body, 26))
            cur.parts.append(" ".join(seg))
            continue
    if cur:
        cur.flush(res)
    _add_summary(res, output)


def ex_quark(output: str, res: Dict[str, Any]) -> None:
    """夸克网盘（App 设备票纯签到）：👤 用户: 【xx】 + • 签到 行。"""
    cur: Any = None
    for raw in output.splitlines():
        ln = raw.strip()
        m = re.search(r"👤 用户:\s*【(.+?)】", ln)
        if m:
            if cur:
                cur.flush(res)
            cur = _Block(m.group(1))
            continue
        if "签到失败" in ln or "处理失败" in ln:
            if cur:
                cur.flush(res)
                cur = None
            res["fail_lines"].append(_clean(ln))
            res["error_lines"].append(ln)
            continue
        if cur is None:
            continue
        mm = re.search(r"• 签到:\s*(.+)", ln)
        if mm:
            s = mm.group(1)
            if "【成功】" in s:
                cur.parts.append("签到成功")
            elif "已签到" in s:
                cur.parts.append("今日已签")
            elif "未配置" in s:
                cur.parts.append("签到未配置(App 设备票缺失)")
            else:
                cur.parts.append(_clean(s))
            m2 = re.search(r"\+([\d.]+\wB)", s)
            if m2:
                cur.parts.append(f"+{m2.group(1)}")
            m3 = re.search(r"连签 (\d+/\d+ 天)", s)
            if m3:
                cur.parts.append(f"连签 {m3.group(1)}")
            continue
    if cur:
        cur.flush(res)
    _add_summary(res, output)


def ex_telecom(output: str, res: Dict[str, Any]) -> None:
    """中国电信：👤 用户: 【xx】 + • 签到 / 抽奖 / 任务 / 乐园 / 资产 行。"""
    cur: Any = None
    for raw in output.splitlines():
        ln = raw.strip()
        m = re.search(r"👤 用户:\s*【(.+?)】", ln)
        if m:
            if cur:
                cur.flush(res)
            cur = _Block(m.group(1))
            continue
        if "签到失败" in ln:
            if cur:
                cur.flush(res)
                cur = None
            res["fail_lines"].append(_clean(ln))
            res["error_lines"].append(ln)
            continue
        if "❌" in ln:
            # Sub-activity or intermediate failures (e.g. wheel/proxy lines) must record
            # fail/error lines without discarding subsequent account bullets.
            res["fail_lines"].append(_clean(ln))
            res["error_lines"].append(ln)
            continue
        if cur is None:
            continue
        mm = re.search(r"• 签到:\s*(.+)", ln)
        if mm:
            s = mm.group(1)
            if "【成功】" in s:
                cur.parts.append("签到成功")
            elif "已签" in s:
                cur.parts.append("今日已签")
            else:
                m_st = re.search(r"【(.+?)】", s)
                if m_st:
                    cur.parts.append(m_st.group(1))
            m_bean = re.search(r"\+(\d+)\s*金豆", s)
            if m_bean:
                cur.parts.append(f"+{m_bean.group(1)}金豆")
                res["gains"].append(("金豆", _f(m_bean.group(1))))
                res["badges"].append(("reward", f"+{m_bean.group(1)} 金豆"))
            m_streak = re.search(r"连签天数:\s*【(\d+)】天", s)
            if m_streak:
                cur.parts.append(f"连签 {m_streak.group(1)} 天")
                res["streak"] = max(res["streak"], int(m_streak.group(1)))
                res["badges"].append(("streak", f"连签 {m_streak.group(1)} 天"))
            continue
        mm = re.search(r"• 抽奖:\s*【(.+?)】", ln)
        if mm:
            lottery_txt = mm.group(1)
            # 生产者把 wapact 免费转盘与签到大转盘用「；」合并：逐段判定，
            # 真实奖品段进 reward 徽章，故障/字段异常段只进摘要不进徽章
            # （PR #34 第十四轮评审：整段含故障关键词会吞掉另一活动的真实奖品）
            _FAIL_KW = ("故障", "字段异常", "查询失败", "查询异常", "未开放")
            reward_segs = []
            for seg in lottery_txt.split("；"):
                seg = seg.strip()
                if not seg or seg in ("今日已抽", "无抽奖凭据", "暂无活动") \
                        or seg.startswith("暂无活动("):
                    continue
                if not any(k in seg for k in _FAIL_KW):
                    reward_segs.append(seg)
            if lottery_txt == "今日已抽":
                cur.parts.append("抽奖已完成")
            elif lottery_txt:
                cur.parts.append(f"抽奖: {lottery_txt}")
                if reward_segs:
                    res["badges"].append(("reward", f"抽奖 {'；'.join(reward_segs)}"))
            continue
        mm = re.search(r"• 任务:\s*【(.+?)】", ln)
        if mm:
            if not mm.group(1).startswith("跳过"):
                cur.parts.append(f"任务: {mm.group(1)}")
            continue
        mm = re.search(r"• 乐园:\s*【(.+?)】", ln)
        if mm:
            if not mm.group(1).startswith("跳过"):
                cur.parts.append(f"乐园: {mm.group(1)}")
            continue
        mm = re.search(r"• 资产:\s*金豆\s*【(" + NUM + r")】", ln)
        if mm:
            cur.parts.append(f"金豆 {_d(mm.group(1))}")
            res["assets"].append(("金豆", _f(mm.group(1))))
            continue
        mm = re.search(r"• 网龄:\s*【(.+?)】", ln)
        if mm:
            cur.parts.append(f"网龄: {mm.group(1)}")
            continue
        mm = re.search(r"• 抢券:\s*【(.+?)】", ln)
        if mm:
            rush_txt = mm.group(1)
            # Badge only from the dedicated confirmed-claim marker emitted by
            # telecom.py after a snapshot-confirmed claim; never from
            # diagnostic text that merely contains the phrase. Strip the
            # invisible marker before showing the bullet.
            if "\x00NSTARS_CLAIMED\x00" in rush_txt:
                res["badges"].append(("reward", "光耀网龄 1积分好物资格券"))
                rush_txt = rush_txt.replace("\x00NSTARS_CLAIMED\x00", "").strip()
            cur.parts.append(f"抢券: {rush_txt}")
            continue
        mm = re.search(r"• 星享:\s*【(.+?)】", ln)
        if mm:
            cur.parts.append(f"星享: {mm.group(1)}")
            continue
        mm = re.search(r"• 星盒:\s*【(.+?)】", ln)
        if mm:
            star_prize = mm.group(1).strip()
            cur.parts.append(f"星盒: {star_prize}")
            if star_prize and star_prize not in ("谢谢参与", "未中奖"):
                res["badges"].append(("reward", f"星盒 {star_prize}"))
            continue
        mm = re.search(r"• 星盒剩余:\s*【(\d+)】", ln)
        if mm:
            cur.parts.append(f"星盒剩余 {mm.group(1)}")
            continue
        # 「• 目标:」行已随 10元话费达标兑换机制下线移除（2026-11-19）；
        # 旧结果缓存（14 天 TTL）里可能残留该行，静默忽略不展示。
        if re.search(r"• 目标:\s*【", ln):
            continue
        # 「• 赢花费:」行随 imusic 子活动下线移除（2026-12-05）；旧结果缓存
        # （14 天 TTL）可能残留，静默忽略不展示。
        if re.search(r"• 赢花费:\s*【", ln):
            continue
    if cur:
        cur.flush(res)
    _add_summary(res, output)


def ex_oppo(output: str, res: Dict[str, Any]) -> None:
    """OPPO 商城：👤 用户: ... + 签到 / 任务 / 积分余额 行（多账号按账号块独立归集）。"""
    cur: Any = None
    tasks_done = 0
    task_pts = 0

    def _flush_tasks() -> None:
        """将当前账号块累计的任务完成数与积分归集进报告，并重置计数（多账号按块独立）。"""
        # 任务完成数与积分按账号块独立归集（多账号下不重置会把前账号的量累计到后账号行）
        nonlocal tasks_done, task_pts
        if tasks_done > 0:
            res["badges"].append(("reward", f"浏览任务 +{task_pts} 积分"))
            res["gains"].append(("积分", float(task_pts)))
            if cur:
                cur.parts.append(f"完成 {tasks_done} 项日常任务 (+{task_pts}分)")
        tasks_done = 0
        task_pts = 0

    for raw in output.splitlines():
        ln = raw.strip()
        m = re.search(r"\[\d+/\d+\]\s*👤\s*用户:\s*(.+)", ln)
        if m:
            if cur:
                _flush_tasks()
                cur.flush(res)
            cur = _Block(m.group(1))
            continue
        if cur is None:
            continue
        if "签到成功" in ln or "今日已签到" in ln:
            # 奖励口径以输出行为准（2026-11 场次实测 2 积分/天，旧行硬编码 +10 已失真）
            m_sign = re.search(r"获得\s*\+(\d+)\s*积分", ln)
            if "签到成功" in ln:
                cur.parts.append(f"签到成功 (+{m_sign.group(1)} 积分)" if m_sign else "签到成功")
                if m_sign:
                    res["badges"].append(("reward", f"签到 +{m_sign.group(1)} 积分"))
                    res["gains"].append(("积分", float(m_sign.group(1))))
            else:
                cur.parts.append("今日已签到")
            continue
        m_task = re.search(r"(?:领奖成功|完成):\s*(.+?)\s*\(\+(\d+)\s*积分\)", ln)
        if m_task:
            tasks_done += 1
            task_pts += int(m_task.group(2))
            continue
        m_cr = re.search(r"账户积分余额:\s*(\d+)(?:\s*\((Lv\.\d+)[^)]*\))?", ln)
        if m_cr:
            pts = m_cr.group(1)
            lvl = m_cr.group(2) or ""
            cur.parts.append(f"积分 {pts}" + (f" ({lvl})" if lvl else ""))
            res["badges"].append(("asset", f"积分 {pts}"))
            res["assets"].append(("积分", _f(pts)))
            if lvl:
                res["badges"].append(("info", lvl))
            continue
        if "❌" in ln or "失败" in ln:
            res["fail_lines"].append(_clean(ln))
            res["error_lines"].append(ln)

    _flush_tasks()

    if cur:
        cur.flush(res)
    _add_summary(res, output)


def ex_ima(output: str, res: Dict[str, Any]) -> None:
    """腾讯 IMA：👤 用户: ... + 日签 / 满签奖励 / 本周连签·算力 行。"""
    cur: Any = None
    cur_failed = False  # 当前账号块是否已出现失败行（失败后不再解析成功行，防续行误判）

    def _fail(ln: str, raw: str) -> None:
        # 失败行无论是否落在账号块内都必须捕获（如缺凭据账号在 👤 行之前即失败）
        res["fail_lines"].append(_clean(ln))
        res["error_lines"].append(raw)

    for raw in output.splitlines():
        ln = raw.strip()
        m = re.search(r"\[\d+/\d+\]\s*👤\s*用户:\s*(.+)", ln)
        if m:
            if cur:
                cur.flush(res)
            cur = _Block(m.group(1))
            cur_failed = False  # 新账号块重置失败状态
            continue
        # 警告行（⚠️，如「复核活动信息未成功（沿用签到前快照）」）不是账号失败，
        # 不得进入失败通道占用错误展示名额；失败行（❌/失败）先于状态行判定
        if "⚠️" in ln:
            continue
        if "❌" in ln or "失败" in ln:
            _fail(ln, raw)
            cur_failed = True
            continue
        if cur is None or cur_failed:
            continue
        _m_num = re.search(r"\+\s*([\d,]+)\s*算力", ln)
        # 成功状态锚定脚本输出的 🎉/🎁 emoji：服务端异常 msg（⚠️ 行）即使携带
        # 「已领取」文案也不会被误判为成功收益（绝不允许假成功）
        if "🎉" in ln and "签到成功" in ln:
            cur.parts.append("签到成功")
            if _m_num:
                res["badges"].append(("reward", f"签到 +{_d(_m_num.group(1))} 算力"))
                res["gains"].append(("算力", _f(_m_num.group(1))))
            continue
        if "🎁" in ln and "满签奖励已领取" in ln:
            cur.parts.append("满签奖励已领")
            if _m_num:
                res["badges"].append(("reward", f"满签奖励 +{_d(_m_num.group(1))} 算力"))
                res["gains"].append(("算力", _f(_m_num.group(1))))
            continue
        if "今日已签到" in ln:
            cur.parts.append("今日已签")
            continue
        m_week = re.search(r"本周连签\s*(\d+)\s*天.*?本周累计\s*\+?\s*([\d,]+)\s*算力", ln)
        if m_week:
            # 本周累计是周期收益（流量）而非账户余额（存量），只进摘要不进 assets
            days = int(m_week.group(1))
            cur.parts.append(f"本周连签 {days} 天 · 本周算力 {_d(m_week.group(2))}")
            res["streak"] = max(res["streak"], days)
            res["badges"].append(("streak", f"连签 {days} 天"))
            continue

    if cur:
        cur.flush(res)
    _add_summary(res, output)


def _bero_suffix(tail: str) -> Tuple[str, str]:
    text = (tail or "").strip()
    m = re.fullmatch(r"· 🎁 奖品：(.+)", text)
    if m:
        return "prize", m.group(1).strip()
    m = re.fullmatch(r"· 服务端说明：(.+)", text)
    if m:
        return "note", m.group(1).strip()
    return "", ""


def ex_bero_host(output: str, res: Dict[str, Any]) -> None:
    """BERO HOST advent calendar: 👤 账号 block + opened / already / no-door row."""
    cur: Any = None
    cur_failed = False

    def _fail(ln: str, raw: str) -> None:
        res["fail_lines"].append(_clean(ln))
        res["error_lines"].append(raw)

    for raw in output.splitlines():
        ln = raw.strip()
        m = re.match(r"^\[\d+/\d+\]\s*👤\s*账号:\s*(.+)", ln)
        if m:
            if cur:
                cur.flush(res)
            cur = _Block(m.group(1).strip())
            cur_failed = False
            continue
        if cur is not None and not cur_failed:
            m_open = re.search(r"🎉 已开启第\s*(\d+)\s*扇门(.*)$", ln)
            if m_open:
                door = m_open.group(1)
                kind, text = _bero_suffix(m_open.group(2))
                cur.parts.append(f"已开启第 {door} 扇门")
                if kind == "prize":
                    cur.parts.append(f"🎁 奖品：{text}")
                    res["badges"].append(("reward", f"🎁 奖品：{text}"))
                elif kind == "note":
                    cur.parts.append(f"服务端说明：{text}")
                else:
                    res["badges"].append(("reward", f"开启第 {door} 扇门"))
                continue
            m_already = re.search(r"✅ 今日已开启第\s*(\d+)\s*扇门(.*)$", ln)
            if m_already:
                kind, text = _bero_suffix(m_already.group(2))
                cur.parts.append("今日已开")
                if kind == "prize":
                    cur.parts.append(f"🎁 奖品：{text}")
                    res["badges"].append(("reward", f"🎁 奖品：{text}"))
                elif kind == "note":
                    cur.parts.append(f"服务端说明：{text}")
                continue
            if "✅ 今日无门" in ln:
                cur.parts.append("今日无门")
                continue
        if "⚠️" in ln:
            continue
        if "❌" in ln or "失败" in ln:
            _fail(ln, raw)
            if cur is not None:
                cur_failed = True
            continue
        if cur is None or cur_failed:
            continue

    if cur:
        cur.flush(res)
    _add_summary(res, output)


# 注册表：key = 脚本文件名（task_registry 的 script 字段 / 结果 JSON 的 script 字段）
SCRIPT_EXTRACTORS = {
    "oppo.py": ex_oppo,
    "ima.py": ex_ima,
    "glados.py": ex_glados,
    "bero_host.py": ex_bero_host,
    "railgun.py": ex_railgun,
    "bianjie_ai.py": ex_bianjie_ai,
    "dji.py": ex_dji,
    "monkeycode.py": ex_monkeycode,
    "moxing_vip.py": ex_moxing_vip,
    "naixi_forum.py": ex_naixi_forum,
    "sophnet.py": ex_sophnet,
    "tencent_cloudstudio.py": ex_tencent_cloudstudio,
    "ugnas_club.py": ex_ugnas_club,
    "ai_router.py": ex_ai_router,
    "agentrouter.py": ex_agentrouter,
    "juejin.py": ex_juejin,
    "nodeseek.py": ex_nodeseek,
    "aistudio.py": ex_aistudio,
    "alipan.py": ex_alipan,
    "smzdm.py": ex_smzdm,
    "52pojie.py": ex_52pojie,
    "quark.py": ex_quark,
    "telecom.py": ex_telecom,
    "cloud189.py": ex_cloud189,
    "workbuddy.py": ex_workbuddy,
    "modelscope.py": ex_modelscope,
}


def fallback_extract(output: str, res: Dict[str, Any]) -> None:
    """未注册脚本的兜底：启发式 _extract_fields 徽标 + 过程噪音过滤后的原文行。"""
    from daily_report import _extract_fields  # 局部导入避免循环依赖

    fields = _extract_fields(output or "")
    for part in (fields.get("reward") or "").split(" | "):
        if part:
            res["badges"].append(("reward", f"获得 {part}"))
    for part in (fields.get("assets") or "").split(" | "):
        if part:
            res["badges"].append(("asset", part))
            mm = re.match(r"\s*(\S+)\s+(" + NUM + r")\s*$", part)
            if mm:
                res["assets"].append((mm.group(1), _f(mm.group(2))))
    if fields.get("streak"):
        res["badges"].append(("streak", f"连签 {fields['streak']}"))
        m = re.search(r"(\d+)", fields["streak"])
        if m:
            res["streak"] = int(m.group(1))
    if fields.get("exchange"):
        res["badges"].append(("info", fields["exchange"]))
    if fields.get("summary"):
        res["summary"] = fields["summary"]
        res["badges"].append(("summary", fields["summary"]))
    for raw in (output or "").splitlines():
        ln = raw.strip()
        if not ln or _NOISE_RE.match(ln):
            continue
        if any(kw in ln for kw in _ERROR_KW):
            res["error_lines"].append(ln)
        else:
            res["lines"].append(_clean(ln, 120))


def extract_for(script: str, output: str) -> Dict[str, Any]:
    """按脚本名解析输出；未注册脚本走兜底。script 传文件名（如 'modelscope.py'）。"""
    res = _new_result()
    res["_output"] = output or ""
    fn = SCRIPT_EXTRACTORS.get(script or "")
    try:
        if fn is not None:
            fn(output or "", res)
        else:
            fallback_extract(output or "", res)
    except Exception:
        # 解析器自身异常时保底：至少给降噪后的原文，绝不炸报告链路
        res = _new_result()
        res["_output"] = output or ""
        fallback_extract(output or "", res)
        res["badges"].append(("info", "（字段解析降级）"))
    _finalize(res)
    return res


def assets_text(res: Dict[str, Any]) -> str:
    """[(label, float)] → '金币 24,616 | 积分 349'（兼容旧 _parse_asset_pairs 的展示串）。"""
    parts = []
    for label, val in res.get("assets") or []:
        if isinstance(val, float):
            v = int(val) if abs(val - round(val)) < 0.01 else round(val, 2)
            parts.append(f"{label} {v:,}")
        else:
            parts.append(f"{label} {val}")
    return " | ".join(parts)


def assets_pairs(res: Dict[str, Any]) -> Dict[str, float]:
    """同标签资产求和（多账号各自提报时聚合），供「今日概览」与归档对比。"""
    pairs: Dict[str, float] = {}
    for label, val in res.get("assets") or []:
        if isinstance(val, (int, float)):
            pairs[label] = pairs.get(label, 0.0) + float(val)
    return pairs


def assets_pairs_text(res: Dict[str, Any]) -> str:
    """求和后的资产展示串（归档用，'积分 658 | 魔粒 240'）。"""
    return " | ".join(f"{label} {v:,.2f}".rstrip("0").rstrip(".") if v % 1 else f"{label} {int(v):,}"
                      for label, v in assets_pairs(res).items())
