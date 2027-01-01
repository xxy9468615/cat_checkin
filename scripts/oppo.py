#!/usr/bin/env python3
# cron: 20 9 * * *
# new Env("OPPO商城 签到")
"""OPPO 商城（欢太 / HeyTap）每日自动打卡签到、连续签到里程碑大奖领取、日常浏览任务一键完成与积分资产统计。

核心逻辑：
1. 凭证解析与保活（**主方案：TOKENSID**）：
   - 优先支持 OPPO 商城 App 抓包的 TOKENSID（欢太账号 App 端 SSO 令牌，TOKEN_ 前缀 ECDSA JWT，
     实测约 30 天寿命）：复刻 App 内 H5 鉴权链路（s_channel=oppo_appstore + constToken 请求头）直连
     商城接口，无需 24 小时 webAccessToken；剩余寿命不足 72 小时在执行摘要预警；
   - 这是当前**寿命最长**的方案（H5 时代的 acIdAuthSession 仅约 7 天，2026-10-11 因此退役）。
     约每 30 天在 OPPO 商城 App 重新登录抓一次 TOKENSID 即可，无需其他维护。
2. acIdAuthSession 换票路径：**已失效，仅作历史保留，不要依赖**
   - acIdAuthSession 是**欢太账号中心 H5 页面（id.heytap.com）的 Cookie，App 端没有这个值**；
     且账号中心现已改版不再下发它（2026-12-03 探测：页面 0 次出现、200 响应无 Set-Cookie）。
   - 该值取不到 => _try_refresh_oppo_token 的输入永远为空 => 换票链路从未成功运行过，
     且**不可能**再成功。保留代码仅供追溯 Web SDK 换票协议形态，不是可用续期手段。
   - 即使能拿到，换票产物也只有 24 小时 webAccessToken，续不出新的 30 天 TOKENSID，收益极低。
   - 结论：**TOKENSID 过期后只能重新登录 App 抓包**，没有自动续期通道。
3. 双层持久化（Upstash Redis + 本地 State）：
   - 凭据状态自动同步持久化至 Upstash Redis (cat_checkin:state:oppo_{idx}) 与本地文件 (.oppo_state_{idx}.json)；
   - 持久化用于跨 run 复用最新 TOKENSID / 会话 Cookie；不提供 TOKENSID 续期能力。
3. 每日打卡签到 (signIn)：
   - 签到 activityId 周期轮换，运行时自动从签到页 HTML 的 activityInfo 提取当前场次，失败回退内置常量；
   - POST /api/cn/oapi/marketing/cumulativeSignIn/signIn；
   - 幂等放行：已签到（code 5008 / "今天已经签到过啦"）自动识别；
   - 奖励口径如实上报（2026-11 场次实测 2 积分/天）：优先取 signIn 响应 data，回退签到详情
     baseAwards 中 signTime==今日 的 awardValue，均不可得则不标注积分数。
4. 连签里程碑奖励自动领取 (drawCumulativeAward)：
   - GET /api/cn/oapi/marketing/cumulativeSignIn/getSignInDetail 评估连签进度；
   - 达标（如 7/14/28 天，奖品为包邮券/优惠券/积分等）且未领取的奖励自动一键领取。
5. 日常赚积分任务自动完成 (queryTaskList + signInOrShareTask + receiveAward)：
   - 任务场次 activityId 内嵌于签到页 HTML 的 taskActivityInfo 节点（与 activityInfo 键名不同），
     运行时同步动态发现，失败回退内置常量；
   - 浏览类任务（taskType=1）模拟 App 链路：先 GET 任务落地页并驻留 attachConfigOne.browseTime 秒，
     再向 taskReport 接口上报完成，随后 receiveAward 领取积分（fallback 顺序 awardValue → pointsNum → 2）；
   - App 端事件类任务（userEventStatus==1，如打开消息通知）完成事件已上报，直接尝试领奖（容错）；
   - 收尾重查一次任务列表，对已流转到待领奖（status 2）的任务二次补领；
   - 明确不自动化（需真实用户操作或存在风控/真实副作用）：type 4 预约商品、type 18 内容点赞
     （UGC 风控，遵循 modelscope 封号前例）、type 13/14/16/17/22 人工类任务；此类仅在其已达
     可领奖状态时兜底领取。
6. 积分资产查询 (queryMemberCreditInfo)：
   - 实时拉取最新积分总余额、等级与抵扣额。

环境变量：
- OPPO_COOKIE_1, OPPO_COOKIE_2... (多账号序列，推荐)
- OPPO_COOKIE (单账号兼容)
- OPPO_PROXY / 52POJIE_PROXY / PROXY (可选代理出口，支持复用境内 CN 代理)
"""
from __future__ import annotations

import base64
import hashlib
import json
import os
import random
import re
import secrets
import sys
import time
import urllib.parse
import uuid
from datetime import datetime
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

BASE_DIR = Path(__file__).resolve().parent
ROOT_DIR = BASE_DIR.parent
if str(BASE_DIR) not in sys.path:
    sys.path.insert(0, str(BASE_DIR))

# 本地直跑便捷自动加载根目录 .env
_ROOT_ENV = ROOT_DIR / ".env"
if _ROOT_ENV.exists():
    try:
        with open(_ROOT_ENV, encoding="utf-8") as _ef:
            for _line in _ef:
                _line = _line.strip()
                if not _line or _line.startswith("#") or "=" not in _line:
                    continue
                _k, _v = _line.split("=", 1)
                _k, _v = _k.strip(), _v.strip()
                if _k and _k not in os.environ:
                    if len(_v) >= 2 and ((_v[0] == '"' and _v[-1] == '"') or (_v[0] == "'" and _v[-1] == "'")):
                        _v = _v[1:-1]
                    os.environ[_k] = _v
    except Exception:
        pass

from common import (
    BJT,
    DEFAULT_UA,
    Http,
    env_seq,
    is_already_signed,
    load_kv_state,
    main_guard,
    mask_str,
    save_kv_state,
)
from proxy_manager import get_task_proxy_endpoints
import cookie_validity as cv

PREFIX = "OPPO_"
BASE_HOST = "https://hd.opposhop.cn"
# HeyTap identity (SSO) origin. auth-and-callback enforces same-origin on
# Origin/Referer and answers 403 "reject invalid cross origin request" when the
# shop host is sent instead.
SSO_ORIGIN = "https://id.heytap.com"
BIZ_APP_KEY = "WJ9mxZSYJBYQL91FFowN6X"
# 签到场次周期轮换（2026-11 场次）；运行时会自动从签到页 activityInfo 发现最新 ID，此处仅兜底
SIGN_IN_ACTIVITY_ID = "2116078703745441792"
SIGN_IN_PAGE_PATH = "/bp/b371ce270f7509f0"
CREDITS_ADD_ACTION_ID = "1788913e6d9e4683b8b9ab0088733560"
# 任务场次（【商城积分乐园】成长任务）内嵌于签到页 taskActivityInfo 节点，运行时动态发现，此处仅兜底
TASK_ACTIVITY_ID = "1919591795180969984"
# App 内 H5（com.oppo.store WebView）请求头特征：网关对 App 链路按 TOKENSID 会话校验
APP_CONST_TOKEN = "GxZ5UMBinzhFCBUEURPcU9YriSSLdQnb@bj"
APP_UA = (
    "Mozilla/5.0 (Linux; Android 12; PJJ110 Build/V417IR; wv) AppleWebKit/537.36 "
    "(KHTML, like Gecko) Version/4.0 Chrome/110.0.5481.154 Mobile Safari/537.36 "
    "oppostore/500401 ColorOS/ brand/OPPO model/PJJ110;kyc/h5face;kyc/2.0;"
    "netType:NETWORK_WIFI;appVersion:500401;packageName:com.oppo.store"
)


def _decode_jwt_payload(token: str) -> Optional[Dict[str, Any]]:
    """从 JWT 令牌中解析 Payload 字典。"""
    try:
        parts = token.split(".")
        if len(parts) >= 2:
            padded = parts[1] + "=" * ((4 - len(parts[1]) % 4) % 4)
            return json.loads(base64.urlsafe_b64decode(padded.encode("utf-8")).decode("utf-8", errors="ignore"))
    except Exception:
        pass
    return None


def _decode_jwt_exp(token: str) -> Optional[int]:
    """从 JWT webAccessToken 中提取 exp 过期时间戳（秒级）。

    统一走共享引擎 cookie_validity（规则 8）：毫秒级 exp（App 端 TOKENSID 等）
    由 cv._norm_epoch 归一化，TOKEN_ 前缀不影响第 2 段 payload 定位。
    """
    return cv.parse_jwt_exp(token)


def _parse_cookie_items(raw_cookie: str) -> Dict[str, str]:
    """解析 Cookie 字符串为键值字典。"""
    items: Dict[str, str] = {}
    for part in raw_cookie.split(";"):
        part = part.strip()
        if not part or "=" not in part:
            continue
        k, v = part.split("=", 1)
        items[k.strip()] = v.strip()
    return items


def _format_cookie_str(items: Dict[str, str]) -> str:
    """将 Cookie 字典序列化为请求头格式。"""
    return "; ".join(f"{k}={v}" for k, v in items.items() if k and v is not None)


def _extract_user_info(cookie_items: Dict[str, str]) -> Tuple[str, str, str]:
    """从 Cookie 的 memberinfo 字段提取昵称、UID 与 oid；缺失时回退 TOKENSID 载荷。"""
    member_raw = cookie_items.get("memberinfo", "")
    if member_raw:
        try:
            unquoted = urllib.parse.unquote(member_raw)
            data = json.loads(unquoted)
            uid = str(data.get("id", "") or "")
            name = str(data.get("name", "") or "")
            oid = str(data.get("oid", "") or "")
            if uid:
                return name, uid, oid
        except Exception:
            pass
    raw = cookie_items.get("TOKENSID", "")
    payload = _decode_jwt_payload(raw[6:] if raw.startswith("TOKEN_") else raw)
    if isinstance(payload, dict) and payload.get("id"):
        return "", str(payload["id"]), ""
    return "", "", ""


def _generate_pkce_pair() -> Tuple[str, str]:
    """生成符合 HeyTap Web SDK 规范的 PKCE 密钥对 (codeVerifier, codeChallenge)。

    codeVerifier: 43 位随机字母数字 [A-Za-z0-9]
    codeChallenge: SHA-256 哈希后的 16 进制小写字符串 (Hex Digest)
    """
    chars = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789"
    code_verifier = "".join(secrets.choice(chars) for _ in range(43))
    code_challenge = hashlib.sha256(code_verifier.encode("utf-8")).hexdigest()
    return code_verifier, code_challenge


def _try_refresh_oppo_token(http: Http, cookie_items: Dict[str, str]) -> Tuple[bool, Dict[str, str], str]:
    """[DEPRECATED / UNREACHABLE] HeyTap 账号中心 SSO + PKCE 换票。

    **This path cannot succeed and is kept only as a record of the Web SDK
    protocol shape. Do not rely on it for renewal.**

    Why it is unreachable:
      - acIdAuthSession is a cookie of the HeyTap account-centre H5 page
        (id.heytap.com). The OPPO Store App / its WebView never carries it, so
        an App-sourced cookie has no such field (the only working credential
        today is TOKENSID).
      - The account centre no longer issues it either: a 2026-12-03 probe of
        id.heytap.com returned no Set-Cookie and the page contained no
        acIdAuthSession reference.
      - The input is therefore always empty, so the function always returns the
        "missing acIdAuthSession" branch before any network call.
      - Even if a value existed, the exchange yields only a 24h
        webAccessToken — it cannot mint a new 30-day TOKENSID.

    Historical protocol (逆向自 account_web_sdk 与 heytap_login-sdk adapters):
    1. GET /cn/oapi/auth/api/account/state — OAuth state
    2. PKCE pair (43-char verifier, SHA-256 challenge)
    3. GET id.heytap.com/.../auth-and-callback with acIdAuthSession -> code
    4. POST /cn/oapi/auth/api/account/login {code, state, codeVerifier}
    5. Merge Set-Cookie + JSON into the 24h webAccessToken
    """
    ac_session = cookie_items.get("acIdAuthSession", "")
    if not ac_session:
        return False, cookie_items, (
            "缺少 acIdAuthSession（该值仅存在于欢太账号中心 H5 页面，App 端不提供，"
            "换票路径已失效；请改用 OPPO 商城 App 抓包的 TOKENSID）"
        )

    # 步骤 1: 请求商城鉴权状态拉取 state
    state = ""
    try:
        state_url = f"{BASE_HOST}/cn/oapi/auth/api/account/state?bizAppKey={BIZ_APP_KEY}"
        resp_state = http.request("GET", state_url, timeout=15, retries=1)
        if resp_state and resp_state.code == 200:
            s_data = resp_state.json() or {}
            if isinstance(s_data.get("data"), dict):
                state = str(s_data["data"].get("state", "") or "")
    except Exception:
        pass

    if not state:
        state = uuid.uuid4().hex

    # 步骤 2: 生成 PKCE 密钥对
    code_verifier, code_challenge = _generate_pkce_pair()

    # 步骤 3: 访问欢太 SSO 换票授权中心获取 code
    callback_url = f"{BASE_HOST}/?state={state}"
    auth_params = {
        "bizAppKey": BIZ_APP_KEY,
        "callback": callback_url,
        "codeChallenge": code_challenge,
        "toRegisterPage": "false",
        "enablePKCEMode": "true",
    }
    auth_url = f"{SSO_ORIGIN}/identity/web/v1/authn/auth-and-callback?{urllib.parse.urlencode(auth_params)}"
    # Origin/Referer must identify the SSO host itself, not the shop host: the
    # auth-and-callback endpoint rejects a foreign Origin with
    # {"code":403,"error":{"message":"reject invalid cross origin request"}}
    # (2026-12-03: the chain never reached the code step because BASE_HOST was
    # sent here, so the exchange silently never worked).
    sso_headers = {
        "User-Agent": DEFAULT_UA,
        "Referer": f"{SSO_ORIGIN}/",
        "Origin": SSO_ORIGIN,
        "Cookie": f"acIdAuthSession={ac_session}",
    }

    auth_code = ""
    try:
        resp_auth = http.request("GET", auth_url, headers=sso_headers, timeout=15, retries=1)
        if resp_auth and resp_auth.code in (301, 302, 303, 307, 308):
            loc = resp_auth.headers.get("location") or resp_auth.headers.get("Location") or ""
            if loc:
                parsed_loc = urllib.parse.urlparse(loc)
                q_dict = urllib.parse.parse_qs(parsed_loc.query)
                if "code" in q_dict:
                    auth_code = q_dict["code"][0]
        elif resp_auth and resp_auth.code == 200:
            auth_json = resp_auth.json() or {}
            if isinstance(auth_json.get("data"), dict):
                auth_code = str(auth_json["data"].get("code", "") or "")
            elif "authCode" in auth_json:
                auth_code = str(auth_json["authCode"] or "")
    except Exception as e:
        return False, cookie_items, f"SSO 授权中心请求异常: {e}"

    if not auth_code:
        return False, cookie_items, (
            "SSO 未下发授权 code（该换票路径已失效：acIdAuthSession 仅存在于账号中心 H5，"
            "App 端不提供；请用 App 抓包的 TOKENSID）"
        )

    # 步骤 4: 商城后端使用授权码与 PKCE verifier 换取会话
    login_url = f"{BASE_HOST}/cn/oapi/auth/api/account/login"
    login_body = {
        "code": auth_code,
        "state": state,
        "codeVerifier": code_verifier,
    }
    login_headers = {
        "Content-Type": "application/json",
        "Origin": BASE_HOST,
        "Referer": f"{BASE_HOST}/",
        "User-Agent": DEFAULT_UA,
    }
    try:
        resp_login = http.request("POST", login_url, json_data=login_body, headers=login_headers, timeout=15, retries=1)
    except Exception as e:
        return False, cookie_items, f"换票登录网关异常: {e}"

    if not resp_login or resp_login.code != 200:
        err_hint = resp_login.text[:100] if resp_login else "无响应"
        return False, cookie_items, f"换票登录失败: HTTP {resp_login.code if resp_login else 'None'} ({err_hint})"

    login_res = resp_login.json() or {}
    if login_res.get("code") != 200 and not login_res.get("success"):
        return False, cookie_items, f"换票拒绝: {login_res.get('message', '未知错误')}"

    # 步骤 5: 从 CookieJar 和响应实体提取更新凭据
    new_items = dict(cookie_items)
    for c in http.jar:
        if c.name and c.value:
            new_items[c.name] = c.value

    if isinstance(login_res.get("data"), dict):
        d = login_res["data"]
        for k in ("webAccessToken", "memberinfo", "oppo_track_id"):
            if k in d and d[k]:
                new_items[k] = str(d[k])

    new_token = new_items.get("webAccessToken", "")
    if not new_token:
        return False, cookie_items, "换票响应缺少 webAccessToken"

    return True, new_items, "换票续期成功"


def _resolve_sign_points(sign_res: Dict[str, Any], sign_detail_data: Dict[str, Any]) -> Optional[int]:
    """解析本次签到实际入账积分（2026-11 场次实测 2 积分/天，旧硬编码 +10 已失真）。

    优先取 signIn 响应 data 中的常见奖励字段，回退签到详情 baseAwards 中 signTime==今日(BJT)
    的积分档位（awardType 1 为积分，2 为券类不计）；均不可得返回 None，由调用方省略积分数标注。
    """
    data = sign_res.get("data")
    if isinstance(data, dict):
        for key in ("awardValue", "points", "score", "integral", "credit", "credits", "amount"):
            val = data.get(key)
            if val:
                try:
                    parsed = int(val)
                except (TypeError, ValueError):
                    continue
                if parsed > 0:
                    return parsed
    detail_root = sign_detail_data.get("data") if isinstance(sign_detail_data.get("data"), dict) else {}
    base_awards = detail_root.get("baseAwards") or []
    today_str = datetime.now(BJT).strftime("%Y-%m-%d")
    for award in base_awards:
        if not isinstance(award, dict):
            continue
        if str(award.get("signTime", "")) != today_str:
            continue
        if award.get("awardType") not in (None, 1, "1"):
            continue
        try:
            parsed = int(award.get("awardValue") or 0)
        except (TypeError, ValueError):
            continue
        if parsed > 0:
            return parsed
    return None


def _run_account(cookie_str: str, index: int, total: int) -> Tuple[bool, str]:
    raw_cookie = cookie_str.strip()
    env_hash = hashlib.md5(raw_cookie.encode("utf-8")).hexdigest()
    redis_key = f"cat_checkin:state:oppo_{index}"
    state_file = f".oppo_state_{index}.json"

    # 1. 加载双层持久化状态（Upstash Redis + 本地 State）
    state = load_kv_state(redis_key, state_file) or {}
    cur_cookie = raw_cookie
    if state.get("env_hash") == env_hash and state.get("cookie"):
        cur_cookie = str(state["cookie"]).strip()

    cookie_items = _parse_cookie_items(cur_cookie)

    # 确保 acIdAuthSession 长效根凭据在状态合并中不遗失
    if "acIdAuthSession" not in cookie_items:
        raw_items = _parse_cookie_items(raw_cookie)
        if "acIdAuthSession" in raw_items:
            cookie_items["acIdAuthSession"] = raw_items["acIdAuthSession"]
        elif state.get("acIdAuthSession"):
            cookie_items["acIdAuthSession"] = str(state["acIdAuthSession"])

    web_token = cookie_items.get("webAccessToken", "")
    tokensid = cookie_items.get("TOKENSID", "")
    has_sso = bool(cookie_items.get("acIdAuthSession"))

    # 兼容旧配置：整串直接粘贴裸 JWT 时视作 webAccessToken
    if not web_token and not tokensid and raw_cookie.startswith("eyJ") and "." in raw_cookie:
        web_token = raw_cookie
        cookie_items["webAccessToken"] = web_token

    # OPPO Store egress: honor only OPPO_PROXY (the sing-box TW residential exit).
    # The CN pool exits block the marketing API path, so proxy_manager no longer
    # aliases OPPO to the CN pool. With no OPPO_PROXY configured, go direct —
    # direct works from a domestic IP (verified 2027-01-01 local run, 2/2 success).
    _eps = get_task_proxy_endpoints("oppo")
    http = Http(proxy=_eps[0].url if _eps else "", task_name="oppo",
                infer_proxy=bool(_eps))
    now_ts = int(time.time())
    web_exp = _decode_jwt_exp(web_token) if web_token else None
    ts_exp = _decode_jwt_exp(tokensid) if tokensid else None

    # 2. 凭证仲裁：TOKENSID（约 30 天，主方案）> webAccessToken（24 小时）
    #    SSO 换票分支已不可达（acIdAuthSession 无法获取），见 _try_refresh_oppo_token。
    if ts_exp and ts_exp - now_ts > 300:
        mode = "app"
    elif web_token and (not web_exp or web_exp - now_ts > 300):
        mode = "web"
    elif has_sso:
        print(f"[{index}/{total}] 🔄 检测到 acIdAuthSession，尝试 HeyTap SSO 换票（注：该值仅 H5 有，App 端不存在）...")
        ok_ref, new_items, ref_msg = _try_refresh_oppo_token(http, cookie_items)
        if ok_ref:
            cookie_items = new_items
            web_token = cookie_items.get("webAccessToken", "")
            web_exp = _decode_jwt_exp(web_token)
            mode = "web"
            print(f"[{index}/{total}] ✅ 初始换票成功，已生成有效 webAccessToken")
        else:
            print(f"[{index}/{total}] ❌ 初始换票失败: {ref_msg}")
            return False, f"初始换票失败: {ref_msg}"
    else:
        print(f"[{index}/{total}] ❌ 未检测到有效登录凭据（TOKENSID / webAccessToken 均缺失或已过期）")
        return False, "缺少登录凭据(TOKENSID 或 webAccessToken 或 acIdAuthSession)"

    user_name, user_id, user_oid = _extract_user_info(cookie_items)
    display_id = mask_str(user_id) if user_id else f"账号 #{index}"
    display_name = f"（{mask_str(user_name)}）" if user_name else ""
    print(f"\n[{index}/{total}] 👤 用户: {display_id}{display_name}")

    # 3. 凭据有效期评估与保活
    exp_ts = ts_exp if mode == "app" else web_exp
    if mode == "app":
        rem_sec = (ts_exp or 0) - now_ts
        rem_days = rem_sec / 86400
        exp_dt = datetime.fromtimestamp(ts_exp, tz=BJT).strftime("%Y-%m-%d %H:%M:%S") if ts_exp else "未知"
        print(f"  🔑 App 长效令牌 TOKENSID 有效: 剩余 {rem_days:.1f} 天（到期时间: {exp_dt}）")
        if rem_sec < 3 * 86400:
            print(f"  ⚠️ TOKENSID 即将过期（不足 3 天），请尽快在 OPPO 商城 App 重新登录并抓包更新 OPPO_COOKIE_{index}！")
    elif exp_ts:
        rem_sec = exp_ts - now_ts
        rem_hours = rem_sec / 3600
        exp_dt = datetime.fromtimestamp(exp_ts, tz=BJT).strftime("%Y-%m-%d %H:%M:%S")
        if rem_sec <= 0:
            print(f"  ⚠️ webAccessToken 已于 {exp_dt} 过期！")
            if has_sso:
                print("  🔄 尝试 HeyTap SSO 换票（该路径已失效：acIdAuthSession 无法从 App 获取）...")
                ok_ref, new_items, ref_msg = _try_refresh_oppo_token(http, cookie_items)
                if ok_ref:
                    cookie_items = new_items
                    web_token = cookie_items.get("webAccessToken", "")
                    exp_ts = _decode_jwt_exp(web_token)
                    print(f"  ✅ 换票续期成功！新令牌到期时间: {datetime.fromtimestamp(exp_ts, tz=BJT).strftime('%Y-%m-%d %H:%M:%S') if exp_ts else '未知'}")
                else:
                    print(f"  ❌ 换票续期失败: {ref_msg}")
        elif rem_sec < 300:
            print(f"  ⏳ 凭证即将过期: 剩余 {rem_sec // 60} 分钟（到期时间: {exp_dt}）")
            if has_sso:
                print("  🔄 剩余寿命不足 5 分钟，执行提前静默换票保活...")
                ok_ref, new_items, ref_msg = _try_refresh_oppo_token(http, cookie_items)
                if ok_ref:
                    cookie_items = new_items
                    web_token = cookie_items.get("webAccessToken", "")
                    exp_ts = _decode_jwt_exp(web_token)
                    print(f"  ✅ 静默换票成功！新令牌到期时间: {datetime.fromtimestamp(exp_ts, tz=BJT).strftime('%Y-%m-%d %H:%M:%S') if exp_ts else '未知'}")
                else:
                    print(f"  ⚠️ 提前换票暂未成功 ({ref_msg})，继续尝试使用现有令牌打卡")
        else:
            print(f"  🔑 凭据有效: 剩余 {rem_hours:.1f} 小时（到期时间: {exp_dt}）")
            if not has_sso:
                print("  💡 提示: 若需长期免维护，建议改用 OPPO 商城 App 抓包的 TOKENSID 长效令牌（约 30 天）")

    # 4. 补齐鉴权必须的辅助 Cookie 与请求头（App 模式 / Web 模式分别对齐线上链路）
    sa_id = cookie_items.get("sa_distinct_id") or user_oid or ""
    if "sa_distinct_id" not in cookie_items and sa_id:
        cookie_items["sa_distinct_id"] = sa_id

    if mode == "app":
        # App 链路：网关按 Cookie 中的 TOKENSID 会话校验，辅助字段与 App WebView 抓包保持一致
        cookie_items.setdefault("ENCODE_TOKENSID", tokensid)
        cookie_items.setdefault("source_type", "501")
        cookie_items.setdefault("s_channel", "oppo_appstore")
        cookie_items.setdefault("s_version", "500401")
        cookie_items.pop("authHost", None)
        req_cookie = _format_cookie_str(cookie_items)
        common_headers = {
            "Accept": "application/json, text/plain, */*",
            "Content-Type": "application/json",
            "Cookie": req_cookie,
            "s_channel": "oppo_appstore",
            "source_type": "501",
            "s_version": "500401",
            "osSystem": "android",
            "clientPackage": "com.oppo.store",
            "brand": "OPPO",
            "constToken": APP_CONST_TOKEN,
            "X-Requested-With": "com.oppo.store",
            "Origin": BASE_HOST,
            "Referer": f"{BASE_HOST}{SIGN_IN_PAGE_PATH}?nightModelEnable=true&us=wode&um=qiandaobanner",
            "User-Agent": APP_UA,
        }
    else:
        # Web 链路：OPPO Mall 接口网关校验 cookie 中的 authHost 与 sa_distinct_id，
        # 若未提供易报 403 用户未登录。
        if "authHost" not in cookie_items:
            cookie_items["authHost"] = "www.opposhop.cn"
        req_cookie = _format_cookie_str(cookie_items)
        common_headers = {
            "Accept": "application/json, text/plain, */*",
            "Content-Type": "application/json",
            "Cookie": req_cookie,
            "s_channel": "h5_m",
            "source_type": "504",
            "Origin": BASE_HOST,
            "Referer": f"{BASE_HOST}{SIGN_IN_PAGE_PATH}?nightModelEnable=true&us=huiyuanpindao",
        }
    if sa_id:
        common_headers["sa_distinct_id"] = sa_id

    # 5. 发现当前签到场次与任务场次（内嵌于签到页 HTML 的 activityInfo / taskActivityInfo 节点）
    activity_id = ""
    task_activity_id = ""
    page_html = ""
    try:
        resp_page = http.request("GET", f"{BASE_HOST}{SIGN_IN_PAGE_PATH}", headers=common_headers, timeout=15, retries=1)
        page_html = resp_page.text if resp_page else ""
        # 页面含多个 activityInfo 节点（推荐位等），优先取 activityName 带「签到」的主场次
        m_activity = (
            re.search(r'"activityInfo"\s*:\s*\{"activityId"\s*:\s*"(\d+)"\s*,\s*"activityName"\s*:\s*"[^"]*签到', page_html)
            or re.search(r'"activityInfo"\s*:\s*\{"activityId"\s*:\s*"(\d+)"', page_html)
        )
        if m_activity and m_activity.group(1):
            activity_id = m_activity.group(1)
        # 任务场次在 taskActivityInfo 节点下（键名与 activityInfo 不同，需独立正则）
        m_task_act = re.search(r'"taskActivityInfo"\s*:\s*\{"activityId"\s*:\s*"(\d+)"', page_html)
        if m_task_act and m_task_act.group(1):
            task_activity_id = m_task_act.group(1)
    except Exception:
        pass
    if not activity_id:
        activity_id = SIGN_IN_ACTIVITY_ID
        print(f"  🗓️ 签到场次 activityId: {activity_id}（页面发现失败，使用内置兜底）")
    else:
        print(f"  🗓️ 签到场次 activityId: {activity_id}")
    if not task_activity_id:
        task_activity_id = TASK_ACTIVITY_ID
        print(f"  🧩 任务场次 activityId: {task_activity_id}（页面发现失败，使用内置兜底）")
    else:
        print(f"  🧩 任务场次 activityId: {task_activity_id}")

    # 6. 查询签到详情
    print("  📋 查询签到状态与连签进度...")
    detail_url = f"{BASE_HOST}/api/cn/oapi/marketing/cumulativeSignIn/getSignInDetail?activityId={activity_id}"
    resp_detail = http.request("GET", detail_url, headers=common_headers, timeout=15, retries=1)
    sign_detail_data = {}
    if resp_detail and resp_detail.code == 200:
        sign_detail_data = resp_detail.json() or {}

    # 7. 每日打卡签到
    print("  👉 提交每日打卡签到...")
    sign_in_url = f"{BASE_HOST}/api/cn/oapi/marketing/cumulativeSignIn/signIn"
    sign_body = {
        "activityId": activity_id,
        "creditsAddActionId": CREDITS_ADD_ACTION_ID,
        "business": 1,
    }

    resp_sign = http.request("POST", sign_in_url, json_data=sign_body, headers=common_headers, timeout=15, retries=1)
    sign_res = resp_sign.json() if resp_sign and resp_sign.code == 200 else {}
    code = sign_res.get("code")
    msg = sign_res.get("message", "") or sign_res.get("errorMessage", "")
    sign_ok = False
    gained_points = 0

    if code == 200:
        sign_ok = True
        gained_points = _resolve_sign_points(sign_res, sign_detail_data)
        if gained_points:
            print(f"  🎉 签到成功！获得 +{gained_points} 积分")
        else:
            print("  🎉 签到成功！")
    elif code in (5008, 1001, 1002) or is_already_signed(msg) or "已经签到" in msg or "已签到" in msg or "已完成" in msg:
        sign_ok = True
        print(f"  ℹ️ 今日已签到，跳过打卡 ({msg or '今日已完成签到'})")
    else:
        err_msg = msg or f"HTTP {resp_sign.code if resp_sign else 'No Response'}"
        print(f"  ⚠️ 签到返回: {err_msg}")
        # 若出现会话失效且有 SSO 凭据，尝试反应式换票重试
        if "登录" in err_msg or "auth" in err_msg.lower() or "token" in err_msg.lower() or code == 403:
            if has_sso:
                print("  🔄 检测到登录态失效，正在使用 HeyTap SSO 重新换票重试...")
                ok_ref, new_items, ref_msg = _try_refresh_oppo_token(http, cookie_items)
                if ok_ref:
                    cookie_items = new_items
                    web_token = cookie_items.get("webAccessToken", "")
                    exp_ts = _decode_jwt_exp(web_token)
                    req_cookie = _format_cookie_str(cookie_items)
                    common_headers["Cookie"] = req_cookie
                    # 重试打卡
                    resp_sign = http.request("POST", sign_in_url, json_data=sign_body, headers=common_headers, timeout=15, retries=1)
                    sign_res = resp_sign.json() if resp_sign and resp_sign.code == 200 else {}
                    code = sign_res.get("code")
                    msg = sign_res.get("message", "") or sign_res.get("errorMessage", "")
                    if code == 200:
                        sign_ok = True
                        gained_points = _resolve_sign_points(sign_res, sign_detail_data)
                        if gained_points:
                            print(f"  🎉 重试签到成功！获得 +{gained_points} 积分")
                        else:
                            print("  🎉 重试签到成功！")
                    elif code in (5008, 1001, 1002) or is_already_signed(msg):
                        sign_ok = True
                        print(f"  ℹ️ 重试确认今日已签到，跳过打卡")
                    else:
                        return False, f"换票后重试打卡仍失败: {msg or resp_sign.code}"
                else:
                    return False, f"登录态失效且换票未通过: {ref_msg}"
            else:
                if mode == "app" and not has_sso:
                    return False, f"登录态失效: {err_msg}（TOKENSID 已过期，请在 OPPO 商城 App 重新登录抓包更新 OPPO_COOKIE_{index}）"
                return False, f"登录态失效: {err_msg}"
        else:
            return False, f"签到未确认（code={code}）: {err_msg}"

    # 8. 连签里程碑奖励提取（接口字段为 cumulativeAwards，status==1 表示达成可领）
    sign_data_root = sign_detail_data.get("data") if isinstance(sign_detail_data.get("data"), dict) else {}
    milestones = sign_data_root.get("cumulativeAwards") or sign_data_root.get("cumulativeAwardList") or []
    if milestones:
        for award in milestones:
            award_id = award.get("awardId") or award.get("id")
            award_status = award.get("status")
            award_name = award.get("awardName") or award.get("awardValue") or "里程碑奖励"
            if award_status == 1 and award_id:
                print(f"  🎁 发现可领取的连签里程碑: {award_name}，正在领取...")
                draw_url = f"{BASE_HOST}/api/cn/oapi/marketing/cumulativeSignIn/drawCumulativeAward"
                draw_body = {
                    "activityId": activity_id,
                    "awardId": award_id,
                    "creditsAddActionId": CREDITS_ADD_ACTION_ID,
                    "business": 1,
                }
                resp_draw = http.request("POST", draw_url, json_data=draw_body, headers=common_headers, timeout=15, retries=1)
                draw_res = resp_draw.json() if resp_draw and resp_draw.code == 200 else {}
                if draw_res.get("code") == 200:
                    print(f"  ✅ 领取成功: {award_name}")
                else:
                    print(f"  ℹ️ 领取结果: {draw_res.get('message', '未成功')}")

    # 9. 日常赚积分任务（模拟 App 链路完成浏览任务并领取奖励）
    print("  🚀 获取日常赚积分任务列表...")
    task_url = f"{BASE_HOST}/api/cn/oapi/marketing/task/queryTaskList?activityId={task_activity_id}&source=c"

    def _fetch_task_dtos() -> List[Dict[str, Any]]:
        """拉取任务列表（queryTaskList 携带 timeStamp 头，与 App 抓包对齐；限短超时单次尝试）。"""
        ts_ms = str(int(time.time() * 1000))
        resp = http.request("GET", task_url, headers={**common_headers, "timeStamp": ts_ms}, timeout=15, retries=1)
        list_data = resp.json() if resp and resp.code == 200 else {}
        if isinstance(list_data.get("data"), dict):
            return list_data["data"].get("taskDTOList", []) or []
        return []

    def _claim_award(task: Dict[str, Any], quiet: bool = False) -> Tuple[bool, int]:
        """领取任务奖励 (status 2 -> 3)，返回 (是否入账, 积分)。

        quiet=True 用于容错性尝试（App 端事件直领 / 二次补领），失败仅 info 不入失败行，
        避免状态语义未完全逆向时污染报告 error_lines（规则：⚠️/❌ 行必须对应真实失败）。
        """
        t_id = task.get("taskId")
        t_name = task.get("taskName", "未知任务")
        award_url = (
            f"{BASE_HOST}/api/cn/oapi/marketing/task/receiveAward?taskId={t_id}"
            f"&activityId={task_activity_id}&creditsAddActionId={CREDITS_ADD_ACTION_ID}&business=1"
        )
        resp_award = http.request("GET", award_url, headers=common_headers, timeout=15, retries=1)
        award_res = resp_award.json() if resp_award and resp_award.code == 200 else {}
        aw_code = award_res.get("code")
        aw_data = award_res.get("data") or {}
        if aw_code == 200 and (aw_data.get("receiveStatus") or aw_data.get("awardValue")):
            # 积分兜底顺序：响应 awardValue → 任务配置 pointsNum → 2
            pts_fallback = 2
            attach_cfg = task.get("awardAttachConfig") or {}
            try:
                pts_fallback = int(attach_cfg.get("pointsNum") or 2)
            except (TypeError, ValueError):
                pass
            try:
                pts = int(aw_data.get("awardValue") or pts_fallback)
            except (TypeError, ValueError):
                pts = pts_fallback
            print(f"    🎉 领奖成功: {t_name} (+{pts} 积分)")
            return True, pts
        if aw_code == 1000005:
            print(f"    ℹ️ 已领取或未达标: {t_name}")
        elif quiet:
            aw_msg = award_res.get("message") or award_res.get("errorMessage", "未知错误")
            print(f"    ℹ️ 暂不可领: {t_name} ({aw_msg})")
        else:
            aw_msg = award_res.get("message") or award_res.get("errorMessage", "未知错误")
            print(f"    ⚠️ 领奖失败: {t_name} ({aw_msg})")
        return False, 0

    task_dtos: List[Dict[str, Any]] = []
    try:
        task_dtos = _fetch_task_dtos()
    except Exception:
        pass

    task_success_cnt = 0
    task_total_points = 0
    dwell_budget = 60.0  # 浏览驻留总预算（秒/账号），保护 registry 超时
    # 任务阶段硬上限（覆盖落地页+驻留+上报+领奖+二次补领）：到点停止剩余任务，
    # 为账号状态落盘与后续账号执行预留时间，防慢响应链耗尽 registry 超时被强杀
    task_deadline = time.monotonic() + 90.0
    claim_attempted: set = set()  # 已尝试过领奖的任务（首轮失败者交框架重试，二次补领不重复领取）
    if task_dtos:
        print(f"  📦 发现 {len(task_dtos)} 项活动任务，正在自动处理...")
        for t in task_dtos:
            if time.monotonic() >= task_deadline:
                print("    ⏭️ 任务阶段时限已到，跳过剩余任务（为状态保存与后续账号预留时间）")
                break
            t_id = t.get("taskId")
            t_name = t.get("taskName", "未知任务")
            t_type = t.get("taskType", 1)
            t_status = t.get("taskStatus", 1)
            user_event = t.get("userEventStatus")

            # 已完成并已领奖 (status 3: FINISHED)
            if t_status == 3:
                print(f"    ℹ️ 今日已领奖: {t_name}")
                continue

            # 步骤零：App 端事件类任务（如打开消息通知）userEventStatus==1 表示完成事件已上报，
            # 状态可能仍停在 1 —— 直接尝试领奖；状态语义未完全逆向，容错处理（quiet）
            if user_event == 1 and t_status == 1 and t_id:
                claim_attempted.add(str(t_id))
                ok_claim, pts = _claim_award(t, quiet=True)
                if ok_claim:
                    task_success_cnt += 1
                    task_total_points += pts
                continue

            # 步骤一：浏览类日常任务 (taskType == 1)：先 GET 落地页模拟打开并驻留 browseTime 秒
            # （「浏览5秒可领奖励」），再上报完成 (status 1: PREPARE_FINISH -> 2: GO_AWARD)。
            # 其余类型（预约/点赞/认证/首单等）需真实用户操作或存在风控/真实副作用，不自动化。
            if t_status == 1 and t_type == 1 and t_id:
                link = (t.get("attachConfigTwo") or {}).get("link") or t.get("actionUrl") or ""
                # 落地页 URL 来自远程任务列表（不可信输入）：仅当 https 且 host 属于商城域名
                # （opposhop.cn 及其子域）时才携带账号凭据（Cookie/constToken）；第三方落地页
                # 改用不带任何凭据的独立直连客户端模拟访问，防止 TOKENSID 泄漏给外部域。
                # 请求显式限短超时（timeout=10）并单次尝试（retries=1），防慢响应 × 重试退避
                # 耗尽 registry 时限；task_deadline 到点后跳过落地页与驻留直接上报
                if link and dwell_budget > 0 and time.monotonic() < task_deadline:
                    link_parts = urllib.parse.urlsplit(link)
                    link_host = (link_parts.hostname or "").lower()
                    trusted_link = link_parts.scheme == "https" and (
                        link_host == "opposhop.cn" or link_host.endswith(".opposhop.cn")
                    )
                    try:
                        if trusted_link:
                            http.request(
                                "GET",
                                link,
                                headers={**common_headers, "Referer": f"{BASE_HOST}{SIGN_IN_PAGE_PATH}?nightModelEnable=true&us=jifensdk&um=2435"},
                                timeout=10,
                                retries=1,
                            )
                        else:
                            Http(proxy="", infer_proxy=False).request(
                                "GET",
                                link,
                                headers={"User-Agent": APP_UA, "Accept": "text/html,application/xhtml+xml,*/*"},
                                timeout=10,
                                retries=1,
                            )
                    except Exception:
                        pass
                    try:
                        browse_sec = int((t.get("attachConfigOne") or {}).get("browseTime") or 0)
                    except (TypeError, ValueError):
                        browse_sec = 0
                    pause = max(0.0, min(browse_sec, 8)) + random.uniform(0.3, 1.5)
                    pause = min(pause, dwell_budget)
                    dwell_budget -= pause
                    if pause > 0:
                        time.sleep(pause)

                report_url = f"{BASE_HOST}/api/cn/oapi/marketing/taskReport/signInOrShareTask?taskId={t_id}&activityId={task_activity_id}&taskType={t_type}"
                resp_rep = http.request("GET", report_url, headers=common_headers, timeout=15, retries=1)
                rep_res = resp_rep.json() if resp_rep and resp_rep.code == 200 else {}
                if rep_res.get("code") == 200 and rep_res.get("data") == 200:
                    t_status = 2
                else:
                    rep_msg = rep_res.get("message", "")
                    if "上限" in rep_msg or "完成" in rep_msg:
                        t_status = 2
                    else:
                        print(f"    ⏩ 跳过: {t_name} ({rep_msg or '未达成条件'})")
                        continue
                time.sleep(0.5)

            # 步骤二：待领奖状态 (status 2: GO_AWARD)，领取积分奖励 (2 -> 3)；
            # 非浏览类任务若被用户手动做到可领奖状态，也在此兜底领取
            if t_status == 2 and t_id:
                claim_attempted.add(str(t_id))
                ok_claim, pts = _claim_award(t)
                if ok_claim:
                    task_success_cnt += 1
                    task_total_points += pts
                time.sleep(0.5)

        # 步骤三：二次补领 —— 上报与领取间存在服务端状态流转延迟，收尾重查一次任务列表，
        # 仅补领「新流转到待领奖 (status 2) 且首轮未尝试过领奖」的任务（单次重查，非轮询）；
        # 首轮已尝试过领奖的失败任务不在脚本内重试，交由框架重试梯子处理；
        # 任务阶段时限已到时整体跳过，为状态落盘与后续账号预留时间
        if time.monotonic() < task_deadline:
            try:
                second_dtos = _fetch_task_dtos()
                for t in second_dtos:
                    t_id = t.get("taskId")
                    if t.get("taskStatus") == 2 and t_id and str(t_id) not in claim_attempted:
                        ok_claim, pts = _claim_award(t, quiet=True)
                        if ok_claim:
                            task_success_cnt += 1
                            task_total_points += pts
            except Exception:
                pass

    # 10. 查询会员总积分资产
    total_credit = "未知"
    credit_url = f"{BASE_HOST}/api/cn/oapi/marketing/member/queryMemberCreditInfo"
    resp_credit = http.request("GET", credit_url, headers=common_headers, timeout=15, retries=1)
    if resp_credit and resp_credit.code == 200:
        cr_data = resp_credit.json() or {}
        if isinstance(cr_data.get("data"), dict):
            c_info = cr_data["data"]
            total_credit = str(c_info.get("amount") if c_info.get("amount") is not None else c_info.get("credit", "未知"))
            lvl = c_info.get("userLevel", "")
            worth = c_info.get("deductibleAmountText", "")
            worth_desc = f"，抵扣金: {worth}" if worth else ""
            print(f"  💰 账户积分余额: {total_credit} (Lv.{lvl}{worth_desc})")
        else:
            print(f"  💰 当前账户总积分: {total_credit}")

    # 11. 持久化最新状态至 Upstash Redis 与本地文件；凭据有效期经共享引擎跟踪
    # （learn → update_state → mark_ok → build_tag，标签口径与 alert_levels/report_fields 一致）
    ref_token = cookie_items.get("refreshToken", "")
    if not ref_token and web_token:
        payload = _decode_jwt_payload(web_token)
        if payload and isinstance(payload, dict):
            ref_token = str(payload.get("refreshToken", "") or "")

    final_cookie = _format_cookie_str(cookie_items)
    learned = cv.learn_from_jar(http.jar)
    tracked = cv.update_state(dict(state), final_cookie, learned)
    cv.mark_ok(tracked)  # 成功运行日入账（无解析有效期凭据按执行天数反推寿命）
    tag = cv.tag_for(
        final_cookie,
        tracked,
        learned,
        credential_match=lambda n: n in ("TOKENSID", "ENCODE_TOKENSID", "webAccessToken"),
    )
    if tag:
        print(f"  {tag.lstrip(' |')}")

    save_kv_state(
        redis_key,
        state_file,
        {
            **tracked,
            "cookie": final_cookie,
            "webAccessToken": web_token,
            "refreshToken": ref_token,
            "acIdAuthSession": cookie_items.get("acIdAuthSession", ""),
            "exp": exp_ts or 0,
            "env_hash": env_hash,
            "updated_at": datetime.now(BJT).strftime("%Y-%m-%d %H:%M:%S"),
        },
    )

    summary_desc = f"打卡成功，刷完 {task_success_cnt} 个任务 (+{task_total_points}分)，总积分: {total_credit}"
    return True, summary_desc


def main() -> None:
    print("=" * 50)
    print("📱 OPPO商城 每日打卡与赚积分任务")
    print("=" * 50)

    cookies = env_seq(PREFIX, "COOKIE", required=False)
    if not cookies:
        raw_cookie = os.getenv("OPPO_COOKIE", "").strip()
        if raw_cookie:
            cookies = [raw_cookie]

    if not cookies:
        print("❌ 未检测到 OPPO 登录凭据，请在 .env 配置 OPPO_COOKIE_1")
        sys.exit(1)

    total = len(cookies)
    success_count = 0
    statuses: List[str] = []

    for idx, c in enumerate(cookies, 1):
        # 多账号随机错峰：同 IP 连续打卡易构成设备聚类信号（遵循 modelscope 反聚类前例）
        if idx > 1:
            gap = random.uniform(10, 30)
            print(f"\n⏳ 账号间随机错峰 {gap:.0f}s ...")
            time.sleep(gap)
        try:
            ok, desc = _run_account(c, idx, total)
            if ok:
                success_count += 1
                statuses.append(desc)
            else:
                statuses.append(f"失败: {desc}")
        except Exception as exc:
            print(f"[{idx}/{total}] ❌ 执行异常: {exc}")
            statuses.append(f"异常: {exc}")

    print("\n" + "=" * 50)
    print(f"🏁 执行完毕: 成功 {success_count}/{total} 个账号")
    print("=" * 50)

    # 任一账号失败即整体失败（对齐 ima 先例），交由框架重试梯子重跑；已签到账号幂等无副作用
    if success_count < total:
        sys.exit(1)


if __name__ == "__main__":
    main_guard(main)
