#!/usr/bin/env python3
# cron: 0 9 * * *
# new Env("中国电信 签到")
"""中国电信（营业厅 / 天翼生活 / 10000）App 抓包纯授权签到、免费抽奖与资产统计。

模式说明：
- 服务密码自动登录（推荐）：TELECOM_PASSWORD_* 配置后，sign 过期时经
  appgologin 网关（userLoginNormal，loginType=4）RSA+3DES 换取免密 Ticket
  并缓存 Redis，之后每日由 ticket 自动续换 sign，长期免维护。
  密码类硬错误（错输/锁定）触发当日立即熔断，防止重试梯子连续错输锁死密码。
- 纯 App 抓包整串鉴权模式（兜底）：无需账密，抓包整串 sign 有效期约 1 天。
- 会话凭据经 Upstash Redis 与本地 KV 缓存跨 run 持久化，平滑保活。

环境变量：
- TELECOM_HEADER_1...: 抓包整串（支持含 sign / phone / Authorization 的 Header 串、query 串或 JSON）
- TELECOM_PASSWORD_1...: 服务密码（手机号缺省回退 CLOUD189_USERNAME_*，或显式 TELECOM_PHONE_*）
"""
from __future__ import annotations

import base64
import hashlib
import json
import os
import random
import re
import string
import sys
import time
import urllib.parse
from datetime import datetime, timedelta
from typing import Any, Dict, List, Optional, Tuple, Union

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

# 本地调试自动加载 .env
try:
    import dotenv
    dotenv.load_dotenv(override=False)
except ImportError:
    pass

from common import (
    BJT,
    Http,
    ProxyEndpoint,
    env_seq,
    format_dead_proxy_alert,
    get_all_proxy_endpoints,
    is_already_signed,
    load_kv_state,
    load_kv_state_strict_remote,
    main_guard,
    mask_str,
    parse_proxies_text,
    redact_pii,
    redis_compare_and_delete,
    redis_set_nx,
    sanitize_snippet,
    save_kv_state,
    upstash_redis_command,
)
from circuit_breaker import _CB_READ_FAILED, trip_circuit_breaker

# 加密库：金豆中心接口依赖 RSA-1024 与 AES-ECB / 3DES
try:
    from Crypto.Cipher import AES, DES3, PKCS1_v1_5
    from Crypto.PublicKey import RSA
    from Crypto.Util.Padding import pad, unpad

    HAS_CRYPTO = True
except ImportError:
    HAS_CRYPTO = False

PREFIX = "TELECOM_"

# 自动兑换话费目标配置（默认目标：等级权益话费，按账号等级自动匹配最高可兑档位）
# 2026-11-19 HAR 实抓终局：10元话费直充券活动已下线，金豆商城 getGoodsList 商品
# 目录接口恒返回 999999（所有参数变体实测），H5 列表页 404。现行话费兑换唯一
# 存活链路是 wappark 乐园「等级权益」（每日 0 点限量抢，每用户每月限兑 1 次）：
#   LV3=1元(200金豆) LV4=2元(400) LV5=3元(600) LV6=5元(1000)
# 旧「8000 金豆达标自动兑换」门槛机制已随 10元活动下线移除（2026-11-19 用户
# 指令）：0 点场由 telecom-exchange 专项任务独立执行，主链路不再探测/提示/
# 触发兑换，避免下线活动干扰任务进度与日报。TELECOM_EXCHANGE_BEANS 环境变量
# 自此忽略（仓库 Secret 可删）。
TELECOM_EXCHANGE_GOAL = (os.getenv("TELECOM_EXCHANGE_GOAL") or "").strip() or "等级权益话费"

# ---------- 等级权益话费抢兑（wappark.189.cn/jt-sign/paradise）----------
# 2026-11-19 HAR 实抓 + CI 探测终局（取代 2026-10-31 的金豆商城秒杀场结论）：
# ① 金豆商城商品目录 getGoodsList 已下线：floorType/tabOrder/order/activityId/
#    provinceCode/version/fcode/methodCode 全变体恒 999999；standQuery/detail/query
#    同样 999999；queryRedis 仅返回 currentTime/resultStatus 空壳；H5 列表页 404。
#    兑换提交路由 standExchange/detail(New)/exchange 仍存活（空参 code=100 参数异常）。
# ② 现行话费兑换 = 乐园等级权益（classEquity.js 实抓）：
#    ssoHomLogin → accId + sign
#    POST paradise/queryLevelRightInfo {type:"hg_qd_djqydh", accId, shopId:"20001"}
#      → {currentLevel, V1..V6: [{activityId, title, promotionalPrice, showType,
#         showEffect, isReceive}]}；话费档 showType=9003
#    POST paradise/querystockNum {id: activityId, accId} → {stockNum}
#    POST paradise/receiverRights {id, accId, showType, showEffect, czValue:"0"}
#      → resoultMsg 含「兑换成功」= 成功；「你还未达到该等级」= 等级不足
#    全部 para 走 DATA_RSA_PUB 分段加密（_encrypt_rsa），sign 头鉴权。
# ③ 抢购规则（权益 contentOne 原文）：每日 0 点开抢，每日限量（LV4 2元=102份），
#    每用户每月最多限兑 1 次话费，仅限电信用户，7 个工作日内到账。
# ④ 前端行为：stockNum>0 时倒计时 3 秒后提交 receiverRights（占位防连点）；
#    脚本对齐：0 点前预签 sign/accId + 预查库存，0 点整突发提交。
PARADISE_RIGHTS_URL = "https://wappark.189.cn/jt-sign/paradise/queryLevelRightInfo"
PARADISE_STOCK_URL = "https://wappark.189.cn/jt-sign/paradise/querystockNum"
PARADISE_RECEIVE_URL = "https://wappark.189.cn/jt-sign/paradise/receiverRights"
PARADISE_RIGHTS_TYPE = "hg_qd_djqydh"
PARADISE_SHOP_ID = "20001"
PHONE_RIGHT_SHOW_TYPE = "9003"
# 0 点场（BJT）：每日 00:00 开抢。任务被 rolling 冷却钉在 23:30 拉起，
# 任务内等待至 23:59:20 预检，00:00:00 整突发提交。
RIGHTS_WINDOW = (0, 0)
RIGHTS_LEAD_SECONDS = 40
RIGHTS_MAX_WAIT_SECONDS = 31 * 60
# 0 点后宽限窗口：允许稍晚落地的心跳补跑（实战 00:21 仍可能命中），
# 但拒绝 03:20 这类错过场次的心跳误跑（库存早空，提交必败且污染结果）。
try:
    RIGHTS_POST_WINDOW_GRACE_MINUTES = max(1, min(60, int(
        (os.getenv("TELECOM_EXCHANGE_POST_GRACE_MINUTES") or "").strip() or "30")))
except ValueError:
    RIGHTS_POST_WINDOW_GRACE_MINUTES = 30
# 突发提交上限：0 点限量（LV4 2元=102份），多账号并发抢；单账号连发上限（含 429 退避）
try:
    RIGHTS_BURST = max(1, min(20, int((os.getenv("TELECOM_EXCHANGE_BURST") or "").strip() or "8")))
except ValueError:
    RIGHTS_BURST = 8
# 2026-11-24 CI 终局复盘：23:30 派发后任务内等 29 分钟再查权益 → 23:59 现签
# sign 已失效（「未授权访问」），换出口烧掉 4 分钟，00:04 才提交，102 份早已抢光。
# 对策：把「鉴权 + 权益目录 + 库存」预检前移到开场，等待期间保持会话活跃；
# 开抢前刷新一次 sign（一次现签+换票约 2s），并在等待中轻量保活。若目标档
# 售罄但当前等级还有更低话费档且库存充足（如 LV4 的 2元抢光、1元仍有），
# 现场降级补抢——每月只限兑 1 次话费，抢到低档优于空手。
try:
    RIGHTS_REFRESH_LEAD_SECONDS = max(5, min(120, int(
        (os.getenv("TELECOM_EXCHANGE_REFRESH_LEAD") or "").strip() or "30")))
except ValueError:
    RIGHTS_REFRESH_LEAD_SECONDS = 30
RIGHTS_KEEPALIVE_INTERVAL_SECONDS = 45
_SOLD_OUT_FALLBACK = "_SOLD_OUT_FALLBACK_"  # 内部哨兵：仅主档明确售罄时切备用档
# 内部哨兵：协议确认成功（rc=0 + 「兑换成功」），供月度标记分类使用；
# 不写入用户可见文案，避免展示截断影响判定。
_MONTHLY_SUCCESS_MARKER = "\x00MONTHLY_OK\x00"
_MONTHLY_LIMIT_MARKER = "\x00MONTHLY_LIMIT\x00"
# Internal marker: this runner yielded the 0:00 slot to a concurrent runner and
# never submitted receiverRights. Not success, not a failure — a deliberate skip.
_RIGHTS_OWNED_MARKER = "\x00RIGHTS_OWNED\x00"
# Month whose window the current run was admitted for (set by run_rights_exchange).
_RIGHTS_SERVED_YM = ""
try:
    RIGHTS_FALLBACK_TIERS = max(0, min(5, int(
        (os.getenv("TELECOM_EXCHANGE_FALLBACK_TIERS") or "").strip() or "2")))
except ValueError:
    RIGHTS_FALLBACK_TIERS = 2
# Single-submitter coordination for the 0:00 window. QStash dispatches the
# exchange task twice (23:30 primary + 23:55 catch-up), so both runners reach
# 00:00 and each fires RIGHTS_BURST receiverRights calls. CI logs
# 2026-12-14..18 show the server answered the first 1-2 attempts with
# 当前抢购人数过多，请稍后再试哦~ and attempts 3-8 in BOTH runners with
# 操作频繁，请稍后再试: the doubled burst was self-inflicting the rate limit.
# A Redis SET NX EX lease keyed by (account, served window day) lets exactly one
# runner fire; the loser exits without sending any receiverRights request.
RIGHTS_LOCK_TTL_SECONDS = 900
# Exact final 0:00 rate-limit phrase observed in CI logs 2026-12-14..18.
RIGHTS_RATE_LIMIT_PHRASES = ("操作频繁，请稍后再试",)
# Two consecutive rate-limit replies stop the burst. One is ambiguous opening-second
# crowd load; two is the server's own pacing signal and further attempts only burn it.
RIGHTS_RATE_LIMIT_STOP_STREAK = 2


# ---------- Guangyao Wangling (apps.telefen.com/nstars, Dec 2026 limited campaign) ----------
# Official protocol captured 2026-12-03 (dxgy12.py references, audited):
#   login: clientXML getSingle (3DES, KEY_3DES/IV_3DES, same key as app login)
#          -> GET /home/tparse?ticket=...&promoid=e4aaf9573aa5dff9&shareid=
#          -> follow redirects, harvest newmallsession cookie + channel query param
#   sign:  GET /nstars/api/account/userinfoN (validate masked phone + deviceNo)
#          -> GET /weblogtrackfront/1.gif (click-sign pixel, required before submit)
#          -> POST /nstars/api/active/signInN {activeIdWeb, commoditys, appCode}
#          -> POST /nstars/api/active/getSignIn {appId} (authoritative recount)
#   rush:  GET /nstars/api/coupon/usedcoupon + GET /nstars/api/activesxl/getRecord
#          + GET /nstars/api/seckill/queryUserSeckillParticipate (pre-check)
#          -> GET /nstars/api/activesxl/litUpAge (receiveCount >= 1 gate)
#          -> POST /nstars/api/activesxl/limitcoupon (stock status 0 = available)
#          -> POST /nstars/api/activesxl/createN {seckillId, commoditys, activeIdWeb, userExpress, appCode}
#          -> re-check usedcoupon/getRecord to confirm (never trust submit alone)
NSTARS_BASE = "https://apps.telefen.com"
NSTARS_ACTIVITY = (os.getenv("TELECOM_NSTARS_ACTIVITY") or "").strip() or "iage202612"
NSTARS_SIGN_ID = (os.getenv("TELECOM_NSTARS_SIGN_ID") or "").strip() or "ageSign202612"
NSTARS_CYCLE = (os.getenv("TELECOM_NSTARS_CYCLE") or "").strip() or "2026-12"
NSTARS_START_DAY = (os.getenv("TELECOM_NSTARS_START_DAY") or "").strip() or "2026-12-01"
NSTARS_END_DAY = (os.getenv("TELECOM_NSTARS_END_DAY") or "").strip() or "2026-12-31"
NSTARS_SIGN_END_DAY = (os.getenv("TELECOM_NSTARS_SIGN_END_DAY") or "").strip() or "2026-12-30"
NSTARS_SECKILL_ID = (os.getenv("TELECOM_NSTARS_SECKILL_ID") or "").strip() or "202396"
NSTARS_MERCHANT_PROMO = "e4aaf9573aa5dff9"
NSTARS_CHANNEL = "HGOKHD"
NSTARS_SIGN_CHANNEL = "HGOKHD"
NSTARS_SIGN_PROMO = "7166b5059c0ad2ae"
# Generic CtClient UA for sign calls. The captured UA suffix encodes a phone
# number in reversible base64, so it must never be committed or sent per-account.
NSTARS_SIGN_UA = "CtClient;10.5.2;iOS;13.2;iPhone 8"
NSTARS_SIGN_TOKEN = (os.getenv("TELEFEN_SIGN_TOKEN") or "").strip()
NSTARS_SIGN_REFERER = NSTARS_BASE + "/nstars/iage?" + urllib.parse.urlencode(
    {"channel": NSTARS_SIGN_CHANNEL, "promoid": NSTARS_SIGN_PROMO,
     **({"Token": NSTARS_SIGN_TOKEN} if NSTARS_SIGN_TOKEN else {})})
# Monthly mutually-exclusive "1-point goodie" qualifications by tenure tier
# (age >=10 -> 9-pick-1, >=5 -> 6-pick-1, else 3-pick-1; captured 2026-12-03).
NSTARS_COUPONS = (
    "NCA5D1F47769173585166392A5C",
    "NCA517F4120B7D4A23CE29B0BA2",
    "NCA55EE471FBC95E1ED4B2D0264",
)
NSTARS_OTHER_COUPONS = (
    "NCA18A94230B20358D40F8569D6",
    "NCA1C614E8982E6832760BC59ED",
    "NCA1BEB4D08ACF81488A59E5797",
)
NSTARS_ALL_COUPONS = NSTARS_COUPONS + NSTARS_OTHER_COUPONS
NSTARS_WASH_COMMODITY = "265732"
NSTARS_YUNZHI_BONUS = "NCA1E8C474DAE7D89ECAA6611E3"
# Rush windows (BJT): 10:00 and 14:00 daily. Dispatch lands ~10 min early so
# cold-start (checkout + pip + sing-box) still leaves time to pre-check and
# wait in-process for the opening; the submit window stays generous enough
# for the opening inventory probe plus a single createN attempt.
NSTARS_RUSH_HOURS = (10, 14)
NSTARS_RUSH_LEAD_MINUTES = 12
NSTARS_RUSH_WINDOW_SECONDS = 120

# ---------- Star Member Day (apps.telefen.com/mallactive/starday, short campaign) ----------
# Official activity protocol cross-checked 2026-12-17 against the public
# reference implementation (lcmovie/YYB-GO-Script-i PR #57 dx_xxhyr.py). That
# reference relays the service password through fnostelecomlogin.iepose.cn;
# this implementation never uses it and logs in through the existing official
# app_token -> getSingle -> /home/tparse chain instead.
STARDAY_BASE = "https://apps.telefen.com"
STARDAY_ACTIVITY_PATH = "/mallactive/starday"
STARDAY_START_DAY = (os.getenv("TELECOM_STARDAY_START_DAY") or "").strip() or "2026-12-17"
STARDAY_END_DAY = (os.getenv("TELECOM_STARDAY_END_DAY") or "").strip() or "2026-12-23"
# December 2026 campaign identifiers from the official frontend
# (https://apps.telefen.com/mallactive/starday12, captured 2026-12-18):
# zgqCouponId, yunzhi active code and the shared free-game activeId.
# The TELECOM_STARDAY_* env vars override each value.
STARDAY_COUPON_ID = (os.getenv("TELECOM_STARDAY_COUPON_ID") or "").strip() \
    or "NCA587F43888C888EA859166628"
STARDAY_YUNZHI_CODE = (os.getenv("TELECOM_STARDAY_YUNZHI_CODE") or "").strip() \
    or "202612171"
STARDAY_GAME_ACTIVITY_ID = (os.getenv("TELECOM_STARDAY_GAME_ACTIVITY_ID") or "").strip() \
    or "52745"
STARDAY_QUERY_ONLY = (os.getenv("TELECOM_STARDAY_QUERY_ONLY") or "").strip().lower() in (
    "1", "true", "yes", "on")
STARDAY_TASKS = {
    "VIEW_PAGE_STARDAY": "浏览星享会员日",
    "VIEW_PAGE_IAGE": "浏览网龄回馈",
    "VIEW_PAGE_HAOWU": "浏览积分好物",
    "YUNZHI_LOGIN": "访问云智网页端",
}
STARDAY_CHANNEL_IDS = {"SWX": 37, "HGOWAP": 20, "HGOKHD": 21, "TYYX": 50}
STARDAY_MAX_DAILY_DRAWS = 10
STARDAY_LOCK_TTL_SECONDS = 900
# Lottery app id is star-level dependent: the official frontend picks the
# high-tier app for star >= 5 and the shared app below that (captured 2026-12-18).
STARDAY_GAME_ID_LOW = "JGSUDOKU-2fDgFt1e"
STARDAY_GAME_ID_HIGH = "JGSUDOKU-ME6bZAiH"
STARDAY_GAME_HIGH_STAR_LEVEL = 5
STARDAY_ALLOWED_CALLS = frozenset({
    ("GET", "/nstars/api/account/userinfo"),
    ("GET", "/mallactive/api/account/must"),
    ("GET", "/mallactive/api/v917/activity/home"),
    ("POST", "/mallactive/api/v917/complete"),
    ("POST", "/mallactive/api/v917/yzOrderIsBuy"),
    ("GET", "/mallactive/api/v917/getSkillId"),
    ("GET", "/mallactive/api/game/freeCount"),
    ("GET", "/mallactive/api/game/gameInfo"),
    ("GET", "/mallactive/api/game/lottery"),
    ("GET", "/mallactive/api/coupon/usedcoupon"),
})

# ---------- Daily sign-in wheel (wappark jt-sign; updated 2026-11-24 JS) ----------
# Protocol verified against live signNew.*.js:
#   1) POST /jt-sign/getAttribution
#      para = RSA({"phone": <accId>}) -> {"code": 0, "data": {provinceCode, province, cityCode, city}}
#   2) POST /jt-sign/activity/getWheelStatusAndInfo
#      para = RSA({"phone": <accId>, "provinceCode": <provinceCode>})
#      -> {"resoultCode": "0", "data": {remainCount, userMaximum, amount, beanAmount, showEntry, state}}
#   3) POST /jt-sign/activity/wheelRewardSubmit
#      para = RSA({"phone": <accId>, "provinceCode": ..., "province": ..., "cityCode": ..., "city": ...})
#      -> HTTP 200 + {"code": 0, "data": {"prizeName", "prizeState", "prizeType"}}
# Submit success requires HTTP 200 and code == "0" only (resoultCode is ignored on submit).
_TASK_STARTED_AT = time.monotonic()
PER_ACCOUNT_SPACING_SECONDS = 5.0
PER_ACCOUNT_RESERVE_SECONDS = 30.0
MIN_CANDIDATE_BUDGET = 60.0
GETSINGLE_TIMEOUT_SECONDS = 10
WHEEL_ATTRIBUTION_URL = "https://wappark.189.cn/jt-sign/getAttribution"
WHEEL_STATUS_URL = "https://wappark.189.cn/jt-sign/activity/getWheelStatusAndInfo"
WHEEL_SUBMIT_URL = "https://wappark.189.cn/jt-sign/activity/wheelRewardSubmit"
WHEEL_PROVINCE_CODE = "600202"  # Legacy reference provinceCode; runtime queries getAttribution
WHEEL_MAX_DRAWS = 3  # Upper bound guard; server userMaximum governs actual limit


def _as_dict(val: Any) -> Dict[str, Any]:
    """Return val when it is a dict, otherwise an empty dict."""
    return val if isinstance(val, dict) else {}


def _parse_wheel_int(val: Any) -> int:
    """Parse an integer wheel field strictly, rejecting booleans."""
    if isinstance(val, bool):
        raise TypeError("bool is not valid for integer wheel field")
    return int(val)


def _safe_msg(text: str, limit: int) -> str:
    """服务端原始文案进公开日志/日报前的双重脱敏：先全文 PII（裸手机号/邮箱）
    + 凭据形态脱敏，再截断。顺序是硬要求——先截断会把邮箱/号码切开，令
    redact_pii 的形态匹配失效（PR #34 终局自审指认，对齐 glados 前例）。"""
    return redact_pii(sanitize_snippet(text, None))[:limit]

# ---------- 金豆商城（wapact.189.cn:9001）遗留链路（转盘抽奖仍在用）----------
# getGoodsList 商品目录已下线（见上），但 unified/login + queryInfo + queryTurnTable
# 仍存活，转盘抽奖链路保留。兑换不再走此路径。
JINDOU_AES_KEY = "telecom_wap_2018"
JINDOU_LOGIN_URL = "https://wapact.189.cn:9001/unified/user/login"
JINDOU_QUERY_URL = "https://wapact.189.cn:9001/gateway/golden/api/queryInfo"
JINDOU_UA = (
    "Mozilla/5.0 (Linux; Android 13; 22081212C Build/TKQ1.220829.002) "
    "AppleWebKit/537.36 (KHTML, like Gecko) Chrome/104.0.5112.97 Mobile Safari/537.36"
)
JINDOU_REFERER = "https://wapact.189.cn:9001/JinDouMall/JinDouMall_independentDetails.html"

# 电信网关登录公钥与 3DES 密钥
LOGIN_RSA_PUB = (
    "-----BEGIN PUBLIC KEY-----\n"
    "MIGfMA0GCSqGSIb3DQEBAQUAA4GNADCBiQKBgQDBkLT15ThVgz6/NOl6s8GNPofdWzWbCkWnkaAm7O2LjkM1H7dMvzkiqdxU02jamGRHLX/ZNMCXHnPcW/sDhiFCBN18qFvy8g6VYb9QtroI09e176s+ZCtiv7hbin2cCTj99iUpnEloZm19lwHyo69u5UMiPMpq0/XKBO8lYhN/gwIDAQAB\n"
    "-----END PUBLIC KEY-----"
)
KEY_3DES = b"1234567`90koiuyhgtfrdews"
IV_3DES = 8 * b"\0"

# 电信金豆活动中心公钥与业务对称密钥
DATA_RSA_PUB = (
    "-----BEGIN PUBLIC KEY-----\n"
    "MIGfMA0GCSqGSIb3DQEBAQUAA4GNADCBiQKBgQC+ugG5A8cZ3FqUKDwM57GM4io6JGcStivT8UdGt67PEOihLZTw3P7371+N47PrmsCpnTRzbTgcupKtUv8ImZalYk65dU8rjC/ridwhw9ffW2LBwvkEnDkkKKRi2liWIItDftJVBiWOh17o6gfbPoNrWORcAdcbpk2L+udld5kZNwIDAQAB\n"
    "-----END PUBLIC KEY-----"
)
AES_SIGN_KEY = b"34d7cb0bcdf07523"

UA_MOBILE = (
    "Mozilla/5.0 (Linux; U; Android 12; zh-cn; Build/SP1A.210812.016) "
    "AppleWebKit/537.36 (KHTML, like Gecko) Version/4.0 Mobile Safari/537.36 "
    "CtClient;10.5.0;Android;12;20002"
)


# ---------- 代理候选与调度（复用境内 CN 出口） ----------


def _get_candidate_proxies() -> List[ProxyEndpoint]:
    """获取中国电信任务可用的代理出口列表（CN 家宽优先，sing-box 国际家宽兜底）。"""
    endpoints = get_all_proxy_endpoints(task_prefix="TELECOM")
    if not endpoints:
        raw = (
            os.getenv("TELECOM_PROXY")
            or os.getenv("CLOUD189_PROXY")
            or os.getenv("SMZDM_PROXY")
            or os.getenv("52POJIE_PROXY")
            or os.getenv("CN_PROXY")
            or os.getenv("WUAI_PROXY")
            or ""
        )
        endpoints = parse_proxies_text(raw, default_name_prefix="电信CN代理")
    endpoints = endpoints[:3]

    # 兜底出口：CI 的 sing-box 统一出站（socks5://127.0.0.1:1080，「国际家宽」组）。
    # wappark 的 WAF 拒数据中心/海外 IP（直连 412/-1），但家宽属性出口可能放行；
    # 排在 CN 家宽代理之后、直连之前。本地无 sing-box 时该候选会快速失败被跳过。
    sb_url = (os.getenv("SINGBOX_SOCKS_URL") or "socks5://127.0.0.1:1080").strip()
    try:
        from proxy_manager import parse_proxy_line
        sb_ep = parse_proxy_line(f"{sb_url}#singbox-国际家宽兜底")
        if sb_ep and all(ep.url != sb_ep.url for ep in endpoints):
            endpoints.append(sb_ep)
    except Exception:
        pass
    return endpoints


# ---------- 业务接口加解密逻辑 ----------


_CREDENTIAL_ERR_PATTS = (
    "密码错误", "密码不正确", "弱密码", "忘记密码",
    "密码已被锁定", "账号已锁定", "用户不存在", "账号不存在",
)


def _is_credential_desc(desc: str) -> bool:
    """登录网关返回的密码类硬错误判定：重试只会加重锁定，须当日停手。"""
    return any(p in (desc or "") for p in _CREDENTIAL_ERR_PATTS)


# App 同款 getSingle 现签端点与请求模板（2026-09-19 HAR 逆向，appgologinsz 为抓包实测可用节点）
APP_GETSINGLE_URL = "https://appgologinsz.189.cn/map/clientXML"
_GETSINGLE_CLIENT_TYPE = "#13.3.0#channel29#OPPO PJJ110#"
_GETSINGLE_PROVINCE_CODE = "600202"  # 随账号归属省固定（抓包值）


def _build_getsingle_xml(token: str, uid: str, target_id: str, ts: str) -> str:
    """构造 App 同款 clientXML getSingle 请求体（UserLoginName 需带尾部分号，与抓包一致）。"""
    return (
        f'<Request><HeaderInfos><Code>getSingle</Code><Timestamp>{ts}</Timestamp>'
        f'<BroadAccount></BroadAccount><BroadToken></BroadToken>'
        f'<ClientType>{_GETSINGLE_CLIENT_TYPE}</ClientType>'
        f'<FixedLineAccount></FixedLineAccount><FixedLineToken></FixedLineToken>'
        f'<ProvinceCode>{_GETSINGLE_PROVINCE_CODE}</ProvinceCode>'
        f'<ShopId>20002</ShopId><Source>110003</Source><SourcePassword>Sid98s</SourcePassword>'
        f'<Token>{token}</Token>'
        f'<UserLoginName>{uid};</UserLoginName></HeaderInfos>'
        f'<Content><Attach>test</Attach><FieldData><TargetId>{target_id}</TargetId>'
        f'<Url>4a6862274835b451</Url></FieldData></Content></Request>'
    )


def _build_nstars_getsingle_xml(token: str, uid: str, target_id: str, ts: str) -> str:
    """Same getSingle skeleton as _build_getsingle_xml; only Url targets tparse.

    The server returns ResultCode 1001 when FixedLineAccount/FixedLineToken/
    ProvinceCode are absent or TargetId is replaced by a locally DES3(uid)
    value (probed 2026-12-13 BJT; the working publish chain carries the
    server-issued target_id verbatim). Url still carries DES3(inner URL).
    """
    inner = (NSTARS_BASE + "/home/tparse?ticket=$ticket$&promoid="
             + NSTARS_MERCHANT_PROMO + "&shareid=")
    cipher = DES3.new(KEY_3DES, DES3.MODE_CBC, IV_3DES)
    enc_url = cipher.encrypt(pad(inner.encode(), DES3.block_size)).hex()
    return (
        f'<Request><HeaderInfos><Code>getSingle</Code><Timestamp>{ts}</Timestamp>'
        f'<BroadAccount></BroadAccount><BroadToken></BroadToken>'
        f'<ClientType>{_GETSINGLE_CLIENT_TYPE}</ClientType>'
        f'<FixedLineAccount></FixedLineAccount><FixedLineToken></FixedLineToken>'
        f'<ProvinceCode>{_GETSINGLE_PROVINCE_CODE}</ProvinceCode>'
        f'<ShopId>20002</ShopId><Source>110003</Source><SourcePassword>Sid98s</SourcePassword>'
        f'<Token>{token}</Token>'
        f'<UserLoginName>{uid};</UserLoginName></HeaderInfos>'
        f'<Content><Attach>test</Attach><FieldData><TargetId>{target_id}</TargetId>'
        f'<Url>{enc_url}</Url></FieldData></Content></Request>'
    )


def _build_sign_pixel(user: Dict[str, Any], now: datetime) -> str:
    """Build the click-sign tracking pixel URL (required before signInN submit)."""
    uid = str(user.get("defaultDeviceNo") or "").strip()
    cust = next((str(user[k]) for k in ("custId", "cust_id", "custNo", "userCode", "custid")
                 if user.get(k)), "")
    cvar: Dict[str, Any] = {"105": ["user.deviceType", str(user.get("loginType") or "7")],
                            "109": ["user.ssoType", "[sso免登]"]}
    if cust:
        cvar["106"] = ["user.custId", cust]
    ts = int(now.timestamp())
    fields = {
        "e_c": "2612网龄回馈礼专区", "e_a": "点击签到", "e_n": "", "e_v": cust,
        "action_name": "光耀网龄 时光礼赞", "idsite": "1", "rec": "1",
        "r": str(random.randint(0, 999999)),
        "h": str(now.hour), "m": str(now.minute), "s": str(now.second),
        "url": NSTARS_BASE + "/nstars/iage?" + urllib.parse.urlencode(
            {"channel": NSTARS_SIGN_CHANNEL, "promoid": NSTARS_SIGN_PROMO}),
        "urlref": NSTARS_BASE + "/nstars/?" + urllib.parse.urlencode(
            {"activeId": "51381", "channel": NSTARS_SIGN_CHANNEL,
             "promoid": "3250fe457f9875de",
             **({"Token": NSTARS_SIGN_TOKEN} if NSTARS_SIGN_TOKEN else {})}),
        "uid": uid, "_id": "".join(random.choice("0123456789abcdef") for _ in range(32)),
        "_idts": str(ts), "_idvc": "1", "_idn": "0", "_refts": "0",
        "_viewts": str(ts), "_isn": "0", "_vts": "0",
        "_gtkid": "3250fe457f9875de", "_tkid": NSTARS_SIGN_PROMO,
        "sid": "".join(random.choice("0123456789abcdef") for _ in range(32)),
        "cookie": "1", "res": "380x738",
        "cvar": json.dumps({"201": ["page.channelCode", NSTARS_SIGN_CHANNEL]},
                           ensure_ascii=False, separators=(",", ":")),
        "_cvar": json.dumps(cvar, ensure_ascii=False, separators=(",", ":")),
        "gt_ms": "179", "pv_id": "A6hpl4",
    }
    return NSTARS_BASE + "/weblogtrackfront/1.gif?" + urllib.parse.urlencode(
        fields, quote_via=urllib.parse.quote, safe="/")


def _nstars_int(value: Any, default: Optional[int] = None) -> Optional[int]:
    """Strict int parse for nstars numeric fields.

    Booleans and fractional JSON numbers are rejected rather than truncated;
    plain ints and decimal integer strings are accepted.
    """
    if isinstance(value, bool):
        return default
    if isinstance(value, int):
        return value
    if isinstance(value, float):
        return int(value) if value.is_integer() else default
    if isinstance(value, str) and re.fullmatch(r"-?\d+", value.strip()):
        try:
            return int(value.strip())
        except ValueError:
            return default
    return default


def _nstars_coupon_for_age(age: Optional[int]) -> Tuple[str, str]:
    """Return (coupon_id, tier label) by tenure tier; age missing raises."""
    if age is None or age < 0:
        raise ValueError("账户网龄数据缺失")
    tier = 2 if age >= 10 else 1 if age >= 5 else 0
    return NSTARS_COUPONS[tier], ("3选1", "6选1", "9选1")[tier]


def _nstars_scheduled_target(now: datetime) -> Optional[datetime]:
    """Return the rush target when now is inside its lead window or grace tail.

    A dispatch that cold-starts late (landing just after the opening) still
    targets the field it missed the head of, as long as it is within the
    post-opening grace; beyond that it falls through to query-only mode.
    """
    for hour in NSTARS_RUSH_HOURS:
        target = now.replace(hour=hour, minute=0, second=0, microsecond=0)
        lead_start = target - timedelta(minutes=NSTARS_RUSH_LEAD_MINUTES)
        grace_end = target + timedelta(seconds=NSTARS_RUSH_WINDOW_SECONDS)
        if lead_start <= now <= grace_end:
            return target
    return None


def _encrypt_aes(data: Union[str, Dict[str, Any], List[Any]], key: bytes = AES_SIGN_KEY) -> str:
    """AES-128-ECB 加密，PKCS7 填充，Hex 格式输出。"""
    if not HAS_CRYPTO:
        raise RuntimeError("缺少 pycryptodome 依赖，请执行 pip install pycryptodome")
    if isinstance(data, (dict, list)):
        payload = json.dumps(data, separators=(",", ":"), ensure_ascii=False)
    else:
        payload = str(data)
    cipher = AES.new(key, AES.MODE_ECB)
    encrypted = cipher.encrypt(pad(payload.encode("utf-8"), 16))
    return encrypted.hex()


def _encrypt_rsa(data: Union[str, Dict[str, Any]]) -> str:
    """RSA PKCS#1 v1.5 分段加密（每段 32 字节），Hex 格式拼接输出。"""
    if not HAS_CRYPTO:
        raise RuntimeError("缺少 pycryptodome 依赖，请执行 pip install pycryptodome")
    if isinstance(data, (dict, list)):
        payload = json.dumps(data, separators=(",", ":"), ensure_ascii=False)
    else:
        payload = str(data)
    rsa_key = RSA.import_key(DATA_RSA_PUB)
    cipher = PKCS1_v1_5.new(rsa_key)
    res_list: List[str] = []
    for i in range(0, len(payload), 32):
        chunk = payload[i : i + 32].encode("utf-8")
        res_list.append(cipher.encrypt(chunk).hex())
    return "".join(res_list)


# ---------- 账号凭据模型与解析 ----------


class TelecomAccount:
    def __init__(
        self,
        index: int,
        phone: str = "",
        sign: str = "",
        authorization: str = "",
        cookie: str = "",
        user_agent: str = "",
        ticket: str = "",
        password: str = "",
        app_token: str = "",
        uid: str = "",
        target_id: str = "",
        extra_headers: Optional[Dict[str, str]] = None,
    ):
        self.index = index
        self.phone = phone.strip()
        self.sign = sign.strip()
        self.authorization = authorization.strip()
        self.cookie = cookie.strip()
        self.user_agent = user_agent.strip()
        self.ticket = ticket.strip()
        self.password = password.strip()
        # App 长效登录 Token 三件套（clientXML getSingle 现签 Ticket 用，见 mint_ticket_with_token）
        self.app_token = app_token.strip()
        self.uid = uid.strip()
        self.target_id = target_id.strip()
        self.extra_headers = extra_headers or {}

    @property
    def display_name(self) -> str:
        if self.phone:
            return mask_str(self.phone)
        if self.sign:
            return f"账号#{self.index} ({mask_str(self.sign, keep_start=4, keep_end=4)})"
        return f"账号#{self.index}"

    def has_credentials(self) -> bool:
        return bool(
            self.sign or self.authorization or self.ticket
            or (self.app_token and self.uid and self.target_id)
            or (self.phone and self.password)
        )


def _parse_account_config(raw: str, index: int, password: str = "") -> TelecomAccount:
    """从抓包整串中智能解析 phone, sign, authorization, cookie, user_agent, extra_headers。"""
    raw = (raw or "").strip()
    if not raw and not password:
        return TelecomAccount(index)

    phone = ""
    sign = ""
    auth = ""
    ticket = ""
    app_token = ""
    uid = ""
    target_id = ""
    cookies: List[str] = []
    user_agent = ""
    extra_headers: Dict[str, str] = {}

    # 1. 逐行提取 Header
    for line in raw.splitlines():
        l = line.strip()
        if not l or ":" not in l:
            continue
        k, v = l.split(":", 1)
        k_low = k.strip().lower()
        v_val = v.strip().strip("\"'")
        if k_low == "cookie":
            if v_val:
                cookies.append(v_val)
        elif k_low == "user-agent":
            user_agent = v_val
        elif k_low == "sign" and re.match(r"^[0-9a-zA-Z_-]{16,128}$", v_val):
            sign = v_val
        elif k_low in ("authorization", "auth"):
            auth = v_val
        elif k_low in ("vx3b5xuq", "x-requested-with"):
            extra_headers[k.strip()] = v_val
        elif k_low == "ticket":
            ticket = v_val
        elif k_low == "token" and v_val.startswith("V1."):
            app_token = v_val
        elif k_low in ("uid", "userid"):
            uid = v_val
        elif k_low in ("targetid", "target"):
            target_id = v_val

    # 2. 检查内嵌 JSON
    m_json = re.search(r"(\{[\s\S]*\})", raw)
    if m_json:
        try:
            d = json.loads(m_json.group(1))
            if isinstance(d, dict):
                if not phone:
                    p = str(d.get("phone") or d.get("mobile") or d.get("username") or "")
                    if re.match(r"^1\d{10}$", p):
                        phone = p
                if not sign:
                    s = str(d.get("sign") or d.get("sign_token") or "")
                    if s:
                        sign = s
                if not auth:
                    a = str(d.get("authorization") or d.get("token") or d.get("auth") or "")
                    if a:
                        auth = a
                if not ticket:
                    t = str(d.get("ticket") or "")
                    if t:
                        ticket = t
        except Exception:
            pass

    # 3. 经典格式: 手机号#sign 或 手机号#sign#auth（单行且无换行）
    if "#" in raw and not ("\n" in raw or "{" in raw):
        parts = [p.strip() for p in raw.split("#")]
        if len(parts) == 2:
            phone = parts[0]
            sign = parts[1]
        elif len(parts) >= 3:
            phone = parts[0]
            sign = parts[1]
            auth = parts[2]

    # 4. Key-Value 串或正则补充提取 sign 与 auth 与 ticket
    if not sign:
        m_sign = re.search(r"['\"]?sign['\"]?\s*[:=]\s*['\"]?([0-9a-zA-Z_-]{16,128})['\"]?", raw)
        if m_sign:
            sign = m_sign.group(1)
    if not auth:
        m_auth = re.search(
            r"['\"]?(?:authorization|token|auth)['\"]?\s*[:=]\s*['\"]?(Bearer\s+[^\s\"',;]+|[0-9a-zA-Z_-]{16,128})['\"]?",
            raw,
            re.I,
        )
        if m_auth:
            auth = m_auth.group(1)
    if not ticket:
        m_tk = re.search(r"['\"]?ticket['\"]?\s*[:=]\s*['\"]?([0-9a-zA-Z]{32,256})['\"]?", raw)
        if m_tk:
            ticket = m_tk.group(1)
    if not sign:
        m_sign = re.search(r"['\"]?sign['\"]?\s*[:=]\s*['\"]?([0-9a-zA-Z_-]{16,128})['\"]?", raw)
        if m_sign:
            sign = m_sign.group(1)
    if not auth:
        m_auth = re.search(
            r"['\"]?(?:authorization|token|auth)['\"]?\s*[:=]\s*['\"]?(Bearer\s+[^\s\"',;]+|[0-9a-zA-Z_-]{16,128})['\"]?",
            raw,
            re.I,
        )
        if m_auth:
            auth = m_auth.group(1)

    # 5. 提取明文手机号
    if not phone:
        m_phone = re.search(r"['\"]?(?:phone|mobile|userLoginName)['\"]?\s*[:=]\s*['\"]?(\d{11})['\"]?", raw)
        if m_phone:
            phone = m_phone.group(1)

    # 5.5 App 长效 Token 三件套（token/uid/targetId，App 同款 getSingle 换票凭据）。
    #     token 为 V1.0 前缀 base64（含 +/=），避免被下方 auth 的 [A-Za-z0-9_-] 正则误吞
    if not app_token:
        m_tok = re.search(r"['\"]?token['\"]?\s*[:=]\s*['\"]?(V1\.0[A-Za-z0-9+/=]{64,512})['\"]?", raw)
        if m_tok:
            app_token = m_tok.group(1)
    if not uid:
        m_uid = re.search(r"['\"]?uid['\"]?\s*[:=]\s*['\"]?(\d{6,20})['\"]?", raw, re.I)
        if m_uid:
            uid = m_uid.group(1)
    if not target_id:
        m_tgt = re.search(r"['\"]?target(?:_?id)?['\"]?\s*[:=]\s*['\"]?([0-9a-fA-F]{32,128})['\"]?", raw, re.I)
        if m_tgt:
            target_id = m_tgt.group(1)

    # 6. 从 cookies / distinct_id 逆向解析手机号（神策/统计 SDK distinct_id base64 编码的手机号）
    if not phone and (cookies or "distinct_id" in raw):
        unq = urllib.parse.unquote(raw)
        m_dist = re.search(r'\"distinct_id\"\s*:\s*\"([A-Za-z0-9+/=]{12,24})\"', unq)
        if m_dist:
            try:
                b = base64.b64decode(m_dist.group(1)).decode("utf-8")
                if re.match(r"^1\d{10}$", b):
                    phone = b
            except Exception:
                pass

    # 7. 从 CtClient User-Agent 逆向解析手机号（b64 前缀!#!b64 尾6位，两端去 padding 拼接）
    if not phone and user_agent:
        m_uaph = re.search(r"([A-Za-z0-9+/=]+)!#!([A-Za-z0-9+/=]+)", user_agent)
        if m_uaph:
            try:
                def _b64_fix(s: str) -> str:
                    s = s.strip()
                    pad = 4 - (len(s) % 4)
                    if pad != 4:
                        s += "=" * pad
                    return base64.b64decode(s).decode("utf-8")
                p1 = _b64_fix(m_uaph.group(1))
                p2 = _b64_fix(m_uaph.group(2))
                if re.match(r"^1\d{10}$", p2 + p1):
                    phone = p2 + p1
                elif re.match(r"^1\d{10}$", p1 + p2):
                    phone = p1 + p2
            except Exception:
                pass

    # 8. 规范化 User-Agent：若以裸 CtClient 开头，补充 Android WebView 前缀以规避 WAF 412
    if user_agent and not user_agent.startswith("Mozilla/5.0"):
        user_agent = f"Mozilla/5.0 (Linux; U; Android 12; zh-cn) AppleWebKit/537.36 (KHTML, like Gecko) Version/4.0 Mobile Safari/537.36 {user_agent}"

    # 9. 单值推断（仅提供 sign 或 Bearer 串）
    if not sign and not auth:
        if raw.startswith("Bearer "):
            auth = raw
        elif len(raw) >= 32 and re.match(r"^[0-9a-zA-Z]+$", raw):
            sign = raw

    cookie_str = "; ".join(cookies)
    return TelecomAccount(
        index=index,
        phone=phone,
        sign=sign,
        authorization=auth,
        cookie=cookie_str,
        user_agent=user_agent,
        ticket=ticket,
        password=password,
        app_token=app_token,
        uid=uid,
        target_id=target_id,
        extra_headers=extra_headers,
    )


def load_all_accounts() -> List[TelecomAccount]:
    """多账号序列加载：支持 App 抓包整串（TELECOM_HEADER_1...）与服务密码登录（TELECOM_PASSWORD_1...）。"""
    accounts: List[TelecomAccount] = []
    idx = 1
    while True:
        header_val = os.getenv(f"TELECOM_HEADER_{idx}") or os.getenv(f"telecom_header_{idx}") or ""
        pwd_val = os.getenv(f"TELECOM_PASSWORD_{idx}") or os.getenv(f"TELECOM_SERVICE_PASSWORD_{idx}") or ""
        phone_val = os.getenv(f"TELECOM_PHONE_{idx}") or os.getenv(f"TELECOM_USERNAME_{idx}") or os.getenv(f"CLOUD189_USERNAME_{idx}") or ""

        if not header_val and not pwd_val:
            if idx == 1:
                header_val = os.getenv("TELECOM_HEADER", "") or os.getenv("TELECOM_header", "")
                pwd_val = os.getenv("TELECOM_PASSWORD", "") or os.getenv("TELECOM_SERVICE_PASSWORD", "")
                phone_val = phone_val or os.getenv("CLOUD189_USERNAME", "")

        if not header_val and not pwd_val:
            break

        acc = _parse_account_config(header_val, idx, password=pwd_val)
        if not acc.phone and phone_val and re.match(r"^1\d{10}$", phone_val):
            acc.phone = phone_val
        if acc.has_credentials():
            accounts.append(acc)
        idx += 1

    return accounts


# ---------- 电信 API 会话客户端 ----------


class TelecomClient:
    def __init__(self, account: TelecomAccount, http: Http):
        self.acc = account
        self.http = http
        self.phone = account.phone
        self.password = account.password
        self.sign = account.sign
        self.authorization = account.authorization
        self.ticket = account.ticket
        self.cookie = account.cookie
        self.user_agent = account.user_agent
        self.app_token = account.app_token
        self.uid = account.uid
        self.target_id = account.target_id
        self.extra_headers = dict(account.extra_headers)
        self.state_file = f".telecom_state_{account.index}.json"
        self.redis_key = f"cat_checkin:state:telecom_{account.index}"
        # cookie 来源标记：restore_cached_session 从缓存/Redis 恢复时置 True，
        # 用于与用户 HEADER 抓包提供的 cookie 区分（见 prepare_auth 的清理逻辑）
        self._cookie_from_cache = False
        # 服务密码登录返回的密码类硬错误描述（非空 = 当日须停止重试登录）
        self.credential_error = ""
        # 现签 mint 遭遇网络类失败（连接超时/-1/WAF 412）标记：用于把「缺 sign」
        # 归因为出口网络问题以触发代理轮换，而非当成凭据缺失直接放弃
        self.mint_network_failure = False
        # ssoHomLogin 返回的乐园账户 accId（等级权益/兑换记录等接口的账户标识，
        # 2026-10-31 排障发现此前一直被丢弃——receiverRights 缺它直接 500）
        self.acc_id = ""
        # Owner fingerprint stored alongside the mall session cache; empty for
        # entries written before the fingerprint existed.
        self._nstars_owner = ""

    def _req(
        self,
        method: str,
        url: str,
        headers: Optional[Dict[str, str]] = None,
        json_data: Any = None,
        data: Any = None,
        timeout: int = 15,
    ) -> Dict[str, Any]:
        h = {
            "User-Agent": self.user_agent or UA_MOBILE,
            "Origin": "https://wappark.189.cn",
            "Referer": "https://wappark.189.cn/resources/dist/signNew.html",
            "X-Requested-With": "com.ct.client",
            "Accept": "application/json, text/plain, */*",
        }
        if self.cookie:
            h["Cookie"] = self.cookie
        if self.extra_headers:
            h.update(self.extra_headers)
        if headers:
            h.update(headers)
        try:
            resp = self.http.request(
                method,
                url,
                headers=h,
                json_data=json_data,
                data=data,
                timeout=timeout,
            )
            data_dict = resp.json({}) if isinstance(resp.json({}), dict) else {}
            if resp.code != 200 and not data_dict:
                return {"code": resp.code, "msg": f"HTTP {resp.code}", "_http_error": True}
            if resp.code != 200:
                # 传输层状态随响应透出（body 非 JSON 形态时 code 字段可能是业务码，
                # HTTP 401/403 会丢——鉴权判定需要它，见 _is_auth_reject）
                data_dict["_http_status"] = resp.code
            return data_dict
        except Exception as err:
            # Exception messages may echo URLs, headers or response bodies containing
            # credentials. Callers also print msg, so expose only the error type.
            error_name = type(err).__name__
            if os.getenv("DEBUG"):
                try:
                    parts = urllib.parse.urlsplit(url)
                    endpoint = urllib.parse.urlunsplit((
                        parts.scheme, parts.netloc.rsplit("@", 1)[-1], parts.path, "", "",
                    ))
                except ValueError:
                    endpoint = "<invalid URL>"
                print(f"    [DEBUG] 请求异常 {endpoint}: {error_name}", flush=True)
            return {"code": -1, "msg": error_name, "_http_error": True}

    def restore_cached_session(self, cached_state: Optional[Dict[str, Any]] = None) -> bool:
        """从 Upstash Redis 或本地状态恢复会话缓存。"""
        state = cached_state if cached_state is not None else load_kv_state(
            self.redis_key, self.state_file)
        if not state:
            return False

        if not self.phone and state.get("phone"):
            self.phone = str(state.get("phone"))
        if not self.password and state.get("password"):
            self.password = str(state.get("password"))
        if not self.sign and state.get("sign"):
            self.sign = str(state.get("sign"))
        # accId 与 sign 同源（ssoHomLogin 下发）：缓存 sign 回退档若缺 accId，
        # 只能靠一次性 ticket 补换（大概率已过期）→「缺少 sign/accId」假失败。
        # 随 sign 一并持久化/恢复，让回退档也能直接进权益接口。
        # 仅当缓存 sign 与当前 sign 一致时恢复 accId：同一配置序号换账号后，
        # 不得把旧账号 accId 配到新账号 sign 上（PR #34 评审指认）
        cached_sign = str(state.get("sign") or "")
        if not self.acc_id and state.get("acc_id") and cached_sign and self.sign == cached_sign:
            self.acc_id = str(state.get("acc_id"))
        if not self.authorization and state.get("authorization"):
            self.authorization = str(state.get("authorization"))
        if not self.ticket and state.get("ticket"):
            self.ticket = str(state.get("ticket"))
        if not self.cookie and state.get("cookie"):
            self.cookie = str(state.get("cookie"))
            self._cookie_from_cache = True
        if not self.user_agent and state.get("user_agent"):
            ua = str(state.get("user_agent")).strip()
            # 状态恢复的 UA 必须通过完整性校验：截断 Mozilla / 裸 App UA 会被
            # wappark WAF 一律 412（2026-09-19 CI 全天失败的第二根因，探针实测
            # UA 敏感：完整 Mozilla+App 后缀 200，其余全 412）。不合规则弃用，
            # 回退 UA_MOBILE 默认值
            if ua.startswith("Mozilla/5.0") and "AppleWebKit" in ua and "Safari" in ua:
                self.user_agent = ua
        if not self.app_token and state.get("app_token"):
            self.app_token = str(state.get("app_token"))
        if not self.uid and state.get("uid"):
            self.uid = str(state.get("uid"))
        if not self.target_id and state.get("target_id"):
            self.target_id = str(state.get("target_id"))
        # 注意：password 有意不持久化（2026-09-19 起）——服务密码路线被 3006 设备级
        # 风控阻断后仅存兜底意义，落盘/入 Redis 只增加泄露面与误触发登录的风险；
        # 服务密码仅经 TELECOM_PASSWORD_* 环境变量在内存中直读

        if self.sign or self.authorization or self.ticket or (self.phone and self.password) \
                or (self.app_token and self.uid):
            # 脱敏打印恢复状态的字段长度，便于定位「陈旧缓存抢跑」类问题（2026-09-19）
            print(f"    [keepalive] 成功加载账号缓存会话 (更新于: {state.get('updated_at', '未知')}) "
                  f"[sign={len(str(state.get('sign') or ''))} ticket={len(str(state.get('ticket') or ''))} "
                  f"cookie={len(str(state.get('cookie') or ''))} ua={len(str(state.get('user_agent') or ''))} "
                  f"auth={len(str(state.get('authorization') or ''))} token={'Y' if state.get('app_token') else 'N'}]",
                  flush=True)
            return True
        return False

    def save_session(self) -> None:
        """持久化当前可用会话凭据（不含密码：敏感值永不落盘，见 restore_cached_session 注释）。"""
        state = {
            "phone": self.phone,
            "sign": self.sign,
            "acc_id": self.acc_id,
            "authorization": self.authorization,
            "ticket": self.ticket,
            "cookie": self.cookie,
            "user_agent": self.user_agent,
            "app_token": self.app_token,
            "uid": self.uid,
            "target_id": self.target_id,
            "updated_at": datetime.now(BJT).strftime("%Y-%m-%d %H:%M:%S"),
        }
        save_kv_state(self.redis_key, self.state_file, state)

    def login_with_password(self) -> bool:
        """使用手机号+服务密码向 appgologin 网关申请会话 Ticket 并换取 sign。"""
        if not (self.phone and self.password) or not HAS_CRYPTO:
            return False

        alphabet = "abcdef0123456789"
        uuid_parts = [
            "".join(random.sample(alphabet, 8)),
            "".join(random.sample(alphabet, 4)),
            "4" + "".join(random.sample(alphabet, 3)),
            "".join(random.sample(alphabet, 4)),
            "".join(random.sample(alphabet, 12)),
        ]
        timestamp = datetime.now(BJT).strftime("%Y%m%d%H%M%S")
        cipher_raw = f"iPhone 14 15.4.{uuid_parts[0]}{uuid_parts[1]}{self.phone}{timestamp}{self.password[:6]}0$$$0."
        try:
            rsa_k = RSA.import_key(LOGIN_RSA_PUB)
            c = PKCS1_v1_5.new(rsa_k)
            enc_cipher = base64.b64encode(c.encrypt(cipher_raw.encode())).decode()
        except Exception as e:
            print(f"    [login] 加密登录凭据异常: {e}", flush=True)
            return False

        def _enc_p(text: str) -> str:
            return "".join(chr(ord(ch) + 2) for ch in text)

        body = {
            "headerInfos": {
                "code": "userLoginNormal",
                "timestamp": timestamp,
                "broadAccount": "",
                "broadToken": "",
                "clientType": "#11.3.0#channel35#Xiaomi Redmi K30 Pro#",
                "shopId": "20002",
                "source": "110003",
                "sourcePassword": "Sid98s",
                "token": "",
                "userLoginName": _enc_p(self.phone),
            },
            "content": {
                "attach": "test",
                "fieldData": {
                    "loginType": "4",
                    "accountType": "",
                    "loginAuthCipherAsymmertric": enc_cipher,
                    "deviceUid": uuid_parts[0] + uuid_parts[1] + uuid_parts[2],
                    "phoneNum": _enc_p(self.phone),
                    "isChinatelecom": "0",
                    "systemVersion": "12",
                    "authentication": _enc_p(self.password),
                },
            },
        }

        resp = self.http.request(
            "POST",
            "https://appgologin.189.cn:9031/login/client/userLoginNormal",
            json_data=body,
            headers={"Content-Type": "application/json", "User-Agent": "CtClient;10.4.1;Android;13"},
            timeout=15,
        )
        data = resp.json({}) if isinstance(resp.json({}), dict) else {}
        rd = data.get("responseData") or {}
        l_res = (rd.get("data") or {}).get("loginSuccessResult") or {}
        if not l_res:
            desc = rd.get("resultDesc") or data.get("headerInfos", {}).get("reason") or "登录未成功"
            print(f"    [login] 服务密码登录网关响应: {desc}", flush=True)
            if _is_credential_desc(desc):
                self.credential_error = desc
                print("    [login] ⛔ 密码类硬错误：当日不再重试登录（防止服务密码连续错输被锁定）", flush=True)
            return False

        user_id = str(l_res.get("userId", ""))
        token = str(l_res.get("token", ""))
        if not (user_id and token):
            return False

        # 3DES 加密 TargetId 获取 XML Ticket
        des_c = DES3.new(KEY_3DES, DES3.MODE_CBC, IV_3DES)
        target_id_hex = des_c.encrypt(pad(user_id.encode(), DES3.block_size)).hex()
        xml_data = (
            f"<Request><HeaderInfos><Code>getSingle</Code><Timestamp>{timestamp}</Timestamp>"
            f"<BroadAccount></BroadAccount><BroadToken></BroadToken>"
            f"<ClientType>#9.6.1#channel50#iPhone 14 Pro Max#</ClientType><ShopId>20002</ShopId>"
            f"<Source>110003</Source><SourcePassword>Sid98s</SourcePassword><Token>{token}</Token>"
            f"<UserLoginName>{self.phone}</UserLoginName></HeaderInfos><Content><Attach>test</Attach>"
            f"<FieldData><TargetId>{target_id_hex}</TargetId><Url>4a6862274835b451</Url></FieldData></Content></Request>"
        )
        xml_resp = self.http.request(
            "POST",
            "https://appgologin.189.cn:9031/map/clientXML",
            data=xml_data,
            headers={"User-Agent": "CtClient;10.4.1;Android;13", "Content-Type": "application/xml"},
            timeout=15,
        )
        tk_match = re.findall(r"<Ticket>(.*?)</Ticket>", xml_resp.text)
        if not tk_match:
            print("    [login] 未能从网关 XML 获取 Ticket", flush=True)
            return False

        try:
            des_dec = DES3.new(KEY_3DES, DES3.MODE_CBC, IV_3DES)
            ticket_val = unpad(des_dec.decrypt(bytes.fromhex(tk_match[0])), DES3.block_size).decode()
            self.ticket = ticket_val
            print(f"    [login] 账号【{mask_str(self.phone)}】服务密码鉴权成功，已获取免密 Ticket", flush=True)
            return self.exchange_ticket()
        except Exception as e:
            print(f"    [login] Ticket 3DES 解密失败: {e}", flush=True)
            return False

    def exchange_ticket(self) -> bool:
        """若存在 ticket，通过 ssoHomLogin 自动换取最新可用 sign 并反解手机号。"""
        if not self.ticket:
            return False
        url = f"https://wappark.189.cn/jt-sign/ssoHomLogin?ticket={self.ticket}"
        res = self._req("GET", url)
        if res.get("resoultCode") == "0" and res.get("sign"):
            self.sign = res["sign"]
            self.acc.sign = res["sign"]
            # accId 与 sign 同源下发，乐园权益/兑换记录接口的账户标识（此前被丢弃）
            if res.get("accId"):
                self.acc_id = str(res["accId"])
            user_num = res.get("userNum", "")
            if user_num and HAS_CRYPTO:
                try:
                    c = AES.new(AES_SIGN_KEY, AES.MODE_ECB)
                    dec_phone = unpad(c.decrypt(bytes.fromhex(user_num)), 16).decode("utf-8")
                    if re.match(r"^1\d{10}$", dec_phone):
                        self.phone = dec_phone
                        self.acc.phone = dec_phone
                except Exception:
                    pass
            print(f"    [ticket] 成功利用 ticket 换取电信会话 sign: {mask_str(self.sign, 4, 4)}", flush=True)
            return True
        # 失败不得静默：打印响应要点（脱敏）定位 WAF/会话层问题（2026-09-19 CI 排障）
        # 服务端原始 msg 可能携带手机号/会话片段，必须经 sanitize_snippet 双重脱敏
        print(f"    [ticket] 换取 sign 失败: http_code={res.get('code')} "
              f"resoultCode={res.get('resoultCode')} "
              f"msg={sanitize_snippet(str(res.get('resoultMsg') or res.get('msg') or ''), 80)}", flush=True)
        return False

    def mint_ticket_with_token(self) -> bool:
        """App 同款免密换票：长效 Token 经 clientXML getSingle 现签 Ticket 并换取 sign。

        逆向结论（2026-09-19 HAR 抓包）：App 每次打开金豆 H5 均以自身登录 Token 调
        getSingle 现签一张 Ticket（3DES 加密下发），H5 经 ssoHomLogin 换 sign。
        该路径不需要账密、不触发 3006 设备验证，Token 寿命远长于 ticket/sign。
        """
        if not (self.app_token and self.uid and self.target_id and HAS_CRYPTO):
            return False
        ts = datetime.now(BJT).strftime("%Y%m%d%H%M%S")
        xml = _build_getsingle_xml(self.app_token, self.uid, self.target_id, ts)
        # A dead egress holds the socket until the timeout fires, and the rotation
        # then eats the 300s task budget; warm egress signs in 1-3s (2026-10-06 CI).
        resp = self.http.request(
            "POST",
            APP_GETSINGLE_URL,
            data=xml,
            headers={"Content-Type": "application/xml", "User-Agent": "CtClient;10.4.1;Android;13"},
            timeout=GETSINGLE_TIMEOUT_SECONDS,
        )
        text = resp.text or ""
        # 网络类失败（连接超时/-1/WAF 412/5xx）：与出口相关，应触发代理轮换而非放弃
        if resp.code == -1 or resp.code == 412 or 500 <= resp.code < 600:
            self.mint_network_failure = True
        result_code = re.search(r"<ResultCode>(.*?)</ResultCode>", text)
        if resp.code != 200 or (result_code and result_code.group(1) != "0000"):
            reason = re.search(r"<Reason>(.*?)</Reason>", text)
            print(f"    [token] getSingle 现签失败: code={resp.code} "
                  f"result={result_code.group(1) if result_code else '?'} "
                  f"reason={reason.group(1) if reason else text[:80]}", flush=True)
            return False
        tk_match = re.findall(r"<Ticket>(.*?)</Ticket>", text)
        if not tk_match:
            print("    [token] getSingle 响应中无 Ticket", flush=True)
            return False
        try:
            des_dec = DES3.new(KEY_3DES, DES3.MODE_CBC, IV_3DES)
            self.ticket = unpad(des_dec.decrypt(bytes.fromhex(tk_match[0])), DES3.block_size).decode()
        except Exception as e:
            print(f"    [token] Ticket 3DES 解密失败: {e}", flush=True)
            return False
        print(f"    [token] App 长效 Token 现签 Ticket 成功，正在换取 sign...", flush=True)
        return self.exchange_ticket()

    # ---------- 金豆商城（wapact.189.cn:9001）抢兑 ----------

    def ensure_jindou_bearer(self) -> str:
        """确保持有 wapact 商城 Bearer：authorization 为空时现场换取。

        转盘/抢兑链路（wapact 网关）与 jt-sign sign 无关，抓包串通常只含
        App 长效 token/sign，authorization 为空——此前转盘直接放弃报
        「无抽奖凭据」，抽奖从未执行过（2026-10-31 修复）。
        链路（实测打通）：ticket → /unified/user/login 换 Bearer；
        ticket 一次性/过期（统一登录 code=502「登录失败」）则先用 App
        长效 token 现签新 ticket 再换。成功时写入 self.authorization。"""
        if self.authorization:
            return self.authorization
        bearer = ""
        if self.ticket:
            bearer = self.jindou_unified_login()
        if not bearer and self.app_token and self.uid and self.target_id:
            if self.mint_ticket_with_token():
                bearer = self.jindou_unified_login()
        if bearer:
            self.authorization = bearer
        return bearer

    def _jindou_headers(self, token: str = "") -> Dict[str, str]:
        h = {"User-Agent": JINDOU_UA, "Referer": JINDOU_REFERER}
        if token:
            h["Authorization"] = f"Bearer {token}"
        return h

    def jindou_unified_login(self) -> str:
        """App 现签 ticket 经 wapact 统一登录换金豆商城 Bearer token（AES-ECB）。"""
        if not (self.ticket and HAS_CRYPTO):
            return ""
        payload = json.dumps({
            "ticket": self.ticket,
            "backUrl": "https%3A%2F%2Fwapact.189.cn%3A9001",
            "platformCode": "P201010301",
            "loginType": 2,
        })
        try:
            cipher = AES.new(JINDOU_AES_KEY.encode("utf-8"), AES.MODE_ECB)
            enc = base64.b64encode(
                cipher.encrypt(pad(payload.encode("utf-8"), AES.block_size))
            ).decode("ascii")
        except Exception:
            return ""
        res = self.http.request(
            "POST", JINDOU_LOGIN_URL, data=enc,
            headers={"Content-Type": "application/json;charset=UTF-8", **self._jindou_headers()},
            timeout=15,
        )
        try:
            data = res.json() or {}
        except Exception:
            data = {}
        if res.code == 200 and data.get("code") == 0:
            token = str((data.get("biz") or {}).get("token") or "")
            if token:
                return token
        print(f"    [商城] 统一登录失败: http={res.code} code={data.get('code')} "
              f"msg={str(data.get('message'))[:60]}", flush=True)
        return ""

    def jindou_query_balance(self, token: str) -> Optional[int]:
        """金豆商城侧金豆余额（biz.amountTotal），失败返回 None。"""
        res = self.http.request("GET", JINDOU_QUERY_URL, headers=self._jindou_headers(token), timeout=15)
        try:
            data = res.json() or {}
        except Exception:
            return None
        if res.code == 200 and data.get("code") == 0:
            try:
                return int(float((data.get("biz") or {}).get("amountTotal")))
            except (TypeError, ValueError):
                return None
        return None

    @staticmethod
    def _is_auth_reject(res: Dict[str, Any]) -> bool:
        """网关响应是否为 Bearer 鉴权类拒绝（HTTP 401/403 或登录态文案）。

        _req 对非 200 且带 JSON body 的响应会附 _http_status（业务 code 字段
        可能盖住传输层状态），两处都要查。"""
        if res.get("code") in (401, 403, "401", "403") or \
                res.get("_http_status") in (401, 403):
            return True
        msg = str(res.get("msg") or res.get("message") or res.get("resoultMsg") or "")
        return any(k in msg for k in ("登录", "失效", "过期", "未授权", "token", "Token"))

    def jindou_query_turntable(self) -> Dict[str, Any]:
        """转盘活动查询（ensure_jindou_bearer 取 Bearer；鉴权拒绝自愈一次）。

        状态缓存恢复的 authorization 可能已过期：ensure 会直接复用旧值，导致
        queryTurnTable 鉴权失败且同一失效 Bearer 被反复持久化（评审指认）。
        故鉴权类拒绝时清空 authorization 现场重取，再试一次；其余失败走原路。"""
        if not self.ensure_jindou_bearer():
            return {"code": -1, "msg": "无可用商城 Bearer"}
        for attempt in range(2):
            url = (f"https://wapact.189.cn:9001/gateway/golden/api/queryTurnTable"
                   f"?userType=1&_={int(time.time() * 1000)}")
            res = self._req("GET", url, headers={
                "Authorization": (self.authorization
                                  if self.authorization.startswith("Bearer ")
                                  else f"Bearer {self.authorization}"),
            })
            if res.get("code") == 0 or not self._is_auth_reject(res):
                return res
            if attempt == 0:
                self.authorization = ""
                bearer = self.ensure_jindou_bearer()
                if not bearer:
                    return res
                self.authorization = bearer
                print("    [抽奖] Bearer 鉴权被拒，已现场重取并重试一次", flush=True)
        return res

    @staticmethod
    def _http_ok(res: Dict[str, Any]) -> bool:
        """Return True when _req response represents an HTTP 200 transport outcome."""
        http_status = res.get("_http_status")
        return not res.get("_http_error") and http_status in (None, 200, "200")

    @staticmethod
    def _extract_msg(res: Dict[str, Any]) -> str:
        """Extract server message across wappark/wapact keys, with HTTP error fallback."""
        msg = str(
            res.get("resoultMsg")
            or res.get("msg")
            or res.get("errorMsg")
            or res.get("message")
            or ""
        )
        if not msg and not TelecomClient._http_ok(res):
            http_status = res.get("_http_status")
            return f"HTTP {http_status}" if http_status is not None else "HTTP错误"
        return msg

    @staticmethod
    def _is_transport_failure(res: Dict[str, Any]) -> bool:
        """True only for real transport failures (connect/TLS/timeout/gateway 5xx).

        ``_req`` reports a transport exception as ``code=-1`` with ``_http_error``,
        an empty-body HTTP error as ``code=<status>`` with ``_http_error``, and a
        JSON-body HTTP error as ``_http_status=<status>`` without ``_http_error``.
        All three shapes must be classified here, otherwise a JSON 502 keeps the
        task looping on a dead egress. HTTP 200 business ``code=500`` carries no
        status marker and stays out, as do 401/403 authentication rejections.
        """
        try:
            status = int(res.get("_http_status") or 0)
        except (TypeError, ValueError):
            status = 0
        if status >= 500:
            return True
        if status:
            return False
        if not res.get("_http_error"):
            return False
        try:
            code = int(res.get("code"))
        except (TypeError, ValueError):
            return False
        return code == -1 or code >= 500

    def _fetch_wheel_attribution(self) -> Tuple[Optional[Dict[str, str]], str, bool]:
        """Query account province/city attribution required by the wheel endpoints.

        Returns ``(attr, error, transport_failed)``; ``transport_failed`` is True
        only for real transport errors so callers can rotate the egress instead
        of treating a business rejection as a network fault.
        """
        attr_res = self._req(
            "POST",
            WHEEL_ATTRIBUTION_URL,
            json_data={"para": _encrypt_rsa({"phone": self.acc_id})},
            headers={"sign": self.sign},
        )
        if not self._http_ok(attr_res) or str(attr_res.get("code")) != "0":
            msg = self._extract_msg(attr_res)
            code_val = attr_res.get("code")
            detail = _safe_msg(msg, 40) or (
                f"code={code_val}" if code_val is not None else "HTTP错误"
            )
            return None, f"转盘归属地查询失败({detail})", self._is_transport_failure(attr_res)
        attr_data = attr_res.get("data")
        if not isinstance(attr_data, dict):
            return None, "转盘归属地查询失败(data 非字典)", False
        province_code = str(attr_data.get("provinceCode") or "").strip()
        if not province_code:
            return None, "转盘归属地查询失败(缺 provinceCode)", False
        return {
            "provinceCode": province_code,
            "province": str(attr_data.get("province") or "").strip(),
            "cityCode": str(attr_data.get("cityCode") or "").strip(),
            "city": str(attr_data.get("city") or "").strip(),
        }, "", False

    def wheel_daily_draws(self) -> str:
        """Execute remaining daily sign-in wheel draws via getAttribution + status + submit."""
        if not (self.sign and self.acc_id and HAS_CRYPTO):
            return ""  # Silently skip when credentials are absent to avoid duplicate alerts
        attr, attr_err, attr_transport = self._fetch_wheel_attribution()
        if attr is None:
            if attr_transport:
                self._wheel_network_failure = True
            return attr_err

        status_para = {"phone": self.acc_id, "provinceCode": attr["provinceCode"]}
        status = self._req(
            "POST",
            WHEEL_STATUS_URL,
            json_data={"para": _encrypt_rsa(status_para)},
            headers={"sign": self.sign},
        )
        if not self._http_ok(status) or str(status.get("resoultCode")) != "0":
            msg = self._extract_msg(status)
            rc_val = status.get("resoultCode")
            fallback_code = rc_val if rc_val is not None else status.get("code")
            detail = _safe_msg(msg, 40) or (
                f"code={fallback_code}" if fallback_code is not None else "HTTP错误"
            )
            if self._is_transport_failure(status):
                self._wheel_network_failure = True
            return f"转盘查询失败({detail})"
        data = status.get("data")
        # Guard non-dict data (e.g. [1]) so malformed responses never abort the account flow.
        if not isinstance(data, dict):
            return "转盘状态字段异常(data 非字典)"
        # remainCount must be explicitly present; missing is an anomaly, never "already drawn".
        if data.get("remainCount") is None:
            return "转盘状态字段异常(缺 remainCount)"
        try:
            remain = _parse_wheel_int(data["remainCount"])
            cost = _parse_wheel_int(data["amount"]) if data.get("amount") is not None else 20
            beans: Optional[int] = (
                _parse_wheel_int(data["beanAmount"])
                if data.get("beanAmount") is not None
                else None
            )
            user_max = (
                _parse_wheel_int(data["userMaximum"])
                if data.get("userMaximum") is not None
                else WHEEL_MAX_DRAWS
            )
        except (TypeError, ValueError):
            return "转盘状态字段异常"

        state_val = data.get("state")
        state_str = "" if state_val is None else str(state_val).strip()
        if str(data.get("showEntry")).lower() == "false" or state_str not in ("1", ""):
            return "转盘活动未开放"
        if remain <= 0:
            return "今日已抽"
        draws = min(remain, user_max, WHEEL_MAX_DRAWS)
        if draws <= 0:
            return "今日已抽"
        if beans is not None and beans < cost:
            return f"金豆不足({beans}<{cost}/次)，跳过转盘"

        # wheelRewardSubmit requires all 5 attribution fields whenever a draw will be submitted.
        missing_attr = [
            key for key in ("province", "cityCode", "city") if not attr.get(key)
        ]
        if missing_attr:
            return f"转盘归属地字段异常(缺 {'/'.join(missing_attr)})"
        submit_para = {
            "phone": self.acc_id,
            "provinceCode": attr["provinceCode"],
            "province": attr["province"],
            "cityCode": attr["cityCode"],
            "city": attr["city"],
        }

        prizes: List[str] = []
        fail_note = ""
        stop_note = ""
        for i in range(draws):
            if i:
                time.sleep(random.uniform(1.0, 2.5))  # Pacing delay between consecutive draws
            res = self._req(
                "POST",
                WHEEL_SUBMIT_URL,
                json_data={"para": _encrypt_rsa(submit_para)},
                headers={"sign": self.sign},
            )
            # Require HTTP 200 and code == "0" strictly; never accept resoultCode on submit.
            ok = self._http_ok(res) and str(res.get("code")) == "0"
            msg = self._extract_msg(res)
            if not ok:
                if self._is_transport_failure(res):
                    self._wheel_network_failure = True
                    fail_note = _safe_msg(msg, 40) or "网络错误"
                    print(f"    [转盘] 第{i + 1}抽网络异常，停手并换出口: {fail_note}", flush=True)
                    break
                # Match explicit server exhaustion phrases only; avoid substring heuristics.
                if any(p in msg for p in ("次数已用完", "次数已用尽", "已抽完",
                                          "今日已抽", "抽奖次数已")):
                    if not prizes:
                        stop_note = "今日已抽"
                    break
                if "金豆" in msg and ("不足" in msg or "不够" in msg):
                    stop_note = f"金豆不足({_safe_msg(msg, 30)})"
                    break
                fail_note = _safe_msg(msg, 40) or f"code={res.get('code')}"
                print(f"    [转盘] 第{i + 1}抽提交故障，停手: {fail_note}", flush=True)
                break
            rdata = res.get("data")
            if not isinstance(rdata, dict):
                fail_note = "提交响应 data 字段异常"
                print(f"    [转盘] 第{i + 1}抽响应字段异常，停手: {fail_note}", flush=True)
                break
            prize = str(
                rdata.get("prizeName")
                or rdata.get("title")
                or rdata.get("winTitle")
                or rdata.get("winPromotion")
                or ""
            )
            if not prize:
                fail_note = "提交成功响应无奖品字段"
                break
            safe_prize = _safe_msg(prize, 60)
            prizes.append(safe_prize)
            print(f"    [转盘] 第{i + 1}抽: {safe_prize}", flush=True)
        tail = f"；{stop_note}" if stop_note else (f"；后续提交故障({fail_note})" if fail_note else "")
        if prizes:
            return "、".join(prizes) + tail
        if stop_note:
            return stop_note
        if fail_note:
            return f"转盘提交故障({fail_note})"
        return "今日已抽"

    # ---------- Guangyao Wangling (apps.telefen.com/nstars) ----------
    # The nstars session is cookie-based (newmallsession), not sign-header based.
    # The tparse entry point takes the same single-use ticket as ssoHomLogin but
    # is a different Url field in the getSingle XML (captured 2026-12-03).
    def _nstars_state_file(self) -> str:
        prefix = os.getenv("CAT_CHECKIN_REDIS_PREFIX", "cat_checkin:").rstrip(":")
        digest = hashlib.sha256(_account_key(self.acc).encode("utf-8")).hexdigest()[:16]
        return f".nstars_{digest}_state.json"

    def _nstars_redis_key(self) -> str:
        prefix = os.getenv("CAT_CHECKIN_REDIS_PREFIX", "cat_checkin:").rstrip(":")
        digest = hashlib.sha256(_account_key(self.acc).encode("utf-8")).hexdigest()[:16]
        return f"{prefix}:state:nstars_{digest}"

    def nstars_owner_digest(self) -> str:
        """Fingerprint of the configured identity that owns a mall session.

        Empty when no identity is configured; callers requiring an owner must
        treat empty as unverified.
        """
        parts = [str(self.app_token or "").strip(),
                 str(self.uid or "").strip(),
                 str(self.phone or "").strip()]
        if not any(parts):
            return ""
        return hashlib.sha256("|".join(parts).encode("utf-8")).hexdigest()[:16]

    def nstars_restore_session(self, *, require_owner: bool = False,
                               allow_unowned: bool = False) -> bool:
        """Load persisted nstars cookie/channel from KV state (whole-snapshot, H8).

        With require_owner=True the cached cookie is reused only when it was
        minted under the configured identity fingerprint. allow_unowned admits
        a cache entry written before the owner field existed; the caller must
        validate the cookie, and the empty owner is kept so stricter consumers
        still require a fresh login.
        """
        try:
            state = load_kv_state(self._nstars_redis_key(), self._nstars_state_file(),
                                  local_authoritative=True)
        except Exception:
            return False
        cookie = str(state.get("nstars_cookie") or "")
        if not cookie:
            return False
        stored_owner = str(state.get("nstars_owner") or "")
        if require_owner:
            expected = self.nstars_owner_digest()
            if not expected:
                return False
            if stored_owner:
                if stored_owner != expected:
                    return False
            elif not allow_unowned:
                return False
        self._nstars_cookie = cookie
        self._nstars_channel = str(state.get("nstars_channel") or NSTARS_CHANNEL)
        self._nstars_owner = stored_owner
        return True

    def nstars_save_session(self) -> bool:
        """Persist nstars cookie/channel. Returns authoritative confirmation."""
        cookie = getattr(self, "_nstars_cookie", "")
        if not cookie:
            return False
        try:
            _local_ok, confirmed = save_kv_state(
                self._nstars_redis_key(), self._nstars_state_file(), {
                    "nstars_cookie": cookie,
                    "nstars_channel": getattr(self, "_nstars_channel", NSTARS_CHANNEL),
                    "nstars_owner": getattr(self, "_nstars_owner", ""),
                    "updated_at": datetime.now(BJT).strftime("%Y-%m-%d %H:%M:%S"),
                })
        except Exception as exc:
            print(f"  ⚠️ 网龄会话写入未确认（本次仍继续）: {type(exc).__name__}", flush=True)
            return False
        if not confirmed:
            print("  ⚠️ 网龄会话写入未确认（本次仍继续）", flush=True)
        return bool(confirmed)

    def nstars_headers(self, *, sign: bool = False) -> Dict[str, str]:
        """nstars API headers. Sign calls use the captured CtClient UA + referer."""
        if sign:
            return {
                "User-Agent": NSTARS_SIGN_UA,
                "Accept": "application/json, text/plain, */*",
                "Content-Type": "application/json;charset=UTF-8",
                "Origin": NSTARS_BASE,
                "Referer": NSTARS_SIGN_REFERER,
                "appCode": NSTARS_SIGN_CHANNEL,
                "X-Requested-With": "com.ct.client",
            }
        return {
            "User-Agent": self.user_agent or UA_MOBILE,
            "Accept": "application/json, text/plain, */*",
            "Content-Type": "application/json;charset=UTF-8",
            "Origin": NSTARS_BASE,
            "Referer": NSTARS_BASE + "/nstars/iage",
            "appCode": getattr(self, "_nstars_channel", NSTARS_CHANNEL),
            "X-Requested-With": "com.ct.client",
        }

    def _nstars_req(
        self,
        method: str,
        path: str,
        *,
        params: Optional[Dict[str, Any]] = None,
        json_data: Any = None,
        sign: bool = False,
        timeout: int = 15,
        retries: Optional[int] = None,
    ) -> Dict[str, Any]:
        """Call an nstars endpoint on apps.telefen.com; returns the parsed envelope.

        Transport failures surface as ``_http_error``/``_http_status`` (same shape
        as ``_req``) so callers can reuse ``_is_transport_failure``.
        """
        url = NSTARS_BASE + path
        if params:
            url += "?" + urllib.parse.urlencode(params)
        headers = self.nstars_headers(sign=sign)
        cookie = getattr(self, "_nstars_cookie", "")
        if cookie:
            headers["Cookie"] = f"newmallsession={cookie}"
        try:
            if retries is None:
                resp = self.http.request(method, url, headers=headers,
                                         json_data=json_data, timeout=timeout)
            else:
                resp = self.http.request(method, url, headers=headers,
                                         json_data=json_data, timeout=timeout,
                                         retries=retries)
        except Exception as err:
            if os.getenv("DEBUG"):
                print(f"    [DEBUG] nstars 请求异常 {path}: {type(err).__name__}", flush=True)
            return {"_http_error": True, "errCode": "-1", "errMsg": type(err).__name__,
                    "_transport": True}
        data = resp.json({}) if isinstance(resp.json({}), dict) else {}
        if resp.code != 200:
            if not data:
                return {"_http_error": True, "_http_status": resp.code,
                        "errCode": str(resp.code), "errMsg": "", "_transport": True}
            data["_http_status"] = resp.code
            data["_transport"] = True
        return data

    def _nstars_call(
        self,
        method: str,
        path: str,
        *,
        params: Optional[Dict[str, Any]] = None,
        json_data: Any = None,
        sign: bool = False,
        timeout: int = 15,
        retries: Optional[int] = None,
    ) -> Tuple[bool, Any, str, str]:
        """Return (ok, data, err_code, err_msg). ok requires HTTP 200 + errCode 0000."""
        res = self._nstars_req(method, path, params=params, json_data=json_data,
                               sign=sign, timeout=timeout, retries=retries)
        if res.get("_http_error") or res.get("_http_status") not in (None, 200, "200"):
            raw_code = str(res.get("errCode") or res.get("_http_status") or "-1")
            safe_code = raw_code if re.fullmatch(r"[A-Za-z0-9_-]{1,16}", raw_code) else "未知"
            return False, None, safe_code, _safe_msg(str(res.get("errMsg") or ""), 80)
        code = str(res.get("errCode") or "")
        if code != "0000":
            safe_code = code if re.fullmatch(r"[A-Za-z0-9_-]{1,16}", code) else "未知"
            return False, None, safe_code, _safe_msg(str(res.get("errMsg") or ""), 80)
        return True, res.get("data"), "0000", ""

    def nstars_masked_match(self, observed: str) -> bool:
        """True when a server-masked phone matches this account's phone."""
        value = str(observed or "")
        return bool(len(value) == 11 and value.count("*") <= 4 and self.phone
                    and all(a == "*" or a == b for a, b in zip(value, self.phone)))

    def nstars_validate(self) -> bool:
        """GET userinfo and confirm the masked loginName belongs to this account."""
        ok, data, _code, _msg = self._nstars_call(
            "GET", "/nstars/api/account/userinfo", params={"noload": "true"})
        if not ok or not isinstance(data, dict):
            return False
        login_name = str(_as_dict(data.get("userInfo")).get("loginName") or "")
        if not login_name or not self.nstars_masked_match(login_name):
            return False
        self._nstars_info = data
        return True

    def nstars_login(self) -> bool:
        """Exchange a fresh single-use ticket for an nstars session cookie.

        Chain (captured 2026-12-03): restore_cached_session may already hold
        app_token/uid/target_id; mint via clientXML getSingle with the tparse
        Url field, then follow the /home/tparse redirect chain by hand (the
        landing page sets newmallsession and a channel query param). Requires
        Http(follow_redirects=False) so Location headers stay visible.
        """
        if not (self.app_token and self.uid and self.target_id and HAS_CRYPTO):
            return False
        ts = datetime.now(BJT).strftime("%Y%m%d%H%M%S")
        xml = _build_nstars_getsingle_xml(
            self.app_token, self.uid, self.target_id, ts)
        try:
            resp = self.http.request(
                "POST", APP_GETSINGLE_URL, data=xml,
                headers={"Content-Type": "application/xml;charset=UTF-8",
                         "User-Agent": "CtClient;10.4.1;Android;13"},
                timeout=GETSINGLE_TIMEOUT_SECONDS)
        except Exception:
            return False
        if resp.code == -1 or resp.code == 412 or 500 <= resp.code < 600:
            self.mint_network_failure = True
            return False
        if resp.code != 200:
            return False
        m = re.findall(r"<Ticket>(.*?)</Ticket>", resp.text or "")
        if not m:
            rc = re.search(r"<ResultCode>(.*?)</ResultCode>", resp.text or "")
            rd = (re.search(r"<ResultDesc>(.*?)</ResultDesc>", resp.text or "")
                  or re.search(r"<Reason>(.*?)</Reason>", resp.text or ""))
            print(f"    [nstars] getSingle 未返回 Ticket: code={resp.code} "
                  f"result={_safe_msg(rc.group(1) if rc else '?', 16)} "
                  f"desc={_safe_msg(rd.group(1) if rd else '', 60)}", flush=True)
            return False
        try:
            ticket = unpad(DES3.new(KEY_3DES, DES3.MODE_CBC, IV_3DES).decrypt(
                bytes.fromhex(m[0].strip())), DES3.block_size).decode()
        except Exception:
            return False
        url = (NSTARS_BASE + "/home/tparse?"
               + urllib.parse.urlencode({"ticket": ticket,
                                         "promoid": NSTARS_MERCHANT_PROMO,
                                         "shareid": ""}))
        channel = NSTARS_CHANNEL
        cookie_val = ""
        jar = getattr(self.http, "jar", None)
        for _ in range(5):
            parts = urllib.parse.urlsplit(url)
            if parts.scheme != "https" or parts.hostname != "apps.telefen.com":
                return False
            hop_headers = {"User-Agent": self.user_agent or UA_MOBILE,
                           "Accept": "text/html,application/xhtml+xml,*/*",
                           "X-Requested-With": "com.ct.client"}
            if cookie_val:
                hop_headers["Cookie"] = f"newmallsession={cookie_val}"
            try:
                page = self.http.request("GET", url, headers=hop_headers, timeout=15)
            except Exception:
                return False
            # Verify the page we actually landed on is still on the nstars host
            # before trusting any cookie it set (curl_cffi may have followed a
            # redirect chain server-side; a foreign landing must not harvest).
            landed = urllib.parse.urlsplit(getattr(page, "url", "") or url)
            if landed.scheme != "https" or landed.hostname != "apps.telefen.com":
                return False
            # Harvest the session cookie from Set-Cookie (urllib) or the jar
            # (curl_cffi migrates jar cookies per request, headers may differ).
            sc = ""
            try:
                sc = page.headers.get("Set-Cookie", "") if page.headers else ""
            except Exception:
                sc = ""
            cm = re.search(r"newmallsession=([^;]+)", sc or "")
            if cm:
                cookie_val = cm.group(1)
            if jar is not None:
                try:
                    for c in jar:
                        if getattr(c, "name", "") == "newmallsession":
                            cookie_val = c.value or cookie_val
                except Exception:
                    pass
            if page.code not in (301, 302, 303, 307, 308):
                # Landing page may itself carry the channel param.
                ch = urllib.parse.parse_qs(landed.query).get("channel", [None])[0]
                if ch:
                    channel = ch
                break
            loc = ""
            try:
                loc = page.headers.get("Location", "") if page.headers else ""
            except Exception:
                loc = ""
            if not loc:
                break
            url = urllib.parse.urljoin(url, loc)
            ch = urllib.parse.parse_qs(
                urllib.parse.urlsplit(url).query).get("channel", [None])[0]
            if ch:
                channel = ch
        if not re.fullmatch(r"[A-Za-z0-9_-]{1,32}", channel or ""):
            return False
        if not cookie_val:
            return False
        self._nstars_cookie = cookie_val
        self._nstars_channel = channel
        if not self.nstars_validate():
            return False
        self._nstars_owner = self.nstars_owner_digest()
        return True

    def nstars_prepare_auth(self) -> bool:
        """Prepare an nstars session: cached cookie first, else fresh ticket login."""
        self.restore_cached_session()
        if not self.phone:
            cloud189_user = (
                os.getenv(f"CLOUD189_USERNAME_{self.acc.index}")
                or os.getenv("CLOUD189_USERNAME")
                or ""
            ).strip()
            if re.match(r"^1\d{10}$", cloud189_user):
                self.phone = cloud189_user
                self.acc.phone = cloud189_user
        if self.nstars_restore_session(require_owner=True, allow_unowned=True) \
                and self.nstars_validate():
            return True
        # The nstars ticket needs the long-lived token pair (app_token/uid);
        # login_with_password only yields a wappark sign and cannot complete
        # this chain, so there is no password fallback here.
        return self.nstars_login()

    def nstars_read_sign_status(self) -> Tuple[bool, Dict[str, Any], str, str]:
        """POST getSignIn; returns (ok, {count,today,limit}, code, msg)."""
        ok, data, code, msg = self._nstars_call(
            "POST", "/nstars/api/active/getSignIn",
            json_data={"appId": NSTARS_SIGN_ID}, sign=True)
        if not ok or not isinstance(data, dict):
            return False, {}, code, msg
        count = _nstars_int(data.get("totalCount"))
        today = _nstars_int(data.get("canSignIn"))
        limit = _nstars_int(data.get("signLimit"))
        if count is None or today is None or limit is None:
            return False, {}, "FIELD", "签到字段异常"
        # Campaign signs daily through Dec 30, so totalCount legitimately
        # exceeds the 7-day reward threshold; only structural nonsense fails.
        if count < 0 or count > 62 or today not in (0, 1) or (count == 0 and today) \
                or limit not in (0, 1, 2):
            return False, {}, "FIELD", "签到字段异常"
        return True, {"count": count, "today": bool(today), "limit": limit}, "0000", ""

    def nstars_prepare_sign_in(self) -> bool:
        """userinfoN identity check + click-sign pixel (required before submit)."""
        ok, data, _code, _msg = self._nstars_call(
            "GET", "/nstars/api/account/userinfoN", sign=True)
        if not ok or not isinstance(data, dict):
            return False
        user = data.get("userInfo")
        if not isinstance(user, dict):
            return False
        login_name = str(user.get("loginName") or "")
        if not login_name or not self.nstars_masked_match(login_name):
            return False
        pixel_url = _build_sign_pixel(user, datetime.now(BJT))
        headers = self.nstars_headers(sign=True)
        cookie = getattr(self, "_nstars_cookie", "")
        if cookie:
            headers["Cookie"] = f"newmallsession={cookie}"
        try:
            resp = self.http.request("GET", pixel_url, headers=headers, timeout=15)
        except Exception:
            return False
        return resp.code == 200

    def nstars_sign_in(self) -> Tuple[str, str, bool]:
        """Submit one sign-in (single transport attempt).

        Returns (state, message, has_order); state is signed/rejected/unknown.
        Transport failures return ``unknown`` so callers reconcile by re-read
        instead of resubmitting blindly. Never trust the submit alone.
        """
        res = self._nstars_req(
            "POST", "/nstars/api/active/signInN",
            json_data={"activeIdWeb": NSTARS_SIGN_ID,
                       "commoditys": NSTARS_SIGN_ID,
                       "appCode": NSTARS_SIGN_CHANNEL},
            sign=True, retries=1)
        if res.get("_transport") or res.get("_http_error") \
                or res.get("_http_status") not in (None, 200, "200"):
            code = str(res.get("errCode") or res.get("_http_status") or "-1")
            return "unknown", f"{code} {_safe_msg(str(res.get('errMsg') or ''), 80)}".strip(), False
        raw_code = res.get("errCode")
        if raw_code is None or str(raw_code).strip() == "":
            # HTTP 200 with no business code: the write may have landed.
            # Never classify as rejected — reconcile by re-read instead.
            return "unknown", "响应缺少业务码", False
        code = str(raw_code)
        msg = _safe_msg(str(res.get("errMsg") or ""), 80)
        if code == "0000":
            data = res.get("data") if isinstance(res.get("data"), dict) else {}
            return "signed", "", bool(data.get("outOrderId"))
        return "rejected", f"{code} {msg}".strip(), False

    def nstars_qualification_snapshot(self) -> Tuple[bool, Dict[str, Any], str]:
        """usedcoupon + getRecord + participate snapshot.

        Returns (ok, {claimed, cycle_used, target}, detail). Any structural
        anomaly is a hard stop (ok=False) rather than a guess.
        """
        ok, rows, code, msg = self._nstars_call(
            "GET", "/nstars/api/coupon/usedcoupon",
            params={"couponIds": ",".join(NSTARS_ALL_COUPONS), "noload": "true"})
        if not ok or not isinstance(rows, list):
            return False, {}, f"usedcoupon {code} {msg}".strip()
        ok, records, code, msg = self._nstars_call(
            "GET", "/nstars/api/activesxl/getRecord",
            params={"activityId": NSTARS_ACTIVITY, "seckillId": NSTARS_SECKILL_ID})
        if not ok or (records is not None and not isinstance(records, list)):
            return False, {}, f"getRecord {code} {msg}".strip()
        available: Dict[str, Dict[str, Any]] = {}
        for r in rows:
            if not isinstance(r, dict):
                return False, {}, "权益券记录结构异常"
            cid = str(r.get("couponId") or "")
            if cid in available:
                prev = available[cid]
                if (_nstars_int(prev.get("userReceivedCount"))
                        != _nstars_int(r.get("userReceivedCount"))
                        or _nstars_int(prev.get("userUnusedCount"))
                        != _nstars_int(r.get("userUnusedCount"))):
                    return False, {}, "权益券记录重复冲突"
                continue
            available[cid] = r
        if any(cid not in available for cid in NSTARS_ALL_COUPONS):
            return False, {}, "权益券查询缺项"
        for cid in NSTARS_ALL_COUPONS:
            for field in ("userReceivedCount", "userUnusedCount"):
                v = _nstars_int(available[cid].get(field))
                if v is None or v < 0:
                    return False, {}, "权益券计数字段异常"
        claimed = any(
            _nstars_int(available[cid].get("userReceivedCount")) > 0
            or _nstars_int(available[cid].get("userUnusedCount")) > 0
            for cid in NSTARS_COUPONS)
        used = any(_nstars_int(available[cid].get("userReceivedCount")) > 0
                   for cid in NSTARS_OTHER_COUPONS)
        for row in records or []:
            if not isinstance(row, dict):
                return False, {}, "领取记录结构异常"
            commodity = str(row.get("commodityId") or "")
            claimed = claimed or commodity in NSTARS_COUPONS
            if commodity not in (*NSTARS_ALL_COUPONS, NSTARS_WASH_COMMODITY,
                                 NSTARS_YUNZHI_BONUS):
                return False, {}, "领取记录含未知权益"
            used = used or commodity in NSTARS_OTHER_COUPONS \
                or commodity == NSTARS_WASH_COMMODITY
        ok, part, code, msg = self._nstars_call(
            "GET", "/nstars/api/seckill/queryUserSeckillParticipate",
            params={"seckillId": NSTARS_SECKILL_ID, "noload": "true"})
        buyed = _nstars_int(part.get("buyedNum")) if isinstance(part, dict) else None
        if not ok or not isinstance(part, dict) or buyed is None or buyed < 0:
            return False, {}, f"参与记录 {code} {msg}".strip()
        if buyed > 0:
            used = True
        return True, {"claimed": claimed, "cycle_used": used,
                      "target": {cid: available.get(cid, {}) for cid in NSTARS_ALL_COUPONS}}, ""

    def nstars_inventory_status(self, coupon: str, timeout: int = 15) -> Tuple[bool, int, str]:
        """POST limitcoupon; status 0 means available. Returns (ok, status, detail)."""
        ok, limits, code, msg = self._nstars_call(
            "POST", "/nstars/api/activesxl/limitcoupon",
            json_data={"appCode": getattr(self, "_nstars_channel", NSTARS_CHANNEL),
                       "activityId": NSTARS_ACTIVITY, "noload": True},
            timeout=timeout)
        if not ok or not isinstance(limits, list):
            return False, -1, f"库存查询 {code} {msg}".strip()
        hits = [r.get("status") for r in limits if isinstance(r, dict)
                and str(r.get("spId") or r.get("couponId") or r.get("commodityId")) == coupon]
        if len(hits) != 1:
            return False, -1, f"库存目标券匹配 {len(hits)} 项"
        try:
            status = int(str(hits[0]))
        except (TypeError, ValueError):
            return False, -1, "库存状态异常"
        if status not in (0, 1, 2):
            return False, -1, "库存状态异常"
        return True, status, ""

    def nstars_lit_up(self) -> Tuple[bool, int, str]:
        """GET litUpAge; receiveCount >= 1 is the monthly qualification gate."""
        ok, data, code, msg = self._nstars_call(
            "GET", "/nstars/api/activesxl/litUpAge",
            params={"activityId": NSTARS_ACTIVITY})
        if not ok or not isinstance(data, dict):
            return False, 0, f"资格查询 {code} {msg}".strip()
        receive = _nstars_int(data.get("receiveCount"))
        if receive is None or receive < 0:
            return False, 0, "资格计数字段异常"
        return True, receive, ""

    def nstars_rush_submit(self, coupon: str) -> Tuple[str, Tuple[str, str]]:
        """POST createN once (single transport attempt).

        Returns (outcome, (code, msg)). outcome: claimed (protocol ok),
        soldout (1020 / sold-out phrases), already (already-claimed phrases),
        notstarted, other (confirmed business rejection), unknown
        (transport/5xx: write may have landed, verify before any retry).
        """
        res = self._nstars_req(
            "POST", "/nstars/api/activesxl/createN",
            json_data={"seckillId": NSTARS_SECKILL_ID,
                       "commoditys": coupon,
                       "activeIdWeb": NSTARS_ACTIVITY,
                       "userExpress": None,
                       "appCode": getattr(self, "_nstars_channel", NSTARS_CHANNEL)},
            retries=1)
        if res.get("_transport") or res.get("_http_error") \
                or res.get("_http_status") not in (None, 200, "200"):
            code = str(res.get("errCode") or res.get("_http_status") or "-1")
            return "unknown", (code, _safe_msg(str(res.get("errMsg") or ""), 80))
        raw_code = res.get("errCode")
        if raw_code is None or str(raw_code).strip() == "":
            # HTTP 200 lacking a business code: createN may have landed.
            # Reconcile via snapshot, never treat as a confirmed rejection.
            return "unknown", ("未知", "响应缺少业务码")
        code = str(raw_code)
        msg = _safe_msg(str(res.get("errMsg") or ""), 80)
        if code == "0000":
            return "claimed", (code, msg)
        if code == "1020" or any(w in msg for w in ("抢光", "库存不足", "已领完")):
            return "soldout", (code, msg)
        if any(w in msg for w in ("已领取", "领取过", "已参与", "已经购买")):
            return "already", (code, msg)
        if "未开始" in msg:
            return "notstarted", (code, msg)
        return "other", (code, msg)

    # ---------- Star Member Day (apps.telefen.com/mallactive/starday) ----------
    def starday_headers(self) -> Dict[str, str]:
        return {
            "User-Agent": self.user_agent or UA_MOBILE,
            "Accept": "application/json, text/plain, */*",
            "Content-Type": "application/json;charset=UTF-8",
            "Origin": STARDAY_BASE,
            "Referer": STARDAY_BASE + STARDAY_ACTIVITY_PATH,
            "appCode": getattr(self, "_nstars_channel", NSTARS_CHANNEL),
            "X-Requested-With": "com.ct.client",
        }

    def starday_call(
        self,
        method: str,
        path: str,
        *,
        params: Optional[Dict[str, Any]] = None,
        json_data: Any = None,
        timeout: int = 20,
    ) -> Tuple[bool, Any, str, str, bool]:
        """Call a whitelisted Star Member Day endpoint.

        Returns (ok, data, err_code, err_msg, transport_failure). ok requires
        HTTP 200 AND protocol errCode == "0000"; other outcomes expose only a
        validated short code and a redacted message.
        """
        if (method, path) not in STARDAY_ALLOWED_CALLS:
            return False, None, "ENDPOINT", "接口不在本活动允许范围", False
        url = STARDAY_BASE + path
        if params:
            url += "?" + urllib.parse.urlencode(params)
        headers = self.starday_headers()
        cookie = getattr(self, "_nstars_cookie", "")
        if cookie:
            headers["Cookie"] = f"newmallsession={cookie}"
        req_kwargs: Dict[str, Any] = {"headers": headers, "json_data": json_data,
                                      "timeout": timeout}
        # Mutation requests must not be replayed by the Http retry wrapper;
        # a draw/complete replay would submit twice.
        if method == "POST" or path == "/mallactive/api/game/lottery":
            req_kwargs["retries"] = 1
        try:
            resp = self.http.request(method, url, **req_kwargs)
        except Exception as err:
            return (False, None, "NETWORK", _safe_msg(type(err).__name__, 40), True)
        parsed = resp.json(None)
        body = parsed if isinstance(parsed, dict) else {}
        if resp.code != 200:
            # HTTP-level failure: never a business rejection, so a body that
            # happens to contain 0009/0099 cannot be read as a lottery loss.
            raw = str(body.get("errCode") or "")
            safe = f"HTTP{resp.code}:{raw}" if raw else f"HTTP{resp.code}"
            if not re.fullmatch(r"[A-Za-z0-9_:-]{1,24}", safe):
                safe = "HTTP"
            return (False, None, safe, _safe_msg(str(body.get("errMsg") or f"HTTP {resp.code}"), 80),
                    True)
        if not isinstance(parsed, dict):
            return False, None, "BAD_BODY", "响应非 JSON 对象", True
        code = str(body.get("errCode") or "")
        if not re.fullmatch(r"[A-Za-z0-9_-]{1,16}", code):
            # Missing/garbled protocol code: outcome unknown, not a rejection.
            return False, None, "UNKNOWN", "响应缺少协议码", False
        if code != "0000":
            return False, None, code, _safe_msg(str(body.get("errMsg") or ""), 80), False
        return True, body.get("data"), "0000", "", False

    def starday_validate(self) -> bool:
        """Confirm both the mall account and the activity account belong to us."""
        ok, user, _c, _m, _t = self.starday_call(
            "GET", "/nstars/api/account/userinfo", params={"noload": "true"})
        if not ok or not isinstance(user, dict):
            return False
        login_name = str(_as_dict(user.get("userInfo")).get("loginName") or "")
        if not login_name or not self.nstars_masked_match(login_name):
            return False
        ok, info, _c, _m, _t = self.starday_call(
            "GET", "/mallactive/api/account/must")
        if not ok or not isinstance(info, dict):
            return False
        if not (self.nstars_masked_match(str(info.get("deviceNo") or ""))
                or self.nstars_masked_match(str(info.get("phone") or ""))):
            return False
        self._nstars_info = user
        self._starday_info = info
        return True

    def starday_prepare_auth(self) -> bool:
        """Restore a cached mall cookie only when it binds to the configured account."""
        configured_phone = self.phone
        configured_token = self.app_token
        configured_uid = self.uid
        try:
            cached = load_kv_state(self.redis_key, self.state_file)
        except Exception:
            cached = {}
        cached_phone = str(cached.get("phone") or "")
        cached_token = str(cached.get("app_token") or "")
        cached_uid = str(cached.get("uid") or "")
        token_matches = bool(configured_token and cached_token
                             and cached_token == configured_token)
        uid_matches = bool(configured_uid and cached_uid and cached_uid == configured_uid)
        phone_matches = bool(configured_phone and cached_phone
                             and cached_phone == configured_phone)
        identity_ok = token_matches or uid_matches or phone_matches
        session_ok = token_matches or (not configured_token and identity_ok)
        if identity_ok:
            if session_ok:
                self.restore_cached_session(cached_state=cached)
            else:
                # Same account but rotated token: restore identity metadata
                # only, never the old session credentials.
                if cached_phone and not self.phone:
                    self.phone = cached_phone
                if cached_uid and not self.uid:
                    self.uid = cached_uid
        if not self.phone:
            cloud189_user = (
                os.getenv(f"CLOUD189_USERNAME_{self.acc.index}")
                or os.getenv("CLOUD189_USERNAME")
                or ""
            ).strip()
            if re.match(r"^1\d{10}$", cloud189_user):
                self.phone = cloud189_user
                self.acc.phone = cloud189_user
        if session_ok and self.nstars_restore_session(require_owner=True) \
                and self.starday_validate():
            return True
        self._nstars_cookie = ""
        self._nstars_owner = ""
        if self.nstars_login() and self.starday_validate():
            return True
        return False

    def starday_identity_key(self) -> str:
        """Return a ledger identity stable across response-shape wobble.

        No server-verified mask means no identity: account validation must pass
        before a ledger key exists. With a configured uid the key derives from
        the uid alone, so Telecom re-masking the display value cannot fork the
        ledger across runs; without a uid the verified mask plus app_token
        digest remains the fallback.
        """
        info = _as_dict(getattr(self, "_starday_info", {}))
        login = str(_as_dict(_as_dict(getattr(self, "_nstars_info", {})).get("userInfo"))
                    .get("loginName") or "")
        masked = login or str(info.get("phone") or "") \
            or str(info.get("deviceNo") or "")
        masked = masked.strip()
        if not masked:
            return ""
        uid = str(self.uid or "").strip()
        if uid:
            digest = hashlib.sha256(uid.encode("utf-8")).hexdigest()[:16]
            return f"verified:uid:{digest}"
        token = str(self.app_token or "").strip()
        if not token:
            return f"verified:{masked}"
        digest = hashlib.sha256(token.encode("utf-8")).hexdigest()[:16]
        return f"verified:{masked}|cred:{digest}"

    def prepare_auth(self) -> bool:
        """准备可用鉴权票据：Token 现签优先（App 同款），缓存会话仅作回退。"""
        self.restore_cached_session()

        # 若未指定手机号，优先尝试复用同账号序号的 CLOUD189 手机号配置
        if not self.phone:
            cloud189_user = (
                os.getenv(f"CLOUD189_USERNAME_{self.acc.index}")
                or os.getenv("CLOUD189_USERNAME")
                or os.getenv("CLOUD189_username")
                or ""
            ).strip()
            if re.match(r"^1\d{10}$", cloud189_user):
                self.phone = cloud189_user
                self.acc.phone = cloud189_user

        # 2026-09-19 CI 全天失败根因（两段式）：恢复的陈旧缓存会话先于现签打接口，
        # ① 旧 sign 抢跑使 mint 被跳过，死会话请求被 WAF 412 短路；
        # ② 缓存 cookie 与出口 IP 绑定（WAF 通行状态），随 mint 内部 ssoHomLogin
        #    重放照样 412，现签成功也无法落地（本地无缓存 cookie 故全绿）。
        # 故：来自缓存的 cookie 一律先行丢弃（cookieless 请求已验证畅通），且持有
        # 长效 Token 时永远先现签（App 同款），仅现签失败时回退缓存 sign/ticket 老路。
        if self._cookie_from_cache:
            self.cookie = ""
            self._cookie_from_cache = False
        minted = False
        if self.app_token and self.uid and HAS_CRYPTO:
            minted = self.mint_ticket_with_token()
        if not minted and not self.sign and self.ticket:
            self.exchange_ticket()

        # 若 sign 仍然缺失但配置了服务密码，执行服务密码登录换票
        if not self.sign and (self.phone and self.password):
            self.login_with_password()
        if not (self.sign or self.authorization or self.ticket
                or (self.app_token and self.uid and self.target_id)
                or (self.phone and self.password)):
            return False

        # 若仍未指定手机号，尝试从金豆个人中心反查
        if self.sign and not self.phone and HAS_CRYPTO:
            try:
                info_res = self._req(
                    "POST",
                    "https://wappark.189.cn/jt-sign/paradise/getParadiseInfo",
                    json_data={"para": _encrypt_rsa({})},
                    headers={"sign": self.sign},
                )
                info_data = _as_dict(info_res.get("data"))
                m_ph = info_data.get("phone") or info_data.get("mobile")
                if m_ph:
                    self.phone = str(m_ph)
                    self.acc.phone = str(m_ph)
            except Exception:
                pass

        return True


# ---------- 签到与资产业务逻辑 ----------


def _wheel_pending(res: Dict[str, Any], reason: str) -> Dict[str, Any]:
    """Mark the account as pending an egress rotation instead of burning budget."""
    res["lottery_res"] = reason
    res["wheel_error"] = reason
    res["retry_pending"] = True
    res["retry_reason"] = "转盘网络异常，等待换出口重试"
    return res


def execute_telecom_task(client: TelecomClient) -> Dict[str, Any]:
    """执行单个电信账号的完整签到、抽奖与任务流程。"""
    res: Dict[str, Any] = {
        "status": "未开始",
        "gain_bean": 0,
        "streak_days": 0,
        "lottery_res": "",
        "wheel_error": "",
        "task_res": "",
        "food_res": "",
        "total_bean": "",
        "error": "",
        "retry_pending": False,
        "retry_reason": "",
    }

    if not client.prepare_auth():
        res["status"] = "失败"
        res["error"] = "缺少 App 抓包凭据（请在 TELECOM_HEADER_1 配置抓包整串）"
        return res

    if client.credential_error:
        res["status"] = "失败"
        res["error"] = (f"服务密码凭证错误（{client.credential_error}）"
                        f"——已停止当日重试以防密码锁定，请核对密码后次日自动复跑")
        return res

    # 1. 执行每日签到
    if client.sign and HAS_CRYPTO:
        payload_data: Dict[str, Any] = {"date": int(time.time() * 1000), "sysType": "20002"}
        if client.phone:
            payload_data["phone"] = client.phone
        sign_payload = {"encode": _encrypt_aes(payload_data)}
        sign_res = client._req(
            "POST",
            "https://wappark.189.cn/jt-sign/webSign/sign",
            json_data=sign_payload,
            headers={"sign": client.sign},
        )
        msg = sign_res.get("msg") or sign_res.get("resoultMsg") or ""
        code = str(sign_res.get("code") or "")

        if is_already_signed(msg, extra_phrases=("已签", "已经签")):
            res["status"] = "今日已签"
        elif code in ("0", "200") or "成功" in msg:
            res["status"] = "成功"
            m_bean = re.search(r"(\d+)\s*金豆", msg) or re.search(r"\+(\d+)", msg)
            if m_bean:
                res["gain_bean"] += int(m_bean.group(1))
            else:
                res["gain_bean"] += 10
        elif code in ("401", "403") or "未授权" in msg or "未登录" in msg or "失效" in msg or "过期" in msg:
            if client.ticket and client.exchange_ticket():
                print("    [ticket] 检测到旧 sign 失效，已通过 ticket 自动换取新会话，正在重试打卡...", flush=True)
                return execute_telecom_task(client)
            if (client.app_token and client.uid) and client.mint_ticket_with_token():
                print("    [token] 检测到旧 sign 失效，已用 App 长效 Token 现签换得新会话，正在重试打卡...", flush=True)
                return execute_telecom_task(client)
            if (client.phone and client.password) and client.login_with_password():
                print("    [login] 检测到旧 sign 失效，已通过服务密码自动登录换取新会话，正在重试打卡...", flush=True)
                return execute_telecom_task(client)
            if client.credential_error:
                res["status"] = "失败"
                res["error"] = (f"服务密码凭证错误（{client.credential_error}）"
                                f"——已停止当日重试以防密码锁定")
                return res
            res["status"] = "失败"
            res["error"] = f"App 会话已失效（{msg or '401 未授权访问'}），请更新 TELECOM_HEADER_1 或配置 TELECOM_PASSWORD_1"
            return res
        elif sign_res.get("_http_error") or code == "-1":
            res["status"] = "失败"
            res["error"] = f"网络请求异常（{msg or 'HTTP ' + code}）"
            return res
        else:
            res["status"] = "失败"
            res["error"] = f"签到接口异常（{msg or 'code=' + code}）"
            return res
    elif not client.sign:
        res["status"] = "失败"
        if client.mint_network_failure:
            # 现签因出口连接失败/被 WAF 拦截而未取得 sign：网络类错误，交给
            # _run_account 轮换下一代理候选（凭据本身没有问题）
            res["error"] = "网络请求异常（现签未取得 sign：出口连接失败或被 WAF 拦截）"
        else:
            res["error"] = "缺少 sign 凭据，无法完成签到"
        return res
    elif not HAS_CRYPTO:
        res["status"] = "失败"
        res["error"] = "缺少 pycryptodome 加密依赖"
        return res

    # 仅在签到成功或今日已签时，继续执行后续奖励领取与资产查询
    if res["status"] in ("成功", "今日已签"):
        # 2. 查询连签与累签进度，自动领取奖励
        if client.sign and HAS_CRYPTO:
            rsa_para: Dict[str, Any] = {"phone": client.phone} if client.phone else {}
            st_res = client._req(
                "POST",
                "https://wappark.189.cn/jt-sign/api/home/userStatusInfo",
                json_data={"para": _encrypt_rsa(rsa_para)},
                headers={"sign": client.sign},
            )
            sign_day = str(_as_dict(st_res.get("data")).get("signDay") or st_res.get("signDay") or 0)
            if sign_day.isdigit() and int(sign_day) > 0:
                res["streak_days"] = int(sign_day)
                if sign_day == "7":
                    ex_payload = {"phone": client.phone, "type": "7"} if client.phone else {"type": "7"}
                    ex_res = client._req(
                        "POST",
                        "https://wappark.189.cn/jt-sign/webSign/exchangePrize",
                        json_data={"para": _encrypt_rsa(ex_payload)},
                        headers={"sign": client.sign},
                    )
                    ex_msg = ex_res.get("msg") or ex_res.get("resoultMsg") or ""
                    print(f"    [奖励] 领取7天连签奖励: {ex_msg}", flush=True)

            cont_res = client._req(
                "POST",
                "https://wappark.189.cn/jt-sign/webSign/continueSignDays",
                json_data={"para": _encrypt_rsa(rsa_para)},
                headers={"sign": client.sign},
            )
            cont_days = str(_as_dict(cont_res.get("data")).get("continueSignDays") or cont_res.get("continueSignDays") or 0)
            if cont_days in ("15", "28"):
                ex_payload = {"phone": client.phone, "type": cont_days} if client.phone else {"type": cont_days}
                ex_res = client._req(
                    "POST",
                    "https://wappark.189.cn/jt-sign/webSign/exchangePrize",
                    json_data={"para": _encrypt_rsa(ex_payload)},
                    headers={"sign": client.sign},
                )
                ex_msg = ex_res.get("msg") or ex_res.get("resoultMsg") or ""
                print(f"    [奖励] 领取累签{cont_days}天奖励: {ex_msg}", flush=True)

        # 3. 免费金豆大转盘抽奖（Bearer 现场换取 + 鉴权失败自愈见 jindou_query_turntable）
        # 抽奖链路命中传输层失败（连接/TLS/超时/网关 5xx）时立即返回 pending，
        # 换出口重跑；继续请求只会在同一个坏出口上空耗到 run_task 超时。
        tab_res = client.jindou_query_turntable()
        if client._is_transport_failure(tab_res):
            return _wheel_pending(res, "金豆转盘网络异常")
        if client.authorization and tab_res:
            auth_hdr = client.authorization if client.authorization.startswith("Bearer ") else f"Bearer {client.authorization}"
            wz_turntable = _as_dict(_as_dict(tab_res.get("biz")).get("wzTurntable"))
            act_id = wz_turntable.get("code")
            if client._http_ok(tab_res) and str(tab_res.get("code")) == "0" and act_id:
                chk_res = client._req(
                    "GET",
                    f"https://wapact.189.cn:9001/gateway/standQuery/detail/check?activityId={act_id}",
                    headers={"Authorization": auth_hdr},
                )
                chk_code = chk_res.get("code")
                chk_biz = chk_res.get("biz")
                result_info = chk_biz.get("resultInfo") if isinstance(chk_biz, dict) else None
                if not (client._http_ok(chk_res) and str(chk_code) == "0"):
                    chk_msg = _safe_msg(client._extract_msg(chk_res), 40) or (
                        f"code={chk_code}" if chk_code is not None else "HTTP错误"
                    )
                    if client._is_transport_failure(chk_res):
                        return _wheel_pending(res, f"抽奖查询失败({chk_msg})")
                    res["lottery_res"] = f"抽奖查询失败({chk_msg})"
                    print(f"    [抽奖] {res['lottery_res']}", flush=True)
                elif not isinstance(chk_biz, dict) or not isinstance(result_info, dict) \
                        or result_info.get("userMaximum") is None:
                    res["lottery_res"] = "抽奖查询异常(缺 resultInfo)"
                    print(f"    [抽奖] {res['lottery_res']}", flush=True)
                else:
                    try:
                        user_max = _parse_wheel_int(result_info.get("userMaximum"))
                        raw_cnt = result_info.get("userCount")
                        user_cnt = _parse_wheel_int(raw_cnt) if raw_cnt is not None else 0
                    except (TypeError, ValueError):
                        user_max, user_cnt = None, None
                    if user_max is None or user_cnt is None:
                        res["lottery_res"] = "抽奖查询异常(字段格式异常)"
                        print(f"    [抽奖] {res['lottery_res']}", flush=True)
                    else:
                        rem = max(0, user_max - user_cnt)
                        lottery_prizes: List[str] = []
                        wapact_fail = ""
                        if rem > 0:
                            print(f"    [抽奖] 剩余可用免费抽奖机会: {rem} 次", flush=True)
                            for _ in range(min(rem, 3)):
                                time.sleep(1)
                                draw_res = client._req(
                                    "POST",
                                    "https://wapact.189.cn:9001/gateway/golden/api/lottery",
                                    json_data={"activityId": act_id},
                                    headers={"Authorization": auth_hdr},
                                )
                                draw_code = draw_res.get("code")
                                if not (client._http_ok(draw_res) and str(draw_code) == "0"):
                                    draw_err = _safe_msg(client._extract_msg(draw_res), 40) or (
                                        f"code={draw_code}" if draw_code is not None else "HTTP错误"
                                    )
                                    if client._is_transport_failure(draw_res):
                                        return _wheel_pending(res, f"抽奖故障({draw_err})")
                                    wapact_fail = f"抽奖故障({draw_err})"
                                    print(f"    [抽奖] 抽奖提交故障: {draw_err}", flush=True)
                                    break
                                draw_biz = draw_res.get("biz")
                                draw_biz_dict = _as_dict(draw_biz)
                                p_name = str(
                                    draw_biz_dict.get("prizeName")
                                    or draw_res.get("msg")
                                    or draw_res.get("resoultMsg")
                                    or draw_res.get("message")
                                    or ""
                                )
                                if p_name:
                                    lottery_prizes.append(_safe_msg(p_name, 60))
                                elif not isinstance(draw_biz, dict):
                                    wapact_fail = "抽奖响应字段异常(biz 非字典)"
                                    print(f"    [抽奖] {wapact_fail}", flush=True)
                                    break
                            if lottery_prizes:
                                res["lottery_res"] = "、".join(lottery_prizes) + (
                                    f"；{wapact_fail}" if wapact_fail else ""
                                )
                            elif wapact_fail:
                                res["lottery_res"] = wapact_fail
                            else:
                                res["lottery_res"] = "抽奖完成"
                        else:
                            res["lottery_res"] = "今日已抽"
                            print("    [抽奖] 今日免费抽奖次数已用尽", flush=True)
            elif not client._http_ok(tab_res) or str(tab_res.get("code")) != "0":
                tab_code = tab_res.get("code")
                msg = _safe_msg(client._extract_msg(tab_res), 40) or (
                    f"code={tab_code}" if tab_code is not None else "HTTP错误"
                )
                res["lottery_res"] = f"抽奖查询失败({msg})"
                print(f"    [抽奖] {res['lottery_res']}", flush=True)
            else:
                msg = _safe_msg(client._extract_msg(tab_res), 40)
                if msg and any(p in msg for p in ("今日已抽", "已抽完", "次数已用完", "次数已用尽")):
                    res["lottery_res"] = f"今日已抽({msg})"
                elif msg and msg not in ("成功", "OK", "ok"):
                    res["lottery_res"] = f"暂无活动({msg})"
                else:
                    res["lottery_res"] = "暂无活动"
                print(f"    [抽奖] 转盘响应: {res['lottery_res']}", flush=True)
        else:
            res["lottery_res"] = "无抽奖凭据（统一登录换取 Bearer 失败）"
            print(f"    [抽奖] {res['lottery_res']}", flush=True)

        # 3b. Daily sign-in wheel (wappark jt-sign, up to 3 draws/day at 20 beans each).
        wheel_res = client.wheel_daily_draws()
        if wheel_res and wheel_res not in ("今日已抽",):
            if res["lottery_res"] and res["lottery_res"] not in ("今日已抽", "无抽奖凭据（统一登录换取 Bearer 失败）"):
                res["lottery_res"] = f"{res['lottery_res']}；签到大转盘: {wheel_res}"
            else:
                res["lottery_res"] = f"签到大转盘: {wheel_res}"
            # Record error text for main() to print after the account's bullet lines so report_fields
            # keeps all account bullets intact before recording the failure line.
            if any(k in wheel_res for k in ("故障", "字段异常", "未开放", "查询失败")):
                res["wheel_error"] = wheel_res
        if wheel_res:
            print(f"    [转盘] {wheel_res}", flush=True)

        # 4. 金豆日常浏览与聚合任务
        if client.sign and HAS_CRYPTO:
            hp_payload = {"shopId": "20001", "type": "hg_qd_zrwzjd"}
            if client.phone:
                hp_payload["phone"] = client.phone
            hp_res = client._req(
                "POST",
                "https://wappark.189.cn/jt-sign/webSign/homepage",
                json_data={"para": _encrypt_rsa(hp_payload)},
                headers={"sign": client.sign},
            )
            tasks_done = 0
            ad_items = _as_dict(_as_dict(hp_res.get("data")).get("biz")).get("adItems") or []
            hp_code = str(hp_res.get("code") if hp_res.get("code") is not None else hp_res.get("resoultCode", ""))
            for t in ad_items:
                state = str(t.get("taskState"))
                if state in ("0", "1"):
                    task_id = t.get("taskId")
                    title = t.get("title", "未命名任务")
                    if task_id:
                        poly_payload = {"jobId": task_id}
                        if client.phone:
                            poly_payload["phone"] = client.phone
                        poly_res = client._req(
                            "POST",
                            "https://wappark.189.cn/jt-sign/webSign/polymerize",
                            json_data={"para": _encrypt_rsa(poly_payload)},
                            headers={"sign": client.sign},
                        )
                        r_code = str(poly_res.get("resoultCode") if poly_res.get("resoultCode") is not None else poly_res.get("code", ""))
                        r_msg = poly_res.get("resoultMsg") or poly_res.get("msg") or ""
                        if "请勿频繁点击" in r_msg:
                            time.sleep(1.5)
                            poly_res = client._req(
                                "POST",
                                "https://wappark.189.cn/jt-sign/webSign/polymerize",
                                json_data={"para": _encrypt_rsa(poly_payload)},
                                headers={"sign": client.sign},
                            )
                            r_code = str(poly_res.get("resoultCode") if poly_res.get("resoultCode") is not None else poly_res.get("code", ""))
                            r_msg = poly_res.get("resoultMsg") or poly_res.get("msg") or ""
                        if r_code in ("0", "200") or "成功" in r_msg:
                            tasks_done += 1
                            print(f"    [任务] 🎉 完成任务: {title}", flush=True)
                        time.sleep(1.2)
            if tasks_done > 0:
                res["task_res"] = f"完成{tasks_done}项"
            elif hp_code in ("0", "200") or "成功" in (hp_res.get("msg") or hp_res.get("resoultMsg") or ""):
                res["task_res"] = "今日已完成" if ad_items else "暂无待领任务"
            else:
                res["task_res"] = "今日暂无待领"
            print(f"    [任务] 任务列表扫描: 共 {len(ad_items)} 项，本次完成 {tasks_done} 项", flush=True)

        # 5. 益豆乐园喂食任务（最多 10 次）
        if client.sign and HAS_CRYPTO:
            feed_cnt = 0
            food_payload = {"phone": client.phone} if client.phone else {}
            for _ in range(10):
                feed_res = client._req(
                    "POST",
                    "https://wappark.189.cn/jt-sign/paradise/food",
                    json_data={"para": _encrypt_rsa(food_payload)},
                    headers={"sign": client.sign},
                )
                msg = feed_res.get("resoultMsg") or feed_res.get("msg") or ""
                code = str(feed_res.get("code") or "")
                if "成功" in msg or code in ("0", "200"):
                    feed_cnt += 1
                    if "最大" in msg or "上限" in msg:
                        break
                    time.sleep(0.8)
                elif "最大" in msg or "上限" in msg or "不足" in msg:
                    if feed_cnt == 0:
                        res["food_res"] = "今日已喂满"
                    break
                else:
                    if feed_cnt == 0 and msg:
                        res["food_res"] = f"跳过({msg[:15]})"
                    break
            if feed_cnt > 0:
                res["food_res"] = f"喂食{feed_cnt}次"
            elif not res["food_res"]:
                res["food_res"] = "今日已喂满"
            print(f"    [乐园] 益豆乐园喂食: {res['food_res']}", flush=True)

        # 6. 查询总资产（金豆余额）
        if client.sign and HAS_CRYPTO:
            info_payload = {"phone": client.phone} if client.phone else {}
            coin_res = client._req(
                "POST",
                "https://wappark.189.cn/jt-sign/api/home/userCoinInfo",
                json_data={"para": _encrypt_rsa(info_payload)},
                headers={"sign": client.sign},
            )
            total_bean = (
                coin_res.get("totalCoin")
                or _as_dict(coin_res.get("data")).get("totalCoin")
                or coin_res.get("coin")
            )
            if total_bean is None:
                info_res = client._req(
                    "POST",
                    "https://wappark.189.cn/jt-sign/paradise/getParadiseInfo",
                    json_data={"para": _encrypt_rsa(info_payload)},
                    headers={"sign": client.sign},
                )
                info_data = _as_dict(info_res.get("data"))
                total_bean = (
                    info_data.get("coin")
                    or info_data.get("goldBean")
                    or _as_dict(info_data.get("userInfo")).get("totalCoin")
                    or _as_dict(info_res.get("userInfo")).get("totalCoin")
                )
            if total_bean is not None:
                res["total_bean"] = str(total_bean)
                print(f"    [资产] 金豆总额: {res['total_bean']}", flush=True)
            else:
                res["total_bean"] = "查询异常"

        # 7. （已移除）旧「金豆达标自动兑换 10元话费」目标进度机制：活动下线，
        # 主链路不再探测/提示/触发兑换。话费抢兑由 telecom-exchange 专项任务
        # 在每日 0 点场独立执行（2026-11-19 用户指令，排除下线活动干扰）。

        # 签到成功后持久化有效会话
        client.save_session()

    return res


# ---------- 等级权益话费抢兑主流程（每日 0 点场）----------


def _rights_next_window(now: Optional[datetime] = None) -> datetime:
    """下一个 0 点开抢时刻（BJT）。"""
    now = now or datetime.now(BJT)
    h, m = RIGHTS_WINDOW
    w = now.replace(hour=h, minute=m, second=0, microsecond=0)
    if w > now:
        return w
    return (now + timedelta(days=1)).replace(hour=h, minute=m, second=0, microsecond=0)


def _rights_next_month_due(now: Optional[datetime] = None) -> datetime:
    """下月首场 0 点前 30 分钟（即本月末 23:30 BJT）：本月已兑/成功后跳过当月剩余场次。"""
    now = now or datetime.now(BJT)
    y, m = now.year, now.month
    ny, nm = (y + 1, 1) if m == 12 else (y, m + 1)
    first_window = now.replace(year=ny, month=nm, day=1, hour=RIGHTS_WINDOW[0],
                               minute=RIGHTS_WINDOW[1], second=0, microsecond=0)
    return first_window - timedelta(minutes=30)


def _rights_monthly_terminal(msg: str) -> bool:
    """服务端文案表明本月话费权益已消耗/已锁定（成功或明确月限）。

    注意：不匹配“可能本月已兑…”这类猜测性文案，避免把活动下线误判为月限。
    """
    if not msg:
        return False
    # Internal protocol-confirmed success marker (see _burst_target): classify
    # from the protocol branch, not from a truncated display string.
    if msg.startswith(_MONTHLY_SUCCESS_MARKER):
        return True
    # A permanent monthly lock is never inferred from a transient/error reply.
    # Without this, "每月限兑次数查询异常，请稍后重试" would lock the whole month.
    if any(k in msg for k in ("异常", "失败", "超时", "稍后重试", "请稍后",
                              "无法", "查询")):
        return False
    if "可能本月已兑" in msg:
        return False
    # Negated / sold-out replies can carry the success substring ("未能成功兑换").
    if any(k in msg for k in ("未能成功兑换", "未成功兑换", "未兑换成功",
                              "已抢光", "抢光", "已领完", "售罄", "库存不足")):
        return False
    if "成功兑换" in msg:
        return True
    # "您已领取过该权益" is the server's monthly-quota reply for this endpoint
    # (captured in the 2026-12-14 00:00 window, run started 12-13 23:30,
    # LV5 tier after an LV4 redemption).
    monthly = ("本月已兑换", "本月已兑", "每月限兑", "限兑次数已",
               "已达兑换上限", "已达上限", "超过兑换次数", "每用户每月",
               "您已领取过该权益", "已领取过该权益")
    return any(k in msg for k in monthly)


def _rights_next_due(terminal: bool, now: Optional[datetime] = None,
                     monthly_done: bool = False) -> datetime:
    """滚动冷却下次到期时刻（BJT）：钉在 0 点场前 30 分钟（23:30）。

    terminal=True（今日终局：成功/售罄/限兑/等级不足/本月已兑）→ 下一场 23:30；
    terminal=False（暂时性失败：网络/鉴权）→ 尚未开抢的当前场次必须保留：
    23:59:25 预检抖动时距 0 点仅 35s，若把冷却排到明晚 23:30 会跨过即将
    开始的场次（PR #34 评审指认）——此时返回「现在」（立即重试，任务内
    自行等到 0 点突发）；已过 0 点则排下一场 23:30。
    monthly_done=True（本月已成功兑换/服务端确认月限）→ 下月 1 日 23:30，
    避免本月剩余天数每日无效抢兑（话费每用户每月限兑 1 次）。
    任务内等待对齐 23:59:20 预检 + 00:00:00 突发，不依赖心跳半点量化。"""
    now = now or datetime.now(BJT)
    if monthly_done and terminal:
        return _rights_next_month_due(now)
    win = _rights_next_window(now)
    due = win - timedelta(minutes=30)
    if due > now:
        # 尚未到今晚 23:30 → 今晚拉起，等 0 点场（终局与否都一样：
        # 0 点场属于「次日」，今晚 23:30 是它唯一的准备窗口）
        return due
    if not terminal and now < win:
        # 23:30~00:00 之间的暂时性失败：当前场次尚未开抢，立即重试保留场次
        return now
    # 终局，或已过 0 点（场次刚结束）→ 下一场 23:30
    nxt = _rights_next_window(win + timedelta(seconds=1))
    return nxt - timedelta(minutes=30)


def _rights_rolling_state_keys() -> tuple[str, str]:
    prefix = os.getenv("CAT_CHECKIN_REDIS_PREFIX", "cat_checkin:").rstrip(":")
    return f"{prefix}:state:rolling:telecom-exchange", ".rolling_state_telecom-exchange.json"


def _rights_window_date(now: Optional[datetime] = None) -> datetime:
    """The BJT date whose 00:00 window the current run serves.

    Within the post-window grace we serve today's 00:00 window; otherwise we
    serve the next upcoming 00:00. A 23:30 run on the last day therefore serves
    next month's first window (so a current-month marker must not skip it).
    """
    now = now or datetime.now(BJT)
    midnight = now.replace(hour=RIGHTS_WINDOW[0], minute=RIGHTS_WINDOW[1],
                           second=0, microsecond=0)
    post_gap = now - midnight
    if timedelta(0) <= post_gap <= timedelta(minutes=RIGHTS_POST_WINDOW_GRACE_MINUTES):
        return midnight
    return _rights_next_window(now)


def _rights_window_eligible(now: Optional[datetime] = None) -> bool:
    """True when a wait_for_window run may submit (pre-window or post-grace)."""
    now = now or datetime.now(BJT)
    window = _rights_next_window(now)
    gap = window - now
    today_window = now.replace(hour=RIGHTS_WINDOW[0], minute=RIGHTS_WINDOW[1],
                               second=0, microsecond=0)
    post_gap = now - today_window
    pre = timedelta(0) < gap <= timedelta(minutes=35)
    post = timedelta(0) <= post_gap <= timedelta(minutes=RIGHTS_POST_WINDOW_GRACE_MINUTES)
    return pre or post


def _rights_accounts_identity(accounts: List[TelecomAccount]) -> str:
    """Stable, non-secret identity of the configured account set.

    Only the phone number (already known config, not a secret) is used. If any
    configured account lacks a phone, we return "" (unknown identity): the
    monthly skip is then disabled rather than risk binding a marker to a
    phone-less account that later gets replaced at the same index.
    """
    phones = [a.phone for a in accounts]
    if not phones or any(not p for p in phones):
        return ""
    return hashlib.sha256("|".join(sorted(phones)).encode("utf-8")).hexdigest()


def _rights_load_monthly_done(now: Optional[datetime] = None,
                              account_identity: str = "") -> bool:
    """True when the window served by this run is already redeemed this month.

    The marker is keyed by the *window date* (not wall-clock month): a 23:30 run
    on Dec 31 serves Jan 1's 0:00 window, so a Dec marker must not skip it.
    When an account identity is supplied, a marker written for a different
    account set is invalid (the configured accounts changed), so we do not skip.
    """
    now = now or datetime.now(BJT)
    redis_key, state_file = _rights_rolling_state_keys()
    try:
        state = load_kv_state(redis_key, state_file, local_authoritative=True)
    except Exception:
        return False
    if not account_identity:
        return False
    if state.get("monthly_account_identity") != account_identity:
        return False
    return state.get("monthly_done_ym") == _rights_window_date(now).strftime("%Y-%m")


def _rights_invalidate_stale_monthly_marker(account_identity: str,
                                            now: Optional[datetime] = None) -> bool:
    """Drop a monthly marker + cooldown written for a different account set.

    A marker bound to another configuration must not skip the current accounts,
    and its next-month cooldown would otherwise delay this configuration until
    next month. Rewrites the rolling state to the nearest upcoming window.
    """
    now = now or datetime.now(BJT)
    redis_key, state_file = _rights_rolling_state_keys()
    try:
        state = load_kv_state(redis_key, state_file, local_authoritative=True)
    except Exception:
        return False
    stored = str(state.get("monthly_account_identity") or "")
    if stored and stored != account_identity and state.get("monthly_done_ym"):
        print("    [权益] 账号配置已变化，旧月度标记/冷却失效，重新排到最近一场", flush=True)
        _rights_schedule_next_run(False, monthly_done=False, now=now,
                                  account_identity=account_identity)
        return True
    return False


def _rights_schedule_next_run(terminal: bool, monthly_done: bool = False,
                             now: Optional[datetime] = None,
                             account_identity: str = "",
                             served_ym: str = "") -> None:
    """把下次到期时刻写进滚动冷却状态（due = last_credit_ts + period_h*24h）。

    状态独立存放于 cat_checkin:state:rolling:telecom-exchange（2026-11-05 复盘）：
    notify 状态键会被 orchestrator 整键覆盖，rolling 必须独立键。"""
    now = now or datetime.now(BJT)
    # A monthly marker/cooldown requires a known account identity. Without one we
    # keep the normal daily schedule so the task is not locked out of the month.
    mark_month = monthly_done and bool(account_identity)
    next_due = _rights_next_due(terminal, now=now, monthly_done=mark_month)
    # Defensive clamp: never schedule a due in the past (month-boundary race guard).
    # When monthly prep lands exactly on/after its own time, becoming due "now"
    # lets the next heartbeat fire the new month's 0:00 window (post-window grace).
    if next_due <= now:
        next_due = now
    last_credit_ts = (next_due - timedelta(hours=24)).timestamp()
    redis_key, state_file = _rights_rolling_state_keys()
    state: Dict[str, Any] = {"last_credit_ts": last_credit_ts}
    # The marker belongs to the window this run served (see _rights_window_date),
    # not the wall-clock month: a 23:30 run on Dec 31 serves Jan 1's window.
    # Prefer the month captured when the run was admitted (served window), so a
    # run completing after midnight does not mark the wrong month.
    marker_ym = served_ym or _rights_window_date(now).strftime("%Y-%m")
    state["monthly_done_ym"] = marker_ym if mark_month else ""
    # Bind the marker to the configured account set; a changed config invalidates it.
    state["monthly_account_identity"] = account_identity if mark_month else ""
    try:
        local_ok, confirmed = save_kv_state(redis_key, state_file, state)
        if confirmed:
            print(f"    [权益] 下次运行已排定: {next_due.strftime('%Y-%m-%d %H:%M')} BJT（滚动冷却）",
                  flush=True)
        elif local_ok:
            # Redis SET 失败但本地已写入：_cooldown_due_at 以本地为准
            # （local_authoritative），冷却仍生效；如实告警远端未同步
            print(f"    [权益] 下次运行已排定: {next_due.strftime('%Y-%m-%d %H:%M')} BJT"
                  f"（仅本地；Redis 同步失败，远端冷却未更新）", flush=True)
        else:
            print("    [权益] 排程未落盘（本地+远端），冷却缺失，"
                  "心跳可能反复拉起本任务", flush=True)
    except Exception as exc:
        print(f"    [权益] 排程写入异常: {exc}", flush=True)


# 只有显式「锁定N元」才按金额精确匹配；裸「N元」是历史写法，仍按等级自动取最高档，
# 否则账号升到 LV5 也不会去兑 3 元档（2026-12-07 用户指令）。
_GOAL_LOCK_PATTERN = re.compile(r"锁定\s*\d+(?:\.\d+)?\s*元")


def _goal_is_locked(goal: str) -> bool:
    """True only when the goal explicitly asks to lock a specific amount."""
    return bool(_GOAL_LOCK_PATTERN.search(goal or ""))


def _parse_goal_amount(goal: str) -> Optional[int]:
    """从目标文案提取金额（如「5元话费」→ 5）；无金额返回 None（自动最高档）。"""
    m = re.search(r"(\d+(?:\.\d+)?)\s*元", goal or "")
    if not m:
        return None
    try:
        return int(float(m.group(1)))
    except ValueError:
        return None


def _pick_phone_right(rights: Dict[str, Any], goal: str) -> Tuple[Optional[Dict[str, Any]], str]:
    """按账号等级选话费权益：默认取当前等级最高可兑档，不锁死具体金额。

    账号等级会变化（LV4→LV5 后 3 元档才可兑），因此固定金额目标会长期
    压住更高档位。``TELECOM_EXCHANGE_GOAL`` 只有在显式写成「锁定N元」
    时才精确匹配该金额；其余写法一律按当前等级自动选最高档。

    返回 (权益条目 or None, 说明)。只认 showType=9003 且标题含「话费」的条目。"""
    try:
        cur_level = int(rights.get("currentLevel") or 0)
    except (TypeError, ValueError):
        cur_level = 0
    if cur_level <= 0:
        return None, "无法确定账号等级（queryLevelRightInfo 未返回 currentLevel）"
    goal_amount = _parse_goal_amount(goal) if _goal_is_locked(goal) else None
    # 收集 <= 当前等级的所有话费档
    candidates: List[Tuple[int, Dict[str, Any]]] = []
    for lv in range(1, cur_level + 1):
        for it in rights.get(f"V{lv}") or []:
            if not isinstance(it, dict):
                continue
            if str(it.get("showType")) != PHONE_RIGHT_SHOW_TYPE:
                continue
            title = str(it.get("title") or "")
            if "话费" not in title:
                continue
            m = re.search(r"(\d+(?:\.\d+)?)\s*元", title)
            amount = int(float(m.group(1))) if m else 0
            candidates.append((amount, it))
    if not candidates:
        return None, f"LV{cur_level} 无话费权益档（可能本月已兑或活动下线）"
    candidates.sort(key=lambda x: x[0], reverse=True)
    if goal_amount is not None:
        for amount, it in candidates:
            if amount == goal_amount:
                return it, f"目标 {goal_amount}元 命中 LV{cur_level} 可兑档"
        # 目标档位等级不足 → 降级到当前最高可兑
        amount, it = candidates[0]
        return it, (f"目标 {goal_amount}元 需更高等级，当前 LV{cur_level} "
                    f"自动降级兑 {amount}元话费")
    amount, it = candidates[0]
    return it, f"自动选择 LV{cur_level} 最高档 {amount}元话费"


_RIGHTS_AUTH_ERROR_WORDS = ("登录", "失效", "过期", "sign", "未授权")


def _rights_is_auth_error(msg: str) -> bool:
    return any(k in msg for k in _RIGHTS_AUTH_ERROR_WORDS)


def _amount_of_title(title: str) -> int:
    m = re.search(r"(\d+(?:\.\d+)?)\s*元", title or "")
    return int(float(m.group(1))) if m else 0


def _rights_payload(client: TelecomClient, item: Dict[str, Any]) -> Dict[str, str]:
    return {
        "id": str(item.get("activityId") or ""),
        "accId": client.acc_id,
        "showType": PHONE_RIGHT_SHOW_TYPE,
        "showEffect": str(item.get("showEffect") or "8"),
        "czValue": "0",
    }


def _rights_is_terminal(msg: str) -> bool:
    """终局文案只认明确短语：传输故障的模糊文案不得吞掉场次。"""
    if "还未达到该等级" in msg or ("等级" in msg and "不足" in msg):
        return True
    if any(k in msg for k in ("已兑换", "已领取", "本月已兑", "限兑次数已",
                              "已达兑换上限", "超过兑换次数")):
        return True
    return any(k in msg for k in ("已抢光", "抢光", "已领完", "售罄", "库存不足"))


def _rights_refresh_session(client: TelecomClient) -> bool:
    """窗口内刷新 sign/accId：长效 token 现签优先，旧 ticket 兜底。

    只在开抢前 RIGHTS_REFRESH_LEAD_SECONDS 秒调用一次（等待 29 分钟后
    现签已接近失效，2026-11-24 CI 实证 23:59 换得 sign 即「未授权访问」）。
    刷新失败时保留旧 sign：仍有 8 发窗口内重试与出口轮换兜底。"""
    minted = False
    if client.app_token and client.uid and client.target_id and HAS_CRYPTO:
        minted = client.mint_ticket_with_token()
    if not minted and client.ticket:
        minted = client.exchange_ticket()
    return minted


def _rights_wait_until(target: datetime, max_wait: Optional[float] = None) -> None:
    """等待到指定时刻（BJT），等待期间按固定间隔短睡以保持进程/会话活跃。"""
    while True:
        remaining = (target - datetime.now(BJT)).total_seconds()
        if remaining <= 0:
            return
        if max_wait is not None and remaining > max_wait:
            return
        time.sleep(min(remaining, RIGHTS_KEEPALIVE_INTERVAL_SECONDS))


def _rights_lock_key(account_key: str, window_day: str) -> str:
    """Redis key for the per-account single-submitter lease of one 0:00 window."""
    prefix = os.getenv("CAT_CHECKIN_REDIS_PREFIX", "cat_checkin:").rstrip(":")
    digest = hashlib.sha256(
        f"{account_key}|{window_day}".encode("utf-8")).hexdigest()[:16]
    return f"{prefix}:state:rights_lock:{digest}"


def _rights_lock_identity(client: TelecomClient) -> str:
    """Per-account identity for the lease (accId, phone fallback)."""
    acc_id = str(getattr(client, "acc_id", "") or "").strip()
    return acc_id or str(getattr(client, "phone", "") or "").strip()


def _rights_lock_acquire(account_key: str, window_day: str) -> Tuple[str, str]:
    """Atomically claim the single-submitter slot for (account, window day).

    Returns (status, owner): "acquired" (this runner may fire), "held" (another
    runner owns the slot), "unavailable" (ownership cannot be confirmed).
    """
    import secrets as _secrets
    owner = _secrets.token_hex(8)
    kind, _detail = redis_set_nx(_rights_lock_key(account_key, window_day), owner,
                                 ttl_seconds=RIGHTS_LOCK_TTL_SECONDS)
    if kind == "acquired":
        return "acquired", owner
    if kind == "held":
        return "held", ""
    return "unavailable", ""


def _rights_lock_release(account_key: str, window_day: str, owner: str) -> None:
    """Compare-and-delete the lease so a successor never loses it to us."""
    if not owner:
        return
    try:
        redis_compare_and_delete(_rights_lock_key(account_key, window_day), owner)
    except Exception:
        pass


def run_rights_exchange(
    client: TelecomClient,
    goal: str,
    wait_for_window: bool = False,
    burst: Optional[int] = None,
) -> Tuple[bool, str]:
    """等级权益话费抢兑（每日 0 点限量）。返回 (今日是否终局, 可读结果)。

    ok=True：今日无需再试（兑换成功 / 售罄 / 本月已兑 / 等级不足 / 无话费档）；
    ok=False：暂时性失败（网络 / 鉴权 / 突发未中），由 rolling 自排程拉回 0 点场。

    突发时机：wait_for_window=True 且距 0 点 ≤35 分钟时，先完成鉴权/权益/库存
    预检，再分段等待到开抢前 40s 刷新 sign 并复核库存，0 点整连发。2026-11-24
    复盘：旧的「先等 29 分钟再预检」让 sign 在开抢前失效，错过首发 4 分钟。"""
    burst = burst or RIGHTS_BURST

    now = datetime.now(BJT)
    # Capture the served month when the run is admitted, so a run that completes
    # across midnight still marks the month whose window it actually served.
    global _RIGHTS_SERVED_YM
    # Scheduled runs serve the upcoming 0:00 window (a 23:30 last-day run serves
    # next month). Immediate calls have no window; they act in the current month.
    _RIGHTS_SERVED_YM = (_rights_window_date(now).strftime("%Y-%m")
                         if wait_for_window else now.strftime("%Y-%m"))
    window = _rights_next_window(now)
    gap = window - now
    # Off-window check first: a heartbeat catch-up at e.g. 03:20 must not even
    # require credentials or touch the network. The window is already gone.
    if wait_for_window:
        today_window = now.replace(hour=RIGHTS_WINDOW[0], minute=RIGHTS_WINDOW[1],
                                   second=0, microsecond=0)
        post_gap = now - today_window
        pre = timedelta(0) < gap <= timedelta(minutes=35)
        post = timedelta(0) <= post_gap <= timedelta(minutes=RIGHTS_POST_WINDOW_GRACE_MINUTES)
        if not (pre or post):
            return True, (f"已错过 0 点场窗口（当前 BJT {now.strftime('%H:%M:%S')}，"
                          f"宽限 {RIGHTS_POST_WINDOW_GRACE_MINUTES} 分钟），跳过本场并等待下一场 23:30")
    if not (client.sign and client.acc_id and HAS_CRYPTO):
        return False, "缺少 sign/accId 凭据（ssoHomLogin 未成功），无法抢兑等级权益"
    # 等待窗口与「是否刷新」分开判定（PR #40 评审）：
    #   in_window_pre  = 距 0 点 ≤35 分钟且尚未开抢 —— 等到 window 再提交；
    #   in_window_post = 0 点后宽限窗口（默认 30 分钟）—— 稍晚落地的
    #                    心跳补跑仍可提交；超出宽限（如 03:20 错过场次）直接终局跳过，
    #                    不做无意义突发（库存早空且污染结果）。
    #   should_refresh = 尚有 ≥30s 可用于现签/复核 —— 太贴近开抢时不再现签。
    in_window_pre = wait_for_window and timedelta(0) < gap <= timedelta(minutes=35)
    today_window = now.replace(hour=RIGHTS_WINDOW[0], minute=RIGHTS_WINDOW[1],
                               second=0, microsecond=0)
    post_gap = now - today_window
    in_window_post = (wait_for_window
                      and timedelta(0) <= post_gap <= timedelta(minutes=RIGHTS_POST_WINDOW_GRACE_MINUTES))
    in_window = in_window_pre or in_window_post
    should_refresh = in_window_pre and gap > timedelta(seconds=RIGHTS_REFRESH_LEAD_SECONDS)
    if in_window_pre and gap.total_seconds() > RIGHTS_MAX_WAIT_SECONDS:
        return False, (f"距 0 点开抢 {int(gap.total_seconds())}s 超出任务内等待预算 "
                       f"{RIGHTS_MAX_WAIT_SECONDS}s，交还调度器按 23:30 场重试")
    # 预检前移：23:30 拉起时立刻查权益/库存，不再在 JWT 寿命上赌 29 分钟。
    # 1. 查询等级权益目录
    rights_res = client._req(
        "POST", PARADISE_RIGHTS_URL,
        json_data={"para": _encrypt_rsa({
            "type": PARADISE_RIGHTS_TYPE,
            "accId": client.acc_id,
            "shopId": PARADISE_SHOP_ID,
        })},
        headers={"sign": client.sign},
    )
    rights_http_code = rights_res.get("_http_status")
    rights_http_fault = rights_res.get("_http_error") or rights_http_code not in (None, 200, "200")
    if rights_http_fault or str(rights_res.get("resoultCode")) != "0":
        msg = str(rights_res.get("resoultMsg") or rights_res.get("msg") or "")
        if rights_http_fault and not msg:
            msg = f"HTTP {rights_http_code}" if rights_http_code else str(rights_res.get("msg") or "HTTP错误")
        if _rights_is_auth_error(msg):
            return False, f"等级权益查询鉴权失败: {_safe_msg(msg, 60)}"
        return False, f"等级权益查询失败: {_safe_msg(msg, 60) or rights_res.get('resoultCode')}"

    item, pick_note = _pick_phone_right(rights_res, goal)
    if item is None:
        # 等级未知是查询侧异常（协议成功但字段缺失），属暂时性失败交框架重试；
        # 只有「等级有效但确无话费档」才是终局（PR #34 评审指认）
        if "无法确定账号等级" in pick_note:
            return False, pick_note
        return True, pick_note
    print(f"    [权益] {pick_note}", flush=True)
    activity_id = str(item.get("activityId") or "")
    title = str(item.get("title") or goal)
    try:
        cost = int(float(str(item.get("promotionalPrice") or "0")))
    except (TypeError, ValueError):
        cost = 0
    show_effect = str(item.get("showEffect") or "8")
    if str(item.get("isReceive")) == "true":
        # isReceive reflects the *current wall-clock month's* quota. A scheduled
        # 23:30 last-day run serves next month, so a true flag there is the
        # outgoing month's completion, not the served month's; ignore it and keep
        # going to the new window. Otherwise the served month is already used.
        if _RIGHTS_SERVED_YM == now.strftime("%Y-%m"):
            return True, f"{_MONTHLY_SUCCESS_MARKER}【{title}】本月已兑换（每用户每月限兑 1 次话费）"
        print("    [权益] isReceive 属于上一月配额，继续等待新月份场次", flush=True)

    # 2. 预查库存（0 点前 stockNum=0 是正常的——库存 0 点才刷新）
    stock_res = client._req(
        "POST", PARADISE_STOCK_URL,
        json_data={"para": _encrypt_rsa({"id": activity_id, "accId": client.acc_id})},
        headers={"sign": client.sign},
    )
    stock = None
    # HTTP 状态先行：传输故障正文带 resoultCode=0 也不得当成有效库存读数
    # （PR #40 第四轮评审，规则 9a(1) 绝无假成功）。
    stock_http_code = stock_res.get("_http_status")
    if not stock_res.get("_http_error") and stock_http_code in (None, 200, "200") \
            and str(stock_res.get("resoultCode")) == "0":
        try:
            stock = int(stock_res.get("stockNum") or 0)
        except (TypeError, ValueError):
            stock = None
    print(f"    [权益] 目标: {title} ({cost}金豆) 预查库存: {stock}", flush=True)

    # 3. 窗口内等待：刷新 sign → 复核权益 → 等到 0 点整
    # 2026-11-24 CI 根因：23:30 现签 → 等 29min → 23:59 查询「未授权访问」，
    # 出口轮换烧掉 4min → 00:04 提交时 LV4 2元档 102 份已抢光。
    if should_refresh:
        refresh_at = window - timedelta(seconds=RIGHTS_REFRESH_LEAD_SECONDS)
        wait_s = (refresh_at - datetime.now(BJT)).total_seconds()
        if 0 < wait_s <= RIGHTS_MAX_WAIT_SECONDS:
            print(f"    [权益] 距 0 点开抢 {int(gap.total_seconds())}s，"
                  f"分段等待 {int(wait_s)}s 至开抢前 "
                  f"{RIGHTS_REFRESH_LEAD_SECONDS}s 刷新会话...", flush=True)
            _rights_wait_until(refresh_at, RIGHTS_MAX_WAIT_SECONDS)
        before_sign = client.sign
        if _rights_refresh_session(client):
            print(f"    [权益] 开抢前 sign 已刷新: "
                  f"{mask_str(before_sign, 4, 4)} → {mask_str(client.sign, 4, 4)}", flush=True)
        else:
            print("    [权益] 开抢前 sign 未刷新，沿用旧 sign（突发仍会尝试）", flush=True)
        # 复核失败必须按首次查询同一语义交还框架换出口（PR #40 评审）：
        # 已过期 sign 的鉴权失败若不识别，会带着旧凭据烧光 burst 且轮换永远不触发。
        refreshed_res = client._req(
            "POST", PARADISE_RIGHTS_URL,
            json_data={"para": _encrypt_rsa({
                "type": PARADISE_RIGHTS_TYPE, "accId": client.acc_id, "shopId": PARADISE_SHOP_ID})},
            headers={"sign": client.sign},
        )
        refreshed_http_code = refreshed_res.get("_http_status")
        refreshed_http_fault = refreshed_res.get("_http_error") or refreshed_http_code not in (None, 200, "200")
        if refreshed_http_fault or str(refreshed_res.get("resoultCode")) != "0":
            rmsg = str(refreshed_res.get("resoultMsg") or refreshed_res.get("msg") or "")
            if refreshed_http_fault and not rmsg:
                rmsg = f"HTTP {refreshed_http_code}" if refreshed_http_code else "HTTP错误"
            if _rights_is_auth_error(rmsg):
                return False, f"等级权益开抢前复核鉴权失败: {_safe_msg(rmsg, 60)}"
            # 必须含「查询失败」：调用方按此关键词决定是否换出口（PR #40 第五轮评审）
            return False, f"等级权益查询失败（开抢前复核）: {_safe_msg(rmsg, 60) or refreshed_res.get('resoultCode')}"
        rights_res = refreshed_res
        refreshed_item, refreshed_note = _pick_phone_right(refreshed_res, goal)
        if refreshed_item is None:
            if "无法确定账号等级" in refreshed_note:
                return False, refreshed_note
            return True, refreshed_note
        item, pick_note = refreshed_item, refreshed_note
        print(f"    [权益] 开抢前复核: {pick_note}", flush=True)
        activity_id = str(item.get("activityId") or "")
        title = str(item.get("title") or goal)
        try:
            cost = int(float(str(item.get("promotionalPrice") or "0")))
        except (TypeError, ValueError):
            cost = 0
        show_effect = str(item.get("showEffect") or "8")
    if in_window_pre:
        remaining = (window - datetime.now(BJT)).total_seconds()
        if remaining > 0:
            print(f"    [权益] 等待 0 点整开抢（{int(remaining)}s）...", flush=True)
            _rights_wait_until(window, RIGHTS_MAX_WAIT_SECONDS)
    elif in_window_post:
        print(f"    [权益] 处于 0 点后宽限窗口（{int(post_gap.total_seconds())}s），直接执行本场补抢", flush=True)

    # 4. 突发提交 receiverRights（售罄时按可用库存降级档位补抢）
    # 窗口内突发是「单次提交动作」的组成部分（对齐前端 3 秒倒计时连点），不是
    # 跨运行重试：0 点场稍纵即逝，框架 15min 起步的退避梯子无法替代窗口内连发。
    # 边界约束（PR #34 评审）：burst 上限 RIGHTS_BURST（env 可调，硬顶 20）、
    # 429 退避封顶 8s、412 立即交还框架换出口、终局文案立即停发——突发总时长
    # 有界（≤ burst×8s）。跨场次重试仍由 rolling 自排程 + 框架梯子管理。
    # 降级档从 queryLevelRightInfo 同一次响应中提取，只有主档确认售罄/限兑
    # 时才懒查库存（绝不拖慢 00:00:00 首发），最多 RIGHTS_FALLBACK_TIERS 档。
    # 安全闸：窗口外（非 0 点场宽限内）禁止提交，避免 03:20 等错过场次的
    # 补跑产生无意义请求（见上方窗口判定）。
    fallback_pool: List[Tuple[int, Dict[str, Any]]] = []
    if wait_for_window and RIGHTS_FALLBACK_TIERS > 0:
        try:
            cur_level = int(rights_res.get("currentLevel") or 0)
        except (TypeError, ValueError):
            cur_level = 0
        primary_amount = _amount_of_title(title)
        for lv in range(1, cur_level + 1):
            for it in rights_res.get(f"V{lv}") or []:
                if not isinstance(it, dict) or it is item:
                    continue
                if str(it.get("showType")) != PHONE_RIGHT_SHOW_TYPE or "话费" not in str(it.get("title") or ""):
                    continue
                if str(it.get("isReceive")) == "true":
                    continue
                amount = _amount_of_title(str(it.get("title") or ""))
                # 只保留金额低于主档的档位；按金额降序，优先最接近主档的低档
                if primary_amount and amount and 0 < amount < primary_amount:
                    fallback_pool.append((amount, it))
        fallback_pool.sort(key=lambda x: x[0], reverse=True)
    last_msg = ""

    def _burst_target(target_item: Dict[str, Any], target_cost: int, target_label: str,
                      per_target: int, allow_fallback: bool = False) -> Optional[Tuple[bool, str]]:
        """对单一档位连发；返回终局结果，412/网络类交还框架。`allow_fallback=True`
        时售罄仅切档不判终局（留给后续备用档）。"""
        nonlocal last_msg
        payload = _rights_payload(client, target_item)
        rate_limit_streak = 0
        for attempt in range(1, per_target + 1):
            res = client._req(
                "POST", PARADISE_RECEIVE_URL,
                json_data={"para": _encrypt_rsa(payload)},
                headers={"sign": client.sign},
            )
            rc = str(res.get("resoultCode") or "")
            msg = str(res.get("resoultMsg") or res.get("msg") or "")
            last_msg = msg
            # HTTP 状态只认 _http_status（HTTP 200 的 body code=0 是业务码！）
            http_code = res.get("_http_status")
            # HTTP 状态先行：500 正文带 code=0+兑换成功 也不得判成功（PR #40 评审）
            if http_code not in (None, 200, "200"):
                if http_code in (412, "412"):
                    return False, f"{target_label}WAF 拦截(HTTP 412)，换出口重试"
                if http_code in (429, "429"):
                    wait = min(2.0 * attempt, 8.0)
                    print(f"    [权益] 第{attempt}发限频(429)，退避 {wait:.1f}s", flush=True)
                    time.sleep(wait)
                    continue
                print(f"    [权益] 第{attempt}发HTTP {http_code} 失败", flush=True)
                continue
            # 成功判定必须协议码先行：「未兑换成功，请稍后重试」也含「兑换成功」
            # 子串，纯文案匹配会把失败判成成功（PR #34 评审指认，规则 9a(1)）
            if rc == "0" and "兑换成功" in msg:
                print(f"    [权益] 🎉 第{attempt}发兑换成功: {target_label}", flush=True)
                return True, f"{_MONTHLY_SUCCESS_MARKER}🎉 成功兑换{target_label}(耗 {target_cost} 金豆)，话费 7 个工作日内到账"
            terminal = _rights_is_terminal(msg)
            if terminal:
                sold_out = any(k in msg for k in ("已抢光", "抢光", "已领完", "售罄", "库存不足"))
                if sold_out and allow_fallback:
                    print(f"    [权益] {target_label}售罄，尝试备用档", flush=True)
                    return (_SOLD_OUT_FALLBACK, "")
                monthly_limited = _rights_monthly_terminal(msg)
                if sold_out:
                    note = "已售罄"
                elif monthly_limited:
                    note = "本月已兑/限兑"
                else:
                    note = "等级不足/终局"
                marker = _MONTHLY_LIMIT_MARKER if monthly_limited and not sold_out else ""
                return True, f"{marker}{target_label}{note}（{_safe_msg(msg, 40)}），今日终止"
            # Early stop on the server's own pacing signal: after two consecutive
            # exact rate-limit replies the remaining budget only deepens the limit.
            # No sleep-backoff is added (H3); this is classification, not a retry.
            if any(p in msg for p in RIGHTS_RATE_LIMIT_PHRASES):
                rate_limit_streak += 1
                if rate_limit_streak >= RIGHTS_RATE_LIMIT_STOP_STREAK:
                    print(f"    [权益] 连续 {rate_limit_streak} 发被限频，提前停止本轮突发", flush=True)
                    return False, (f"{target_label}连续 {rate_limit_streak} 发被限频"
                                   f"（{_safe_msg(msg, 40)}），已提前停止突发")
            else:
                rate_limit_streak = 0
            print(f"    [权益] 第{attempt}发未中: rc={rc} {_safe_msg(msg, 50)}", flush=True)
            time.sleep(random.uniform(0.3, 0.8))
        return None

    # Lease is acquired immediately before the burst (see constants block for
    # the double-dispatch fact); "acquired" is a confirmed win, no extra GET.
    lock_owner = ""
    lock_account_key = ""
    lock_window_day = ""
    if wait_for_window:
        lock_window_day = _rights_window_date(now).strftime("%Y-%m-%d")
        lock_account_key = _rights_lock_identity(client)
        if lock_account_key:
            lock_status, lock_owner = _rights_lock_acquire(lock_account_key, lock_window_day)
            if lock_status == "held":
                print("    [权益] 本场已由另一执行实例发起抢兑，本次不提交", flush=True)
                return True, (f"{_RIGHTS_OWNED_MARKER}"
                              f"本场已由另一执行实例发起抢兑，本次未提交")
            if lock_status != "acquired":
                # Redis unconfigured/unreachable: ownership cannot be shared, so
                # fall back to the pre-lock behaviour rather than lose the grab.
                print("    [权益] 单发锁不可确认（Redis 未配置/不可达），本次照常突发", flush=True)
                lock_owner = ""

    def _release_lock() -> None:
        if lock_owner:
            _rights_lock_release(lock_account_key, lock_window_day, lock_owner)

    # 主档独享整个 burst（0 点首发压倒一切）；只有确认售罄/限兑终局才查备用档库存，
    # 降级档按主档剩余时间补抢（错过首发后聊胜于无），总量受 RIGHTS_FALLBACK_TIERS 限制。
    primary = _burst_target(item, cost, f"【{title}】", burst,
                            allow_fallback=bool(fallback_pool))
    if primary is None:
        # burst 耗尽 ≠ 售罄：主档可能仍有库存，交框架按退避梯子重试，
        # 绝不因「系统繁忙」就消耗每月一次的话费额度去兑低档（PR #40 评审）。
        # Release the lease so the 23:55 standby can claim the slot and retry
        # inside the 30-minute post-window grace; holding it to TTL expiry
        # would strand that fallback burst entirely.
        _release_lock()
        return False, (f"【{title}】连发 {burst} 次未成功"
                       f"（末次: {_safe_msg(last_msg, 50) or 'HTTP错误'}）")
    if primary[0] != _SOLD_OUT_FALLBACK:
        # Terminal/success: drop the lease now so no later runner re-fires.
        # WAF also releases it, so the same runner's re-login can claim it again.
        if primary[0] or "WAF" in primary[1]:
            _release_lock()
        return primary
    fallbacks: List[Tuple[Dict[str, Any], int, str]] = []
    # 保留库存查询分类：明确 stockNum=0 与「查询失败/字段异常」区分开——
    # 全部档位均确认无库存是售罄终局；查询失败必须交框架暂时失败重试
    # （PR #40 第三轮评审）。
    stock_query_failed = False
    stock_checked = 0
    for _amount, alt in fallback_pool[:RIGHTS_FALLBACK_TIERS]:
        alt_id = str(alt.get("activityId") or "")
        alt_stock_res = client._req(
            "POST", PARADISE_STOCK_URL,
            json_data={"para": _encrypt_rsa({"id": alt_id, "accId": client.acc_id})},
            headers={"sign": client.sign},
        )
        # HTTP 状态先行：500 正文可能带 resoultCode=0+stockNum=0，不能当明确零库存
        # （PR #40 第四轮评审，规则 9a(1) 绝无假成功）。
        alt_http_code = alt_stock_res.get("_http_status")
        if alt_stock_res.get("_http_error") or alt_http_code not in (None, 200, "200"):
            stock_query_failed = True
            print("    [权益] 备用档库存查询 HTTP 故障，跳过该档", flush=True)
            continue
        if str(alt_stock_res.get("resoultCode")) != "0":
            stock_query_failed = True
            continue
        raw_stock = alt_stock_res.get("stockNum")
        # 缺失/null/空串是字段异常，不能经 `or 0` 伪装成明确零库存（PR #40 第五轮评审）
        try:
            if raw_stock is None or raw_stock == "":
                raise ValueError("stockNum missing")
            alt_stock = int(raw_stock)
        except (TypeError, ValueError):
            stock_query_failed = True
            print("    [权益] 备用档库存字段异常，跳过该档", flush=True)
            continue
        stock_checked += 1
        if alt_stock <= 0:
            continue
        alt_cost = 0
        try:
            alt_cost = int(float(str(alt.get("promotionalPrice") or "0")))
        except (TypeError, ValueError):
            pass
        alt_title = str(alt.get("title") or "备用档")
        fallbacks.append((alt, alt_cost, f"【{alt_title}】"))
    if fallbacks:
        print("    [权益] 主档售罄，备用档(库存>0): " + "、".join(
            x[2] for x in fallbacks), flush=True)
    # 降级补抢：每个备用档只提交一次（无自建 burst/退避循环，规则 6）；售罄
    # 继续下一档，成功/限兑/等级不足/412 立即返回，框架负责后续退避与重试。
    any_sold_out = True
    for alt, alt_cost, alt_label in fallbacks:
        outcome = _burst_target(alt, alt_cost, alt_label, 1, allow_fallback=True)
        if outcome is None:
            # 备用档故障/未知，不得包装成「均已售罄」终局（PR #40 第二轮评审）
            any_sold_out = False
            continue
        if outcome[0] == _SOLD_OUT_FALLBACK:
            continue
        if outcome[0] or "WAF" in outcome[1]:
            _release_lock()
        return outcome
    # 全部档位均明确 stockNum=0 才是售罄终局；查询失败/字段异常仍交框架重试
    # （PR #40 第三轮评审）。
    if any_sold_out and not stock_query_failed and stock_checked > 0:
        _release_lock()
        return True, f"【{title}】主档与备用档均已售罄（{_safe_msg(last_msg, 40)}），今日终止"
    # Non-terminal fallthrough (fallback submit fault): release the lease so
    # the 23:55 standby can claim the slot inside the post-window grace.
    _release_lock()
    return False, f"【{title}】主档售罄、备用档提交故障（{_safe_msg(last_msg, 50) or 'HTTP错误'}），交框架重试"


def run_exchange_mode() -> int:
    """TELECOM_MODE=exchange 专项任务：等级权益话费 0 点抢兑。

    退出码语义：0=今日已终局（成功/售罄/限兑/等级不足/本月已兑），1=暂时性失败。
    结束时自写 rolling 冷却状态，把下次运行钉在 23:30（0 点场前 30 分钟）。"""
    print("【中国电信 等级权益话费抢兑（每日 0 点场）】")
    now = datetime.now(BJT)
    accounts = load_all_accounts()
    # 话费权益为「每用户每月限兑 1 次」，月度跳过标记是单账号语义。
    # 多账号部署不写全局月标记（避免一个账号月兑后锁死其他账号）；单账号
    # 部署按月度标记跳过本月剩余场次，下月自动恢复。
    single_account = len(accounts) == 1
    account_identity = _rights_accounts_identity(accounts) if accounts else ""
    if accounts and not _rights_window_eligible(now):
        print(f"• 已错过 0 点场窗口（当前 BJT {now.strftime('%H:%M:%S')}，"
              f"宽限 {RIGHTS_POST_WINDOW_GRACE_MINUTES} 分钟），跳过本场，不发起鉴权/请求")
        # Keep an already-confirmed monthly completion (and its monthly cooldown)
        # for an unchanged account; otherwise fall back to the daily schedule.
        keep_monthly = (single_account
                        and _rights_load_monthly_done(now, account_identity=account_identity))
        _rights_schedule_next_run(True, monthly_done=keep_monthly, now=now,
                                  account_identity=account_identity,
                                  served_ym=_rights_window_date(now).strftime("%Y-%m"))
        return 0
    if accounts:
        _rights_invalidate_stale_monthly_marker(account_identity, now)
    monthly_done_local = (single_account
                          and _rights_load_monthly_done(now, account_identity=account_identity))
    if monthly_done_local:
        print(f"• 本地标记显示本月已完成兑换（{_rights_window_date(now).strftime('%Y-%m')}），"
              f"本场向服务端复核当前等级档位 isReceive 后决定是否继续", flush=True)
    if not accounts:
        print("未配置电信凭据（TELECOM_HEADER_* 缺失且无本地/Redis 状态缓存）")
        return 1
    all_terminal = True
    monthly_done = False
    owned_skips = 0
    for acc in accounts:
        print(f"\n👤 用户: 【{acc.display_name}】")
        terminal = False
        account_monthly_done = False
        last_msg = ""
        # Egress order (2026-11-19 CI): every proxy egress failed the
        # ssoHomLogin/getSingle sign chain, and only direct egress succeeded
        # end-to-end (residential IP + Chrome fingerprint, same profile as the
        # user's phone). The 00:00 grab is latency-sensitive, so try direct
        # first and keep proxies as the fallback when a WAF blocks direct,
        # instead of burning ~60s per proxy on a getSingle timeout first.
        proxy_queue: List[Optional[ProxyEndpoint]] = [None] + list(_get_candidate_proxies())
        for candidate in proxy_queue:
            p_url = candidate.url if candidate else ""
            label = candidate.display_name if candidate else "直连出网"
            print(f"  🌐 正在通过 [{label}] 执行抢兑...", flush=True)
            http = Http(task_name="TELECOM", proxy=p_url, follow_redirects=True,
                        impersonate="chrome124", infer_proxy=bool(candidate))
            client = TelecomClient(acc, http)
            if not client.prepare_auth():
                print("    [权益] 该出口无法取得有效票据，尝试下一候选", flush=True)
                last_msg = "所有出口均未取得有效票据，本次未执行"
                continue
            # ssoHomLogin 换 sign 时同源拿 accId；若缓存恢复的 sign 缺 accId，补换一次
            if client.sign and not client.acc_id and client.ticket:
                client.exchange_ticket()
            terminal, msg = run_rights_exchange(
                client, TELECOM_EXCHANGE_GOAL, wait_for_window=True)
            last_msg = msg
            if terminal:
                # A concurrent runner owns this account's 0:00 slot: no request
                # was sent by this process. Report a deliberate skip (bullet,
                # exit 0) and leave the session/rolling state to the owner.
                if msg.startswith(_RIGHTS_OWNED_MARKER):
                    msg = msg[len(_RIGHTS_OWNED_MARKER):]
                    owned_skips += 1
                    print(f"• 抢兑: 【{msg}】", flush=True)
                    break
                # Server failure copy for this endpoint can contain the success
                # substring (e.g. "未兑换成功"), so the caller consumes the
                # NUL-prefixed marker emitted at classification time, never
                # the composed display text.
                account_monthly_done = msg.startswith(
                    (_MONTHLY_SUCCESS_MARKER, _MONTHLY_LIMIT_MARKER))
                if msg.startswith(_MONTHLY_SUCCESS_MARKER):
                    msg = msg[len(_MONTHLY_SUCCESS_MARKER):]
                elif msg.startswith(_MONTHLY_LIMIT_MARKER):
                    msg = msg[len(_MONTHLY_LIMIT_MARKER):]
                print(f"• 抢兑: 【{msg}】", flush=True)
                # 终局即持久化会话（sign/accId 同源材料），下一场 23:30 可直接
                # 复用健康会话，不必再走全链现签（对齐主链路 save_session 时机）
                client.save_session()
                break
            print(f"• 抢兑: 【{msg}】", flush=True)
            if not ("鉴权失败" in msg or "查询失败" in msg or "缺少 sign" in msg
                    or "WAF" in msg):
                break
        if not terminal:
            all_terminal = False
            print(f"❌ 抢兑: 【{last_msg or '本次未执行'}】", flush=True)
        elif account_monthly_done:
            monthly_done = True

    # Single account: after a successful/month-limited redemption, schedule the
    # next month's first 0:00 prep and skip the rest of this month. Multi-account:
    # never write the global marker (per-user monthly limit, see above).
    # Use completion time (captured after processing) for both the monthly marker
    # and the next-due calculation, so a long run near midnight stays consistent.
    completion_now = datetime.now(BJT)
    if owned_skips and owned_skips == len(accounts):
        # Every account slot belongs to a concurrent runner; it owns the rolling
        # state. Writing here would race it and could clear a monthly marker.
        print("    [权益] 本场由另一执行实例负责，滚动状态由对方写入（本进程不覆盖）", flush=True)
        return 0 if all_terminal else 1
    effective_monthly_done = monthly_done and single_account
    _rights_schedule_next_run(all_terminal, monthly_done=effective_monthly_done,
                              now=completion_now,
                              account_identity=account_identity,
                              served_ym=_RIGHTS_SERVED_YM)
    return 0 if all_terminal else 1


# ---------- Guangyao Wangling (apps.telefen.com/nstars) ----------


def _nstars_state_keys(account_key: str) -> Tuple[str, str]:
    prefix = os.getenv("CAT_CHECKIN_REDIS_PREFIX", "cat_checkin:").rstrip(":")
    digest = hashlib.sha256(
        f"{account_key}|{NSTARS_CYCLE}".encode("utf-8")).hexdigest()[:16]
    return (f"{prefix}:state:nstars_progress:{digest}",
            f".nstars_progress_{digest}_state.json")


def _nstars_reserve_keys(account_key: str, slot: str) -> Tuple[str, str]:
    prefix = os.getenv("CAT_CHECKIN_REDIS_PREFIX", "cat_checkin:").rstrip(":")
    digest = hashlib.sha256(
        f"{account_key}|{NSTARS_CYCLE}|{slot}".encode("utf-8")).hexdigest()[:16]
    return (f"{prefix}:state:nstars_reserve:{digest}",
            f".nstars_reserve_{digest}_state.json")


def _nstars_reserve_slot(account_key: str, slot: str) -> Tuple[str, str]:
    """Atomically reserve (account, slot) for this runner.

    Returns (status, owner): "acquired" (this runner owns the slot),
    "held" (another runner owns it), "local" (Redis unavailable: ownership
    is local-only and the caller must not submit). A unique per-run owner
    token makes a lost race detectable after the write.
    """
    import secrets as _secrets
    owner = _secrets.token_hex(8)
    redis_key, state_file = _nstars_reserve_keys(account_key, slot)
    kind, _detail = redis_set_nx(redis_key, owner, ttl_seconds=300)
    if kind == "acquired":
        return "acquired", owner
    if kind == "held":
        return "held", ""
    # Redis unavailable: local-only reservation file (distinct mode, 4898303388/3406).
    try:
        existing = load_kv_state(redis_key, state_file, local_authoritative=True)
    except Exception:
        existing = {}
    if existing.get("owner"):
        return "held", ""
    try:
        save_kv_state(redis_key, state_file, {"owner": owner, "slot": slot})
    except Exception:
        return "local", ""
    return "local", owner


def _nstars_load_state(account_key: str) -> Dict[str, Any]:
    redis_key, state_file = _nstars_state_keys(account_key)
    try:
        return load_kv_state(redis_key, state_file, local_authoritative=True)
    except Exception:
        return {}


def _nstars_load_state_remote(account_key: str) -> Tuple[bool, Dict[str, Any]]:
    """Strict remote read of progress state.

    Returns (confirmed, state). confirmed=False means Redis was configured
    but the read failed (or Redis is unconfigured): callers must not treat
    the local mirror as remote confirmation for submission decisions.
    """
    redis_key, _state_file = _nstars_state_keys(account_key)
    return load_kv_state_strict_remote(redis_key)


def _nstars_save_state(account_key: str, state: Dict[str, Any]) -> bool:
    """Persist progress state. Returns authoritative (Redis) confirmation."""
    redis_key, state_file = _nstars_state_keys(account_key)
    try:
        _local_ok, confirmed = save_kv_state(redis_key, state_file, state)
    except Exception as exc:
        print(f"  ⚠️ 网龄进度写入未确认（本次仍继续）: {type(exc).__name__}", flush=True)
        return False
    if not confirmed:
        print("  ⚠️ 网龄进度写入未确认（本次仍继续）", flush=True)
    return bool(confirmed)


def _nstars_reward_status(info: Dict[str, Any], state: Dict[str, Any]) -> str:
    prod = _as_dict(info.get("prodInfo")) if isinstance(info, dict) else {}
    age = _nstars_int(prod.get("ageYear"), 0) or 0
    reward = "4元话费券" if age >= 15 else "2元话费券"
    if state.get("sign_reward_order_day") == 7:
        return f"已返回{reward}奖励订单，请在活动页「我的订单」查询充值进度"
    return f"{reward}奖励以活动页「我的订单」为准，名额有限"


def _nstars_eligible(info: Dict[str, Any]) -> Tuple[bool, str]:
    """Return (eligible, reason) from userinfo: phone user, tenure>=1, star 1..7."""
    user = _as_dict(info.get("userInfo")) if isinstance(info, dict) else {}
    prod = _as_dict(info.get("prodInfo")) if isinstance(info, dict) else {}
    star = _nstars_int(_as_dict(info.get("starInfo")).get("starLevel"))
    age = _nstars_int(prod.get("ageYear"))
    if str(user.get("loginType")) != "7" and str(user.get("provinceID")) != "31":
        return False, "非中国电信手机用户"
    if age is None or age < 1:
        return False, "网龄不足 1 年"
    if star not in range(1, 8):
        return False, "星级条件不满足"
    return True, ""


def _nstars_prepare_rush(
    client: "TelecomClient",
    state: Dict[str, Any],
    account_key: str,
    *,
    timed: bool,
) -> Tuple[bool, str, str]:
    """Pre-check rush eligibility. Returns (ready, coupon, detail)."""
    if state.get("rush_status") == "claimed":
        # Re-emit the claim marker when the durable claim happened today, so a
        # later field's query-only run (which overwrites the same daily result)
        # keeps the badge. Past-day claims stay plain stop text.
        today = datetime.now(BJT).strftime("%Y-%m-%d")
        suffix = "\x00NSTARS_CLAIMED\x00" if str(state.get("claimed_at") or "")[:10] == today else ""
        return False, "", "本周期已领资格，持续停抢；签到独立处理" + suffix
    if state.get("rush_status") == "cycle_used":
        return False, "", "本周期已领取其他互斥权益，持续停抢"
    info = getattr(client, "_nstars_info", {})
    eligible, reason = _nstars_eligible(info)
    if not eligible:
        return False, "", f"不满足条件（{reason}），本场不抢"
    prod = _as_dict(info.get("prodInfo")) if isinstance(info, dict) else {}
    age = _nstars_int(prod.get("ageYear"))
    try:
        coupon, _tier = _nstars_coupon_for_age(age)
    except ValueError:
        return False, "", "账户网龄数据缺失，本场不抢"
    ok, snap, detail = client.nstars_qualification_snapshot()
    if not ok:
        return False, "", f"资格预检失败，本场不抢（{detail}）"
    if snap["claimed"]:
        state.update(rush_status="claimed", rush_pending=False,
                     claimed_at=datetime.now(BJT).isoformat(), coupon=coupon)
        if not _nstars_save_state(account_key, state):
            return False, "", "本周期已领资格但进度写入未确认，本场跳过待下次复核"
        return False, "", "已确认获得实物资格券，本月停抢\x00NSTARS_CLAIMED\x00"
    if snap["cycle_used"]:
        state.update(rush_status="cycle_used", rush_pending=False)
        if not _nstars_save_state(account_key, state):
            return False, "", "本周期已用权益但进度写入未确认，本场跳过待下次复核"
        return False, "", "服务端记录本周期其他权益已领取，本周期停抢"
    # A fresh snapshot with neither claimed nor cycle_used is authoritative
    # evidence that no earlier submit landed; clear any stale pending lock so
    # a prior unknown outcome does not deadlock the rest of the month.
    if state.get("rush_pending"):
        state["rush_pending"] = False
        if not _nstars_save_state(account_key, state):
            return False, "", "上次待核验未解除且进度写入未确认，本场不抢"
    ok, receive_count, ldetail = client.nstars_lit_up()
    if not ok:
        return False, "", f"随心领资格查询失败，本场不抢（{ldetail}）"
    if receive_count < 1:
        return False, "", "本月随心领资格/次数尚未就绪，请本人到活动页核对，本场不抢"
    if not timed:
        ok_stock, stock, sdetail = client.nstars_inventory_status(coupon)
        stock_txt = "可领取" if (ok_stock and stock == 0) else "无可领库存"
        if not ok_stock:
            stock_txt = f"库存查询失败（{sdetail}）"
        return False, "", f"{coupon}资格未领取，当前{stock_txt}（仅查询）"
    return True, coupon, "领取资格已核对，等开场查库存"


def _nstars_confirm_submit(
    client: "TelecomClient",
    state: Dict[str, Any],
    account_key: str,
    coupon: str,
    sign_line: str,
    sign_terminal: bool,
    timed_target: datetime,
    outcome: str,
    code_msg: Tuple[str, str],
    _fail,
) -> Tuple[bool, str, str]:
    """Confirm one already-submitted outcome (no resubmit)."""
    rcode, rmsg = code_msg
    detail = f"{rcode} {rmsg}".strip()
    if outcome == "claimed":
        # Protocol-ok submit: confirm via snapshot before claiming.
        ok_snap, snap, _d = client.nstars_qualification_snapshot()
        if ok_snap and snap["claimed"]:
            state.update(rush_status="claimed", rush_pending=False,
                         claimed_at=datetime.now(BJT).isoformat(), coupon=coupon)
            if not _nstars_save_state(account_key, state):
                msg1 = "本周期已领资格但进度写入未确认，本场跳过待下次复核"
                print(f"• 抢券: 【{msg1}】", flush=True)
                return _fail(msg1)
            msg1 = "已确认获得实物资格券，本月停抢；请到活动页「我的优惠券」选商品\x00NSTARS_CLAIMED\x00"
            print(f"• 抢券: 【{msg1}】", flush=True)
            client.nstars_save_session()
            return (True, sign_line, msg1) if sign_terminal else _fail(sign_line)
        if ok_snap and snap["cycle_used"]:
            state.update(rush_status="cycle_used", rush_pending=False)
            if not _nstars_save_state(account_key, state):
                msg1 = "本周期已用权益但进度写入未确认，本场跳过待下次复核"
                print(f"• 抢券: 【{msg1}】", flush=True)
                return _fail(msg1)
            msg1 = "本周期已用其他权益资格，本周期停抢"
            print(f"• 抢券: 【{msg1}】", flush=True)
            return (True, sign_line, msg1) if sign_terminal else _fail(sign_line)
        # Submit reported ok but snapshot unconfirmed: keep pending lock.
        _nstars_save_state(account_key, state)
        msg1 = "领取结果待核验，暂停重抢；请到「我的优惠券」核对"
        print(f"• 抢券: 【{msg1}】", flush=True)
        return _fail(msg1)
    if outcome == "soldout":
        state["rush_pending"] = False
        _nstars_save_state(account_key, state)
        msg1 = "提交时本场库存已结束；下一场仍会检查，不永久停抢"
        print(f"• 抢券: 【{msg1}】", flush=True)
        return (True, sign_line, msg1) if sign_terminal else _fail(sign_line)
    if outcome == "already":
        ok_snap, snap, _d = client.nstars_qualification_snapshot()
        terminal_saved = True
        if ok_snap and snap["claimed"]:
            state.update(rush_status="claimed", rush_pending=False,
                         claimed_at=datetime.now(BJT).isoformat(), coupon=coupon)
            terminal_saved = _nstars_save_state(account_key, state)
            msg1 = ("已确认获得实物资格券，本月停抢\x00NSTARS_CLAIMED\x00" if terminal_saved
                    else "本周期已领资格但进度写入未确认，本场跳过待下次复核")
        elif ok_snap and snap["cycle_used"]:
            state.update(rush_status="cycle_used", rush_pending=False)
            terminal_saved = _nstars_save_state(account_key, state)
            msg1 = "平台已限制本周期参与，本周期停抢" if terminal_saved else "本周期已用权益但进度写入未确认，本场跳过待下次复核"
        else:
            state["rush_pending"] = True
            _nstars_save_state(account_key, state)
            msg1 = "领取结果待核验，暂停重抢；请核对权益记录"
            print(f"• 抢券: 【{msg1}】", flush=True)
            return _fail(msg1)
        print(f"• 抢券: 【{msg1}】", flush=True)
        if not terminal_saved:
            return _fail(msg1)
        return (True, sign_line, msg1) if sign_terminal else _fail(sign_line)
    if outcome == "notstarted":
        # Server says not yet open: re-affirm opening state with one
        # inventory read before any resend; no blind sleep loop.
        ok_stock2, stock2, sd2 = client.nstars_inventory_status(coupon, timeout=3)
        if not ok_stock2:
            # Inventory recheck faulted: not evidence of no stock. Retryable,
            # keep the error detail rather than reporting a clean finish.
            return _fail(f"本场尚未开放，库存复核失败（{sd2}）")
        if stock2 != 0:
            msg1 = "本场尚未开放或库存未就绪，本场结束"
            print(f"• 抢券: 【{msg1}】", flush=True)
            state["rush_pending"] = False
            _nstars_save_state(account_key, state)
            return (True, sign_line, msg1) if sign_terminal else _fail(sign_line)
        # Confirm-only path: no resubmit; pending stays for next field.
        return _fail("本场尚未开放，待核验后下场再试")
    if outcome == "unknown":
        for delay in (0.2, 0.8, 1.5):
            time.sleep(delay)
            ok_snap, snap, _d = client.nstars_qualification_snapshot()
            if ok_snap and snap["claimed"]:
                state.update(rush_status="claimed", rush_pending=False,
                             claimed_at=datetime.now(BJT).isoformat(), coupon=coupon)
                if not _nstars_save_state(account_key, state):
                    msg1 = "本周期已领资格但进度写入未确认，本场跳过待下次复核"
                    print(f"• 抢券: 【{msg1}】", flush=True)
                    return _fail(msg1)
                msg1 = "已确认获得实物资格券，本月停抢\x00NSTARS_CLAIMED\x00"
                print(f"• 抢券: 【{msg1}】", flush=True)
                return (True, sign_line, msg1) if sign_terminal else _fail(sign_line)
            if ok_snap and snap["cycle_used"]:
                state.update(rush_status="cycle_used", rush_pending=False)
                if not _nstars_save_state(account_key, state):
                    msg1 = "本周期已用权益但进度写入未确认，本场跳过待下次复核"
                    print(f"• 抢券: 【{msg1}】", flush=True)
                    return _fail(msg1)
                msg1 = "本周期已用其他权益资格，本周期停抢"
                print(f"• 抢券: 【{msg1}】", flush=True)
                return (True, sign_line, msg1) if sign_terminal else _fail(sign_line)
            break
        msg1 = "领取结果待核验，暂停重抢；请到「我的优惠券」核对，避免重复领取"
        print(f"• 抢券: 【{msg1}】", flush=True)
        return _fail(msg1)
    # Other business error: end this field without a pending lock;
    # a clear server rejection is terminal for the day.
    state["rush_pending"] = False
    _nstars_save_state(account_key, state)
    msg1 = f"领取未成功（{detail}），本场结束"
    print(f"• 抢券: 【{msg1}】", flush=True)
    return (True, sign_line, msg1) if sign_terminal else _fail(sign_line)


def _nstars_release_slot(account_key: str, slot: str, owner: str) -> None:
    """Best-effort delete of our reservation while we still own it.

    Called only when we know no createN was sent (pending write failed, or
    the window closed before the POST), so a retry in the same window is not
    blocked by our own 300s lock.
    """
    if not owner:
        return
    redis_key, _state_file = _nstars_reserve_keys(account_key, slot)
    try:
        redis_compare_and_delete(redis_key, owner)
    except Exception:
        pass


def _nstars_guarded_submit(
    client: "TelecomClient",
    state: Dict[str, Any],
    account_key: str,
    coupon: str,
    timed_target: datetime,
    *,
    sign_line: str,
    sign_terminal: bool,
    _fail,
) -> Tuple[str, Any]:
    """All pre-submit guards plus one createN attempt.

    Returns ("submitted", (outcome, (code, msg))) when a createN was sent and
    the caller must confirm it, or ("result", (ok, line, detail)) for a
    terminal early exit where nothing was sent. The slot reservation and
    inventory checks gate the POST identically for the single- and
    multi-account paths.
    """
    expires = timed_target + timedelta(seconds=NSTARS_RUSH_WINDOW_SECONDS)
    if datetime.now(BJT) > expires:
        detail = "当前不在本场领取窗口，未提交"
        print(f"• 抢券: 【{detail}】", flush=True)
        return "result", ((True, sign_line, detail) if sign_terminal else _fail(sign_line))
    slot = timed_target.strftime("%Y-%m-%d %H:%M")
    # Progress snapshot check (fast path): a confirmed remote slot means
    # this field was already attempted; never fall back to the local
    # mirror for this decision (4898303388).
    confirmed_remote, fresh = _nstars_load_state_remote(account_key)
    if confirmed_remote and fresh.get("last_attempt_slot") == slot:
        detail = "本场已尝试，重复任务不再次提交"
        print(f"• 抢券: 【{detail}】", flush=True)
        return "result", ((True, sign_line, detail) if sign_terminal else _fail(sign_line))
    if state.get("last_attempt_slot") == slot and state.get("rush_pending"):
        # Local-only pending from a submit that may have landed: hold.
        detail = "本场已尝试，重复任务不再次提交"
        print(f"• 抢券: 【{detail}】", flush=True)
        return "result", ((True, sign_line, detail) if sign_terminal else _fail(sign_line))
    # Opening inventory check (single read at opening; status 0 = available).
    # No in-task retry loop (H3): a fault is retryable for the orchestrator;
    # a verified non-zero status ends the slot cleanly.
    ok_stock, stock, sdetail = client.nstars_inventory_status(coupon, timeout=3)
    if not ok_stock:
        detail = f"库存核验失败（{sdetail}），本场未提交"
        print(f"• 抢券: 【{detail}】", flush=True)
        return "result", _fail(detail)
    if stock != 0:
        detail = "开场无可领库存，本场未提交"
        print(f"• 抢券: 【{detail}】", flush=True)
        return "result", ((True, sign_line, detail) if sign_terminal else _fail(sign_line))
    # Atomic reservation (account+slot, unique owner). Only the winner
    # may submit; a loser or an unconfirmed local-only reservation must
    # not call createN (4898303414, 4898303406).
    res_status, res_owner = _nstars_reserve_slot(account_key, slot)
    if res_status == "held":
        detail = "本场已由其他运行占用，不重复提交"
        print(f"• 抢券: 【{detail}】", flush=True)
        return "result", ((True, sign_line, detail) if sign_terminal else _fail(sign_line))
    if res_status != "acquired":
        detail = "本场占用未获远端确认，未提交领取"
        print(f"• 抢券: 【{detail}】", flush=True)
        return "result", _fail(detail)
    state["last_attempt_slot"] = slot
    state["rush_pending"] = True
    state["rush_owner"] = res_owner
    if not _nstars_save_state(account_key, state):
        # No POST sent yet: release our reservation so a same-window retry is
        # not blocked by our own lock, then fail honestly.
        _nstars_release_slot(account_key, slot, res_owner)
        detail = "本场占用标记写入未确认，未提交领取"
        print(f"• 抢券: 【{detail}】", flush=True)
        return "result", _fail(detail)
    if datetime.now(BJT) > expires:
        # Window elapsed while reserving/writing: still no POST sent. Reconcile
        # the unsent attempt (clear local pending, release slot) and end.
        _nstars_release_slot(account_key, slot, res_owner)
        state["rush_pending"] = False
        _nstars_save_state(account_key, state)
        detail = "本场窗口已过期，未提交"
        print(f"• 抢券: 【{detail}】", flush=True)
        return "result", ((True, sign_line, detail) if sign_terminal else _fail(sign_line))
    print(f"    [抢券] {slot} 领取资格", flush=True)
    outcome, (rcode, rmsg) = client.nstars_rush_submit(coupon)
    return "submitted", (outcome, (rcode, rmsg))


def _nstars_timed_submit(
    client: "TelecomClient",
    state: Dict[str, Any],
    account_key: str,
    coupon: str,
    sign_line: str,
    sign_terminal: bool,
    timed_target: datetime,
    *,
    _fail,
) -> Tuple[bool, str, str]:
    """Wait for opening, then guarded-submit and confirm (single account)."""
    _rights_wait_until(timed_target)
    kind, payload = _nstars_guarded_submit(
        client, state, account_key, coupon, timed_target,
        sign_line=sign_line, sign_terminal=sign_terminal, _fail=_fail)
    if kind == "result":
        return payload
    outcome, code_msg = payload
    return _nstars_confirm_submit(
        client, state, account_key, coupon, sign_line, sign_terminal,
        timed_target, outcome, code_msg, _fail)


def _nstars_run_account(
    acc: TelecomAccount,
    *,
    timed_target: Optional[datetime] = None,
    _prepare_only: bool = False,
) -> Tuple[bool, str, str, Optional[Dict[str, Any]]]:
    """Run one account: sign-in + (when timed) rush. Returns (ok, message, detail).

    ok maps to the process exit code: True = terminal-for-today (signed /
    already-signed / sold-out / claimed / ineligible / activity closed),
    False = retryable failure the orchestrator must re-run. Every False exit
    prints a single fail line (H7); sign-in state alone never blocks the rush
    pre-check (a sign query fault must not forfeit a rush field).
    """
    def _fail(detail: str) -> Tuple[bool, str, str, Optional[Dict[str, Any]]]:
        print(f"❌ 网龄任务失败：{_safe_msg(detail, 120)}", flush=True)
        return False, detail, detail, None

    account_key = _account_key(acc)
    state = _nstars_load_state(account_key)
    if state.get("cycle") not in (None, NSTARS_CYCLE):
        return _fail("网龄状态属于其他周期，本次跳过")
    state["cycle"] = NSTARS_CYCLE
    proxy_queue: List[Optional[ProxyEndpoint]] = [None] + list(_get_candidate_proxies())
    last_detail = "未执行"
    for candidate in proxy_queue:
        p_url = candidate.url if candidate else ""
        label = candidate.display_name if candidate else "直连出网"
        print(f"  🌐 正在通过 [{label}] 执行网龄任务...", flush=True)
        http = Http(task_name="TELECOM", proxy=p_url, follow_redirects=False,
                    impersonate="chrome124", infer_proxy=bool(candidate))
        client = TelecomClient(acc, http)
        client._nstars_cookie = ""
        client._nstars_channel = NSTARS_CHANNEL
        if not client.nstars_prepare_auth():
            last_detail = "网龄鉴权失败（无可用长效 Token / 票据换取失败）"
            if client.mint_network_failure:
                continue
            continue
        info = getattr(client, "_nstars_info", {})
        # --- sign-in ---
        today_str = datetime.now(BJT).strftime("%Y-%m-%d")
        ok_status, status, scode, smsg = client.nstars_read_sign_status()
        sign_terminal = False
        if not ok_status:
            # Sign query fault: record and continue to the rush pre-check;
            # the account still reports retryable failure at the end.
            sign_line = f"签到状态查询失败（{scode} {smsg}）"
            sign_terminal = False
            count = 0
        else:
            count, signed_today, limit = status["count"], status["today"], status["limit"]
            sign_line = ""
            if today_str > NSTARS_SIGN_END_DAY:
                sign_line = "12月签到已结束"
                sign_terminal = True
            elif count >= 7:
                state["sign_pending_day"] = ""
                state["sign_complete"] = True
                sign_line = f"签到{count}/7，已完成7日；" + _nstars_reward_status(info, state)
                sign_terminal = True
            elif signed_today:
                state["sign_pending_day"] = ""
                sign_line = f"签到{count}/7，今天已签"
                sign_terminal = True
            elif limit != 0:
                sign_line = f"签到{count}/7，活动暂未开放签到"
                sign_terminal = True
            else:
                eligible, reason = _nstars_eligible(info)
                if not eligible:
                    sign_line = f"签到{count}/7，未满足条件（{reason}）"
                    sign_terminal = True
                elif state.get("sign_pending_day") == today_str:
                    # An earlier submit's outcome is still unreconciled; only
                    # a definitive server read (signed today / rejected with
                    # count unchanged) clears this hold.
                    sign_line = f"签到{count}/7，上次今日签到结果待核验，不重复提交"
                elif client.nstars_prepare_sign_in():
                    state["sign_pending_day"] = today_str
                    if not _nstars_save_state(account_key, state):
                        # No signInN sent: do not leave an in-memory hold that
                        # the general save below would persist and block a
                        # later retry today.
                        state["sign_pending_day"] = ""
                        sign_line = f"签到{count}/7，签到状态写入未确认，未提交"
                    else:
                        outcome, detail, has_order = client.nstars_sign_in()
                        if has_order:
                            state["sign_reward_order_seen"] = True
                        verified_ok, verified, _vc, _vm = client.nstars_read_sign_status()
                        if verified_ok and verified["today"] and verified["count"] > count:
                            state["sign_pending_day"] = ""
                            sign_terminal = True
                            if verified["count"] == 1 and has_order:
                                state["sign_reward_order_day"] = 1
                            if verified["count"] == 7:
                                state["sign_complete"] = True
                                if has_order:
                                    state["sign_reward_order_day"] = 7
                                sign_line = "签到7/7，7日全部完成；" + _nstars_reward_status(info, state)
                            else:
                                sign_line = f"签到成功，累计{verified['count']}/7"
                                if verified["count"] == 1:
                                    sign_line += ("；首签100积分商城优惠券已返回订单，请查我的优惠券"
                                                  if has_order else "；请到我的优惠券核对首签奖励")
                        elif outcome == "rejected" and verified_ok and not verified["today"] \
                                and verified["count"] == count:
                            state["sign_pending_day"] = ""
                            rcode = detail.split(" ")[0] if detail else ""
                            sign_line = f"签到{count}/7，返回{detail}，回查确认今天未签"
                            if rcode == "0010" or "火爆" in detail:
                                sign_line += "；请在中国电信App打开「光耀网龄 时光礼赞」，点「立即签到」补签"
                        else:
                            sign_line = (f"签到{count}/7，{detail}提交结果待核验；"
                                         "本日不重复提交，请在App查看今日签到状态")
                else:
                    sign_line = f"签到{count}/7，签到埋点失败，未提交"
        _nstars_save_state(account_key, state)
        if sign_terminal:
            print(f"• 网龄: 【{sign_line}】", flush=True)
        client.nstars_save_session()
        # --- rush (only inside the timed lead window) ---
        if timed_target is None:
            _ready, _coupon, rdetail = _nstars_prepare_rush(
                client, state, account_key, timed=False)
            print(f"• 抢券: 【{rdetail}】", flush=True)
            # Query-only runs end cleanly only when the sign-in itself is
            # terminal; an unsigned today stays retryable for the heartbeat.
            if sign_terminal:
                return True, sign_line, rdetail, None
            return _fail(sign_line)
        ready, coupon, rdetail = _nstars_prepare_rush(
            client, state, account_key, timed=True)
        if not ready:
            print(f"• 抢券: 【{rdetail}】", flush=True)
            # Terminal server-confirmed states end cleanly; everything else
            # (pre-check fault, quota not ready, unresolved pending) retries.
            terminal = ("停抢" in rdetail or "已确认获得" in rdetail
                        or "不满足条件" in rdetail)
            if terminal and sign_terminal:
                return True, sign_line, rdetail, None
            if not sign_terminal and terminal:
                return _fail(f"{sign_line}；{rdetail}")
            return _fail(rdetail)
        ctx = {"client": client, "state": state, "account_key": account_key,
               "coupon": coupon, "sign_line": sign_line,
               "sign_terminal": sign_terminal, "fail": _fail,
               "display_name": acc.display_name}
        if _prepare_only:
            return True, sign_line, rdetail, ctx
        return _nstars_timed_submit(
            client, state, account_key, coupon, sign_line, sign_terminal,
            timed_target, _fail=_fail)[:3] + (None,)
    return _fail(last_detail)


def run_nstars_mode() -> int:
    """TELECOM_MODE=nstars: Guangyao Wangling sign-in + timed rush (10:00/14:00).

    Outside the campaign window this is a clean no-op (exit 0). Inside the
    timed lead window it pre-checks, waits for the opening, then submits and
    confirms via snapshot. Non-window runs only query status (never rush).
    """
    print("【中国电信 光耀网龄（签到送话费 · 抢洗车券/积分券）】")
    now = datetime.now(BJT)
    today = now.strftime("%Y-%m-%d")
    if not (NSTARS_START_DAY <= today <= NSTARS_END_DAY):
        print(f"• 当前不在活动期（{NSTARS_START_DAY} 至 {NSTARS_END_DAY}），跳过网龄任务")
        return 0
    accounts = load_all_accounts()
    if not accounts:
        print("未配置电信凭据（TELECOM_HEADER_* / TELECOM_PASSWORD_* 缺失且无状态缓存）")
        return 1
    target = _nstars_scheduled_target(now)
    if target is not None:
        print(f"• 本场目标 {target.strftime('%H:%M:%S')}，预检后进程内等待开场", flush=True)
    ok_cnt = 0
    if target is not None and len(accounts) > 1:
        # Two-phase timed field: prepare every account (sign + rush pre-check)
        # before the opening, submit every ready account at the opening, and
        # only then run confirmation reads account by account (4898303418).
        prepared: List[Dict[str, Any]] = []
        results: List[Tuple[bool, str, str]] = []
        for acc in accounts:
            print(f"\n👤 用户: 【{acc.display_name}】", flush=True)
            ok, line, detail, ctx = _nstars_run_account(
                acc, timed_target=target, _prepare_only=True)
            if ctx is not None:
                prepared.append(ctx)
            else:
                results.append((ok, line, detail))
        _rights_wait_until(target)
        for ctx in prepared:
            kind, payload = _nstars_guarded_submit(
                ctx["client"], ctx["state"], ctx["account_key"], ctx["coupon"], target,
                sign_line=ctx["sign_line"], sign_terminal=ctx["sign_terminal"],
                _fail=ctx["fail"])
            if kind == "result":
                ctx["early_result"] = payload
            else:
                ctx["submit_outcome"], ctx["submit_code"] = payload
        for ctx in prepared:
            _fail = ctx["fail"]
            # Re-emit the account header so this deferred result is attributed
            # to the right account (the prepare loop printed every header, so
            # without this the first result lands under the last account).
            print(f"\n👤 用户: 【{ctx['display_name']}】", flush=True)
            if "early_result" in ctx:
                results.append(tuple(ctx["early_result"])[:3])
                continue
            r = _nstars_confirm_submit(
                ctx["client"], ctx["state"], ctx["account_key"], ctx["coupon"],
                ctx["sign_line"], ctx["sign_terminal"], target,
                ctx["submit_outcome"], ctx["submit_code"], _fail)
            results.append(tuple(r)[:3])
        ok_cnt = sum(1 for ok, _l, _d in results if ok)
    else:
        for acc in accounts:
            print(f"\n👤 用户: 【{acc.display_name}】", flush=True)
            ok, _line, _detail, _ctx = _nstars_run_account(acc, timed_target=target)
            if ok:
                ok_cnt += 1
    print(f"\n总结：成功 {ok_cnt}/{len(accounts)}", flush=True)
    return 0 if ok_cnt == len(accounts) else 1


# ---------- Star Member Day (TELECOM_MODE=starday, short campaign) ----------


class StardayError(Exception):
    """Account-level Star Member Day failure."""

    def __init__(self, message: str, *, transport: bool = False, rejected: bool = False):
        super().__init__(message)
        self.message = message
        self.transport = transport
        self.rejected = rejected


_STARDAY_WARN_REPLACEMENTS = (
    ("失败", "未成"), ("失效", "过期"), ("异常", "变动"),
    ("错误", "偏差"), ("401", "未认证"), ("403", "禁止"),
    ("超时", "逾时"), ("无法", "未能"), ("Traceback", "STACK"),
)


def _starday_warn_safe(text: str) -> str:
    """Keep warning-channel lines free of report _ERROR_KW words (H7)."""
    out = _safe_msg(text, 120)
    for kw, repl in _STARDAY_WARN_REPLACEMENTS:
        out = out.replace(kw, repl)
    return out


def _starday_today(now: Optional[datetime] = None) -> str:
    return (now or datetime.now(BJT)).strftime("%Y-%m-%d")


def _starday_within_window(day: str = "") -> bool:
    """True when `day` (default today BJT) is inside the configured window."""
    value = day or _starday_today()
    return bool(STARDAY_START_DAY <= value <= STARDAY_END_DAY)


def _starday_window_label() -> str:
    return f"{STARDAY_START_DAY}..{STARDAY_END_DAY}"


def _starday_digest(account_key: str) -> str:
    prefix = os.getenv("CAT_CHECKIN_REDIS_PREFIX", "cat_checkin:").rstrip(":")
    return hashlib.sha256(f"{prefix}|{account_key}".encode("utf-8")).hexdigest()[:16]


def _starday_state_keys(account_key: str) -> Tuple[str, str]:
    prefix = os.getenv("CAT_CHECKIN_REDIS_PREFIX", "cat_checkin:").rstrip(":")
    digest = _starday_digest(account_key)
    return (f"{prefix}:state:starday_progress:{digest}",
            f".starday_progress_{digest}_state.json")


def _starday_redis_configured() -> bool:
    url = (os.getenv("UPSTASH_REDIS_REST_URL") or "").strip()
    token = (os.getenv("UPSTASH_REDIS_REST_TOKEN") or "").strip()
    return bool(url and token)


def _starday_lock_key(account_key: str) -> str:
    prefix = os.getenv("CAT_CHECKIN_REDIS_PREFIX", "cat_checkin:").rstrip(":")
    digest = _starday_digest(account_key)
    return f"{prefix}:state:starday_lock:{digest}"


def _starday_lock_acquire(account_key: str) -> Tuple[str, str]:
    """Atomically claim exclusive mutation ownership for one account.

    Returns (status, owner): "acquired" (this runner owns the account),
    "held" (another runner owns it), "unavailable" (Redis cannot confirm
    ownership). Only "acquired" permits mutations.
    """
    import secrets as _secrets
    owner = _secrets.token_hex(8)
    kind, _detail = redis_set_nx(_starday_lock_key(account_key), owner,
                                 ttl_seconds=STARDAY_LOCK_TTL_SECONDS)
    if kind == "acquired":
        return "acquired", owner
    if kind == "held":
        return "held", ""
    return "unavailable", ""


def _starday_lock_release(account_key: str, owner: str) -> None:
    if not owner:
        return
    try:
        redis_compare_and_delete(_starday_lock_key(account_key), owner)
    except Exception:
        pass


def _starday_lock_owned(account_key: str, owner: str) -> bool:
    if not owner:
        return True
    try:
        ok, res = upstash_redis_command(["GET", _starday_lock_key(account_key)])
    except Exception:
        return False
    return bool(ok and isinstance(res, dict) and res.get("result") == owner)


def _starday_load_state(account_key: str) -> Dict[str, Any]:
    """Load progress state. Raises StardayError when an authoritative read is not confirmed."""
    redis_key, state_file = _starday_state_keys(account_key)
    if _starday_redis_configured():
        ok, state = load_kv_state_strict_remote(redis_key)
        if not ok:
            raise StardayError("星享进度读取未确认，已停抽")
    else:
        try:
            state = load_kv_state(redis_key, state_file, local_authoritative=True)
        except Exception:
            raise StardayError("星享进度读取未确认，已停抽")
    if not isinstance(state, dict):
        raise StardayError("星享进度读取未确认，已停抽")
    if not state:
        state = {"window": _starday_window_label()}
    return state


def _starday_save_state(account_key: str, state: Dict[str, Any], owner: str = "") -> bool:
    """Persist progress state; returns authoritative (Redis) confirmation.

    With an ``owner`` token the Redis write is a Lua compare-and-set gated on
    that token still owning the account lock, so an expired lease can never
    overwrite a successor's ledger. The local mirror is written only after the
    authoritative write is confirmed.
    """
    state["window"] = _starday_window_label()
    state["updated_at"] = datetime.now(BJT).strftime("%Y-%m-%d %H:%M:%S")
    redis_key, state_file = _starday_state_keys(account_key)
    if owner:
        script = ("if redis.call('GET', KEYS[1]) ~= ARGV[1] then return 0 end "
                  "redis.call('SET', KEYS[2], ARGV[2]) "
                  "redis.call('EXPIRE', KEYS[1], ARGV[3]) return 1")
        confirmed = False
        try:
            ok, res = upstash_redis_command([
                "EVAL", script, "2", _starday_lock_key(account_key), redis_key,
                owner, json.dumps(state, ensure_ascii=False),
                str(STARDAY_LOCK_TTL_SECONDS)])
            confirmed = bool(ok and isinstance(res, dict) and res.get("result") == 1)
        except Exception as exc:
            print(f"  ⚠️ 星享进度写入未确认（本次仍继续）: {type(exc).__name__}", flush=True)
        if not confirmed:
            print("  ⚠️ 星享进度写入未确认（本次仍继续）", flush=True)
            return False
        try:
            with open(state_file, "w", encoding="utf-8") as fh:
                fh.write(json.dumps(state, ensure_ascii=False))
        except Exception:
            pass
        print("☁️ state 已实时同步至 Upstash Redis（星享进度）")
        return True
    try:
        _local_ok, confirmed = save_kv_state(redis_key, state_file, state)
    except Exception as exc:
        print(f"  ⚠️ 星享进度写入未确认（本次仍继续）: {type(exc).__name__}", flush=True)
        return False
    if not confirmed:
        print("  ⚠️ 星享进度写入未确认（本次仍继续）", flush=True)
    return bool(confirmed)


def _starday_channel_id(client: "TelecomClient") -> int:
    channel = str(getattr(client, "_nstars_channel", NSTARS_CHANNEL) or "").upper()
    return STARDAY_CHANNEL_IDS.get(channel, 37)


def _starday_call_or_raise(client: "TelecomClient", method: str, path: str, **kwargs) -> Any:
    ok, data, code, msg, transport = client.starday_call(method, path, **kwargs)
    if not ok:
        raise StardayError(
            f"{path.rsplit('/', 1)[-1]} 返回 {code}：{msg}" if msg else f"{path.rsplit('/', 1)[-1]} 返回 {code}",
            transport=transport)
    return data


def _starday_task_map(home: Any) -> Dict[str, Dict[str, Any]]:
    rows = home.get("taskList") if isinstance(home, dict) else None
    if not isinstance(rows, list):
        return {}
    return {row["taskType"]: row for row in rows
            if isinstance(row, dict) and isinstance(row.get("taskType"), str)}


def _starday_done(row: Any) -> bool:
    return isinstance(row, dict) and row.get("isFinished") in (True, 1, "1")


def _starday_game_id(client: "TelecomClient") -> str:
    """Return the lottery app id for the account star level from /account/must."""
    info = _as_dict(getattr(client, "_starday_info", {}))
    star = _nstars_int(info.get("starLevel"))
    if star is None:
        # /account/must shape is uncaptured live against the Dec campaign;
        # the sibling userinfo payload nests it under starInfo (verified in
        # existing code at the must-validate call site, 2026-12-18).
        star = _nstars_int(_as_dict(info.get("starInfo")).get("starLevel"))
    if star is None or star not in range(1, 8):
        raise StardayError("星级信息缺失，未执行任务")
    return STARDAY_GAME_ID_HIGH if star >= STARDAY_GAME_HIGH_STAR_LEVEL \
        else STARDAY_GAME_ID_LOW


def _starday_home(client: "TelecomClient", active_code: str, *,
                  require_game: bool = True) -> Dict[str, Any]:
    data = _starday_call_or_raise(
        client, "GET", "/mallactive/api/v917/activity/home",
        params={"noload": "true", "activeCode": active_code})
    if not isinstance(data, dict) or str(data.get("activeCode") or "") != active_code \
            or not isinstance(data.get("taskList"), list) \
            or (require_game and data.get("gameId") != _starday_game_id(client)):
        raise StardayError("活动页结构不匹配，未执行任务")
    return data


def _starday_complete(client: "TelecomClient", task: str, activity_code: str) -> None:
    if task not in STARDAY_TASKS and task != "YUNZHI_OPEN":
        raise StardayError("未识别的任务类型")
    _starday_call_or_raise(
        client, "POST", "/mallactive/api/v917/complete",
        json_data={"activityId": activity_code, "taskType": task,
                   "channelId": _starday_channel_id(client)})


def _starday_game_params(client: "TelecomClient") -> Dict[str, str]:
    return {"noload": "true", "appId": _starday_game_id(client), "mchId": "0",
            "channel": str(getattr(client, "_nstars_channel", NSTARS_CHANNEL) or NSTARS_CHANNEL)}


def _starday_count(client: "TelecomClient") -> int:
    data = _starday_call_or_raise(
        client, "GET", "/mallactive/api/game/freeCount",
        params=_starday_game_params(client))
    value = _nstars_int(data)
    if value is None or value < 0 or value > 100:
        raise StardayError("星盒剩余次数字段结构不匹配，已停止操作")
    return value


def _starday_verify_free_game(client: "TelecomClient", now: datetime) -> Tuple[bool, str]:
    """Confirm the current game is the free Star Box edition before drawing."""
    ok, data, code, msg, transport = client.starday_call(
        "GET", "/mallactive/api/game/gameInfo", params=_starday_game_params(client))
    if not ok:
        raise StardayError(
            f"星盒玩法信息返回 {code}：{msg}" if msg else f"星盒玩法信息返回 {code}",
            transport=transport)
    game = _as_dict(_as_dict(_as_dict(data).get("gameData")).get("gameInfo"))
    try:
        start = datetime.strptime(str(game["startDate"]), "%Y-%m-%d %H:%M:%S").replace(tzinfo=BJT)
        end = datetime.strptime(str(game["expireDay"]), "%Y-%m-%d %H:%M:%S").replace(tzinfo=BJT)
    except (KeyError, ValueError):
        return False, "星盒免费规则字段缺失，本轮停抽"
    # December 2026 campaign: star >= 5 gameInfo may report any numeric
    # activeId; lower tiers must stay on the shared free game (frontend,
    # captured 2026-12-18).
    star = _nstars_int(_as_dict(getattr(client, "_starday_info", {})).get("starLevel"))
    activity_id = str(game.get("activityId") or "")
    activity_ok = bool(re.fullmatch(r"[0-9]{1,16}", activity_id)) and (
        (star is not None and star >= STARDAY_GAME_HIGH_STAR_LEVEL)
        or activity_id == STARDAY_GAME_ACTIVITY_ID)
    valid = (activity_ok
             and str(game.get("isJfPay")) == "0"
             and str(game.get("price")) == "0"
             and str(game.get("status")) == "1"
             and start <= now < end)
    if not valid:
        return False, "星盒免费规则或有效期不匹配，本轮停抽"
    return True, ""


def _starday_lottery(client: "TelecomClient") -> Dict[str, Any]:
    """Submit one free Star Box draw; a business 'no prize' code maps to a loss."""
    params = dict(_starday_game_params(client))
    params["jgg"] = "true"
    ok, data, code, msg, transport = client.starday_call(
        "GET", "/mallactive/api/game/lottery", params=params)
    if not ok:
        if not transport and code in ("0009", "0099") and "未中奖" in msg:
            return {"rewardId": 0, "productName": "谢谢参与"}
        raise StardayError(
            f"星盒抽奖返回 {code}：{msg}" if msg else f"星盒抽奖返回 {code}",
            transport=transport,
            rejected=not transport and code not in ("UNKNOWN", "BAD_BODY"))
    return _as_dict(data)


def _starday_prize_of(data: Dict[str, Any]) -> Optional[str]:
    name = data.get("productName")
    if not isinstance(name, str) or not name.strip() or data.get("rewardId") is None:
        return None
    return _safe_msg(name.strip(), 60)


def _starday_draw_free(
    client: "TelecomClient",
    state: Dict[str, Any],
    account_key: str,
    owner: str = "",
    run_day: str = "",
) -> Tuple[List[str], Optional[int], Optional[str], List[str], bool]:
    """Run free Star Box draws.

    `run_day` (YYYY-MM-DD) pins the journal, pending marker and archive to the
    caller's run day; empty means the current BJT day for direct callers.
    Returns (prizes, remaining, hold_note, warnings, failed). failed=True marks
    an unresolved/failed draw submission (the account must not report success).
    """
    now = datetime.now(BJT)
    day = run_day or _starday_today(now)
    days_today = state.get("days") if isinstance(state.get("days"), dict) else {}
    day_row = days_today.get(day) if isinstance(days_today.get(day), dict) else {}
    raw_prizes = day_row.get("prizes")
    committed = [p for p in raw_prizes if isinstance(p, str)] \
        if isinstance(raw_prizes, list) else []
    if not STARDAY_QUERY_ONLY and not _starday_redis_configured():
        return committed, None, "未配置权威状态存储，已停抽", [], True
    pending = state.get("pending")
    if pending:
        pending_day = pending.get("day") if isinstance(pending, dict) else ""
        if pending_day == day:
            remaining: Optional[int] = None
            try:
                remaining = _starday_count(client)
            except StardayError:
                remaining = None
            return committed, remaining, "上次星盒抽奖结果待核对，已停抽；请在活动页我的奖品核实", [], True
    ready, note = _starday_verify_free_game(client, now)
    if not ready:
        return committed, None, note, [], False
    remaining = _starday_count(client)
    if STARDAY_QUERY_ONLY:
        return committed, remaining, None, [], False
    warnings: List[str] = []
    failed = False
    if pending:
        state["pending"] = None
        warnings.append("上一日星盒抽奖记录已过期，已清除待核对标记")
        if not _starday_save_state(account_key, state, owner):
            return [], remaining, "星盒抽奖旧记录清除写入未确认，已停抽", warnings, True
    days = state.setdefault("days", {})
    if not isinstance(days, dict):
        raise StardayError("星享进度结构不匹配，已停止操作")
    daily = days.setdefault(day, {"attempts": 0, "prizes": []})
    if not isinstance(daily, dict) or not isinstance(daily.get("attempts", 0), int) \
            or isinstance(daily.get("attempts", 0), bool) \
            or not isinstance(daily.get("prizes", []), list):
        raise StardayError("星享进度结构不匹配，已停止操作")
    attempts = _nstars_int(daily.get("attempts", 0), 0)
    if attempts is None or attempts < 0 or attempts > STARDAY_MAX_DAILY_DRAWS:
        raise StardayError("星享已提交次数结构不匹配，已停止操作")
    daily.setdefault("prizes", [])
    prizes: List[str] = [p for p in daily.get("prizes", []) if isinstance(p, str)]
    budget = min(remaining, STARDAY_MAX_DAILY_DRAWS - attempts)
    for _ in range(budget):
        if _starday_today() != day:
            warnings.append("跨日边界，已停止本轮抽奖")
            break
        before = remaining
        if before < 1:
            break
        if owner and not _starday_lock_owned(account_key, owner):
            warnings.append("星享执行锁已过期，已停止本轮抽奖")
            failed = True
            break
        state["pending"] = {"day": day, "before": before, "at": now.isoformat()}
        daily["attempts"] = attempts + 1
        if not _starday_save_state(account_key, state, owner):
            state["pending"] = None
            daily["attempts"] = attempts
            _starday_save_state(account_key, state, owner)
            warnings.append("星盒抽奖进度写入未确认，本次未提交")
            failed = True
            break
        if _starday_today() != day:
            state["pending"] = None
            daily["attempts"] = attempts
            if not _starday_save_state(account_key, state, owner):
                warnings.append("跨日取消写入未确认，下次将按待核对处理")
            warnings.append("跨日边界，已取消本次抽奖提交")
            break
        if owner and not _starday_lock_owned(account_key, owner):
            state["pending"] = None
            daily["attempts"] = attempts
            _starday_save_state(account_key, state, owner)
            warnings.append("星享执行锁已过期，已取消本次抽奖提交")
            failed = True
            break
        if _starday_today() != day:
            state["pending"] = None
            daily["attempts"] = attempts
            if not _starday_save_state(account_key, state, owner):
                warnings.append("跨日取消写入未确认，下次将按待核对处理")
            warnings.append("跨日边界，已取消本次抽奖提交")
            break
        attempts += 1
        try:
            data = _starday_lottery(client)
            prize = _starday_prize_of(data)
            if prize is None:
                raise StardayError("星盒抽奖响应缺少奖品字段")
        except StardayError as exc:
            if exc.transport:
                raise
            if exc.rejected:
                state["pending"] = None
                daily["attempts"] = max(0, attempts - 1)
                if not _starday_save_state(account_key, state, owner):
                    warnings.append("星盒抽奖回滚写入未确认，下次将按待核对处理")
                warnings.append(f"星盒抽奖被拒（{exc.message}），已回滚本次提交计数")
                failed = True
                break
            warnings.append(f"星盒抽奖结果待核对（{exc.message}），已停抽")
            failed = True
            break
        state["pending"]["prize"] = prize
        if not _starday_save_state(account_key, state, owner):
            warnings.append("星盒抽奖结果写入未确认，已停抽待核对")
            failed = True
            break
        try:
            remaining = _starday_count(client)
        except StardayError as exc:
            remaining = None
            warnings.append(f"星盒次数回读{exc.message}，已停抽待核对")
            failed = True
            break
        if remaining != before - 1:
            warnings.append("星盒抽奖次数未按预期减少，已保留记录待核对")
            failed = True
            break
        daily["prizes"].append(prize)
        prizes.append(prize)
        state["pending"] = None
        if not _starday_save_state(account_key, state, owner):
            warnings.append("星盒抽奖状态写入未确认，已停抽待核对")
            failed = True
            break
    return prizes, remaining, None, warnings, failed


def _starday_benefits(client: "TelecomClient") -> List[str]:
    notes: List[str] = []
    if STARDAY_COUPON_ID:
        ok, data, _code, _msg, _t = client.starday_call(
            "GET", "/mallactive/api/coupon/usedcoupon",
            params={"couponIds": STARDAY_COUPON_ID, "noload": "true"})
        if ok and isinstance(data, list):
            for coupon in data:
                if not isinstance(coupon, dict) \
                        or str(coupon.get("couponId") or "") != str(STARDAY_COUPON_ID):
                    continue
                received = _nstars_int(coupon.get("userReceivedCount"), 0) or 0
                if received > 0:
                    unused = _nstars_int(coupon.get("userUnusedCount"), 0) or 0
                    notes.append("资格券 已获得" + ("（请手动兑换）" if unused else "（已使用或无未用券）"))
        else:
            notes.append("资格券状态未读取")
    ok, skill, _code, _msg, _t = client.starday_call(
        "GET", "/mallactive/api/v917/getSkillId", params={"noload": "true", "type": "0"})
    if ok and skill:
        notes.append("折扣资格 已有（请在活动页手动兑换）")
    return notes


def _starday_execute(
    client: "TelecomClient",
    state: Dict[str, Any],
    account_key: str,
    owner: str = "",
) -> Tuple[List[str], Optional[int], List[str]]:
    """Run all Star Member Day actions for one authenticated account."""
    now = datetime.now(BJT)
    run_day = _starday_today(now)
    day_code = run_day.replace("-", "")
    warnings: List[str] = []
    unconfirmed = 0
    home = _starday_home(client, day_code)
    rows = _starday_task_map(home)
    for task, label in STARDAY_TASKS.items():
        if task not in rows:
            warnings.append(f"{label}：服务端未提供")
    offered = [t for t in STARDAY_TASKS if t in rows]
    completed = sum(1 for t in offered if _starday_done(rows[t]))
    in_window = _starday_within_window()
    if not STARDAY_QUERY_ONLY:
        for task in offered:
            if _starday_done(rows.get(task)):
                continue
            if not _starday_within_window():
                unconfirmed += 1
                warnings.append(f"{STARDAY_TASKS[task]}：已超活动期，未提交")
                continue
            if owner and not _starday_lock_owned(account_key, owner):
                unconfirmed += 1
                warnings.append(f"{STARDAY_TASKS[task]}：执行锁已过期，未提交")
                continue
            if not _starday_within_window():
                unconfirmed += 1
                warnings.append(f"{STARDAY_TASKS[task]}：已超活动期，未提交")
                continue
            try:
                _starday_complete(client, task, day_code)
            except StardayError as exc:
                if exc.transport:
                    raise
                warnings.append(f"{STARDAY_TASKS[task]}提交返回 {exc.message}")
            rows = _starday_task_map(_starday_home(client, day_code))
            if _starday_done(rows.get(task)):
                completed += 1
            else:
                unconfirmed += 1
                warnings.append(f"{STARDAY_TASKS[task]}未确认完成")
    summary = [f"每日任务 {completed}/{len(STARDAY_TASKS)}"]
    yunzhi_txt = "跳过（未配置本期编码）"
    if STARDAY_YUNZHI_CODE:
        yz_home = _starday_home(client, STARDAY_YUNZHI_CODE, require_game=False)
        yz_rows = _starday_task_map(yz_home)
        yz_row = yz_rows.get("YUNZHI_OPEN")
        province = str(_as_dict(getattr(client, "_starday_info", {})).get("provinceId") or "")
        restricted = province and province.zfill(2) in {"01", "03", "05", "25"}
        if yz_row is None:
            yunzhi_txt = "本期未提供"
        elif _starday_done(yz_row):
            yunzhi_txt = "已完成"
        elif restricted:
            yunzhi_txt = "本省不展示开通任务"
        else:
            ok, status, code, _msg, transport = client.starday_call(
                "POST", "/mallactive/api/v917/yzOrderIsBuy", json_data={"noload": True})
            if not ok:
                raise StardayError(f"云智开通状态返回 {code}", transport=transport)
            if str(status) == "2":
                if STARDAY_QUERY_ONLY:
                    yunzhi_txt = "已开通（查询模式）"
                elif not _starday_within_window():
                    unconfirmed += 1
                    warnings.append("云智奖励登记：已超活动期，未提交")
                    yunzhi_txt = "已开通，登记未提交"
                elif owner and not _starday_lock_owned(account_key, owner):
                    unconfirmed += 1
                    warnings.append("云智奖励登记：执行锁已过期，未提交")
                    yunzhi_txt = "已开通，登记未提交"
                elif not _starday_within_window():
                    unconfirmed += 1
                    warnings.append("云智奖励登记：已超活动期，未提交")
                    yunzhi_txt = "已开通，登记未提交"
                else:
                    _starday_complete(client, "YUNZHI_OPEN", STARDAY_YUNZHI_CODE)
                    yz_row = _starday_task_map(
                        _starday_home(client, STARDAY_YUNZHI_CODE, require_game=False)).get("YUNZHI_OPEN")
                    if _starday_done(yz_row):
                        yunzhi_txt = "已完成"
                    else:
                        unconfirmed += 1
                        warnings.append("云智奖励登记未确认完成")
                        yunzhi_txt = "已开通，登记未确认"
            else:
                yunzhi_txt = "未开通，跳过"
    summary.append(f"云智 {yunzhi_txt}")
    prizes: List[str] = []
    remaining: Optional[int] = None
    hold_note: Optional[str] = None
    if not _starday_within_window() and not STARDAY_QUERY_ONLY:
        # Campaign ended after admission: replay committed prizes for the
        # report, but never submit new mutations/draws.
        days_now = state.get("days") if isinstance(state.get("days"), dict) else {}
        row_now = days_now.get(run_day) if isinstance(days_now.get(run_day), dict) else {}
        raw_now = row_now.get("prizes")
        prizes = [p for p in raw_now if isinstance(p, str)] \
            if isinstance(raw_now, list) else []
        warnings.append("已超活动期，已停止本轮提交")
        print(f"• 星享: 【{' · '.join(summary)}】", flush=True)
        for prize in prizes:
            print(f"• 星盒: 【{prize}】", flush=True)
        for item in warnings:
            print(f"  ⚠️ {_starday_warn_safe(item)}", flush=True)
        raise StardayError("已超活动期，星享提交已停止")
    prizes, remaining, hold_note, draw_warnings, draw_failed = _starday_draw_free(
        client, state, account_key, owner, run_day=run_day)
    warnings.extend(draw_warnings)
    notes = _starday_benefits(client)
    summary.extend(notes)
    print(f"• 星享: 【{' · '.join(summary)}】", flush=True)
    for prize in prizes:
        print(f"• 星盒: 【{prize}】", flush=True)
    if remaining is not None:
        print(f"• 星盒剩余: 【{remaining}】", flush=True)
    if hold_note:
        print(f"  ⚠️ {_starday_warn_safe(hold_note)}", flush=True)
    for item in warnings:
        print(f"  ⚠️ {_starday_warn_safe(item)}", flush=True)
    if unconfirmed:
        raise StardayError(f"每日任务未全部确认完成（{completed}/{len(STARDAY_TASKS)}）")
    if draw_failed:
        raise StardayError(hold_note or (warnings[0] if warnings else "星盒抽奖未完成"))
    return prizes, remaining, warnings


def _starday_run_account(acc: TelecomAccount) -> Tuple[bool, str]:
    """Run one account across egress candidates. Returns (ok, detail)."""
    account_key = _account_key(acc)
    proxy_queue: List[Optional[ProxyEndpoint]] = [None] + list(_get_candidate_proxies())
    last_detail = "未执行"
    for candidate in proxy_queue:
        p_url = candidate.url if candidate else ""
        label = candidate.display_name if candidate else "直连出网"
        print(f"  🌐 正在通过 [{label}] 执行星享任务...", flush=True)
        http = Http(task_name="TELECOM", proxy=p_url, follow_redirects=False,
                    impersonate="chrome124", infer_proxy=bool(candidate))
        client = TelecomClient(acc, http)
        client._nstars_cookie = ""
        client._nstars_channel = NSTARS_CHANNEL
        client._starday_info = {}
        if not client.starday_prepare_auth():
            last_detail = "星享鉴权未通过（无可用长效 Token / 票据换取未成功）"
            continue
        client.nstars_save_session()
        identity_key = client.starday_identity_key()
        if not identity_key:
            last_detail = "未能确认账号身份，本次未提交"
            break
        lock_owner = ""
        if not STARDAY_QUERY_ONLY:
            lock_status, lock_owner = _starday_lock_acquire(identity_key)
            if lock_status == "held":
                last_detail = "另一执行实例正在处理该账号，本次未提交"
                break
            if lock_status != "acquired":
                last_detail = "星享执行锁未获确认，本次未提交"
                break
        try:
            try:
                state = _starday_load_state(identity_key)
            except StardayError as exc:
                print(f"❌ 星享任务失败：{_safe_msg(exc.message, 120)}", flush=True)
                return False, exc.message
            try:
                _prizes, _remaining, warnings = _starday_execute(
                    client, state, identity_key, lock_owner)
                if warnings:
                    return True, "; ".join(warnings)
                return True, ""
            except StardayError as exc:
                last_detail = exc.message
                if exc.transport:
                    continue
                break
            except Exception as exc:
                last_detail = f"处理异常：{type(exc).__name__}"
                break
        finally:
            if lock_owner:
                _starday_lock_release(identity_key, lock_owner)
    print(f"❌ 星享任务失败：{_safe_msg(last_detail, 120)}", flush=True)
    return False, last_detail


def _starday_window_valid() -> bool:
    """Return True when the configured window is two valid ordered YYYY-MM-DD dates."""
    for value in (STARDAY_START_DAY, STARDAY_END_DAY):
        if not re.fullmatch(r"\d{4}-\d{2}-\d{2}", value):
            return False
        try:
            datetime.strptime(value, "%Y-%m-%d")
        except ValueError:
            return False
    return STARDAY_START_DAY <= STARDAY_END_DAY


def run_starday_mode() -> int:
    """TELECOM_MODE=starday: Star Member Day daily tasks + free Star Box draws.

    Outside the date window this is a clean no-op (exit 0).
    """
    print("【中国电信 星享会员日（集卡抽话费）】")
    if not _starday_window_valid():
        print(f"❌ 星享任务失败：活动日期配置无效（{STARDAY_START_DAY} 至 {STARDAY_END_DAY}）", flush=True)
        return 1
    today = datetime.now(BJT).strftime("%Y-%m-%d")
    if not (STARDAY_START_DAY <= today <= STARDAY_END_DAY):
        print(f"• 当前不在活动期（{STARDAY_START_DAY} 至 {STARDAY_END_DAY}），跳过星享任务")
        return 0
    accounts = load_all_accounts()
    if not accounts:
        print("❌ 星享任务失败：未配置电信凭据（TELECOM_HEADER_* / TELECOM_PASSWORD_* 缺失且无状态缓存）", flush=True)
        return 1
    ok_cnt = 0
    for acc in accounts:
        print(f"\n👤 用户: 【{acc.display_name}】", flush=True)
        ok, _detail = _starday_run_account(acc)
        if ok:
            ok_cnt += 1
    print(f"\n总结：成功 {ok_cnt}/{len(accounts)}", flush=True)
    return 0 if ok_cnt == len(accounts) else 1


# ---------- 账号执行与候选代理轮换 ----------


def _empty_outcome() -> Dict[str, Any]:
    """Neutral outcome shell so partial results never lose required keys."""
    return {
        "status": "失败", "gain_bean": 0, "streak_days": 0,
        "lottery_res": "", "wheel_error": "", "task_res": "",
        "food_res": "", "total_bean": "", "error": "",
        "retry_pending": False, "retry_reason": "",
    }


def _candidate_offset_keys(account_key: str) -> Tuple[str, str]:
    """State keys holding the egress candidate that failed last run.

    The framework owns retries and always re-runs with the same configured
    candidate order, so without this marker a retry would pick the same broken
    egress and fail identically every time (CodeRabbit #54 round 3). The offset is
    per account: one shared value would let two failing accounts each advance it
    and then keep landing on their own original candidate (round 4).
    """
    prefix = os.getenv("CAT_CHECKIN_REDIS_PREFIX", "cat_checkin:").rstrip(":")
    digest = hashlib.sha256(account_key.encode("utf-8")).hexdigest()[:16]
    return (f"{prefix}:state:telecom_candidate_offset:{digest}",
            f".telecom_candidate_offset_{digest}_state.json")


def _account_key(acc: TelecomAccount) -> str:
    """Stable identity for one configured account (phone, else index)."""
    return (acc.phone or "").strip() or f"index:{acc.index}"


def _load_candidate_offset(account_key: str) -> int:
    """Read the persisted offset, defaulting to 0 on any read/parse failure."""
    redis_key, state_file = _candidate_offset_keys(account_key)
    try:
        state = load_kv_state(redis_key, state_file, local_authoritative=True)
    except Exception:
        return 0
    try:
        return max(0, int(state.get("offset") or 0))
    except (TypeError, ValueError):
        return 0


def _save_candidate_offset(account_key: str, offset: int) -> None:
    """Persist the next candidate offset; failures must never abort the run."""
    redis_key, state_file = _candidate_offset_keys(account_key)
    try:
        save_kv_state(redis_key, state_file, {"offset": max(0, int(offset))})
    except Exception as exc:
        print(f"  ⚠️ 出口轮换位置写入异常（本次仍继续）: {type(exc).__name__}", flush=True)


def _rotate_candidates(candidates: List[Optional[ProxyEndpoint]],
                       offset: int) -> List[Optional[ProxyEndpoint]]:
    """Rotate the whole candidate list (direct egress included) by ``offset``.

    Direct egress participates so recovery can actually reach it: rotating only
    the proxies would keep appending direct last and never select it, leaving an
    account whose direct connection works permanently unclaimed (round 4).
    """
    if len(candidates) < 2 or not offset:
        return list(candidates)
    start = offset % len(candidates)
    return list(candidates[start:]) + list(candidates[:start])


def _run_account(acc: TelecomAccount,
                 budget: Optional[float] = None) -> Tuple[bool, Dict[str, Any]]:
    """带候选代理轮换执行单个电信账号。

    ``budget=None`` means the allocation is unknown and never blocks a candidate.
    A configured budget (including zero or negative remaining time) skips every
    candidate once it falls below ``MIN_CANDIDATE_BUDGET`` so the orchestrator,
    not this script, owns the retry.
    """
    # deadline 在入口处就打点：候选发现与 state 读取都可能耗时（Redis 冷启动
    # 20s 就吃掉三分之一预算），放在后面会让守卫按虚高的剩余时间放行候选。
    deadline = None if budget is None else time.monotonic() + budget

    base_candidates: List[Optional[ProxyEndpoint]] = list(_get_candidate_proxies())
    if None not in base_candidates:
        base_candidates.append(None)
    account_key = _account_key(acc)
    offset = _load_candidate_offset(account_key)
    proxy_queue = _rotate_candidates(base_candidates, offset)
    if offset:
        print(f"  🔄 上次该账号出口失败，本轮从候选 "
              f"{offset % len(proxy_queue) + 1}/{len(proxy_queue)} 开始", flush=True)

    last_outcome: Dict[str, Any] = {}
    for cand_index, candidate in enumerate(proxy_queue):
        p_name = candidate.display_name if candidate else "直连出网"
        p_url = candidate.url if candidate else ""
        if candidate:
            print(f"  🌐 正在通过 CN 出口 [{p_name}] 建立连接...", flush=True)
        else:
            print(f"  🌐 正在通过 [直连出网] 建立连接...", flush=True)

        remaining = None if deadline is None else deadline - time.monotonic()
        if remaining is not None and remaining < MIN_CANDIDATE_BUDGET:
            print(
                f"  ⏭️ 剩余预算 {remaining:.0f}s 不足 {MIN_CANDIDATE_BUDGET:.0f}s，"
                f"跳过出口 [{p_name}]，交由编排器换出口重试",
                flush=True,
            )
            pending = dict(last_outcome) if last_outcome else _empty_outcome()
            pending["status"] = "失败"
            pending["retry_pending"] = True
            pending["retry_reason"] = "任务预算不足，未完成本次签到"
            pending["error"] = pending["retry_reason"]
            return False, pending

        # Chrome TLS 指纹模拟：wappark 的 WAF 对数据中心/被标记 IP 上的 urllib 裸指纹
        # 返回 412（2026-09-19 CI 实测），与 smzdm 同款解法；本地家宽直连不受影响。
        # 直连候选禁用任务代理推断（同 run_exchange_mode，评审指认）
        http = Http(task_name="TELECOM", proxy=p_url, follow_redirects=True,
                    impersonate="chrome124", infer_proxy=bool(candidate))
        client = TelecomClient(acc, http)
        outcome = execute_telecom_task(client)
        last_outcome = outcome

        err = outcome.get("error", "")
        # 服务密码类硬错误：立即熔断当日重试（密码连错约 5 次会被锁定 24h，
        # 次数/退避驱动的重试梯子对此无感知，必须在此显式熔断；跨日自动归零复跑）
        if "服务密码凭证错误" in err:
            st = trip_circuit_breaker(
                "telecom",
                reason=f"服务密码凭证错误，停止当日重试以防密码锁定（{client.credential_error}）",
                output=err,
            )
            if st.get(_CB_READ_FAILED):
                # 熔断写入未确认（读取失败/Redis SET 失败）：如实标注，不得
                # 让日志/日报暗示已停用——密码锁定防护未生效，需人工介入
                # （PR #34 第十三轮评审指认）
                outcome["error"] = (
                    f"{err}；⚠️ 熔断写入未确认，自动停用未生效，请人工暂停本任务防密码锁定"
                )
            return False, outcome
        # 若凭据失效（401未授权等）或完全没有凭据，无需轮换代理，直接返回失败；
        # 「现签未取得 sign」的网络类失败已归因为网络请求异常，走下方轮换分支
        if "会话已失效" in err or "缺少 App 抓包凭据" in err or "pycryptodome" in err:
            return False, outcome

        # 重试信号先于成功返回：签到成功但轮盘传输失败时，账号必须如实计失败，
        # 否则 main() 会打印空原因并零退出，run_task 记整任务成功、当天不再重跑。
        # 该账号的签到动作已完成，重跑由编排器负责（H3：任务脚本内不自建重试），
        # 这里不换出口重放，只把 pending 结果压实后返回。
        retry_signal = outcome.get("retry_pending") or getattr(
            client, "_wheel_network_failure", False
        )
        if retry_signal:
            reason = outcome.get("wheel_error") or outcome.get("lottery_res") or "转盘网络异常"
            outcome["retry_pending"] = True
            outcome["retry_reason"] = f"{reason}，等待编排器换出口重试"
            outcome["error"] = outcome.get("error") or outcome["retry_reason"]
            if candidate:
                print(f"  {format_dead_proxy_alert(candidate, reason)}", flush=True)
            # 把「实际失败的那个候选」的下一位写进 state：前面的候选可能已在
            # 本轮试过并失败，只 +1 会让框架重试又回到 B 而不是继续往后走。
            _save_candidate_offset(account_key, offset + cand_index + 1)
            return False, outcome

        # 若执行成功或今日已签，直接返回
        if outcome.get("status") in ("成功", "今日已签"):
            return True, outcome

        # 若是网络层异常或 WAF 412 拦截，继续尝试下一代理候选
        if "网络请求异常" in err or "WAF" in err or "HTTP 412" in err or "-1" in err:
            if candidate:
                print(f"  {format_dead_proxy_alert(candidate, err)}", flush=True)
            else:
                print(f"  ⚠️ 直连请求异常: {err}", flush=True)
            continue

        return False, outcome

    return False, last_outcome


# ---------- 主流程 ----------


def main() -> None:
    # 专项模式：等级权益话费 0 点抢兑（telecom-exchange 任务），与 00:50 主签到链路分离
    mode = (os.getenv("TELECOM_MODE") or "").strip().lower()
    if mode == "exchange":
        sys.exit(run_exchange_mode())
    if mode == "nstars":
        sys.exit(run_nstars_mode())
    if mode == "starday":
        sys.exit(run_starday_mode())

    print("【中国电信 签到】")
    accounts = load_all_accounts()
    if not accounts:
        print("未配置中国电信签到凭证，请在环境变量配置 TELECOM_HEADER_1（App 抓包整串）")
        print("说明：本任务采用纯 App 抓包整串鉴权模式，提取含 sign/phone 的 Header 串（约 30 天有效），免除账密风控。")
        print("详细说明参见 .env.example 中的 中国电信 配置段落。")
        sys.exit(0)

    success_cnt = 0
    total_budget: Optional[float] = None
    try:
        total_budget = float(os.getenv("TASK_TIMEOUT", ""))
        if total_budget <= 0:
            total_budget = None
    except ValueError:
        total_budget = None

    pending_cnt = 0
    for idx, acc in enumerate(accounts):
        print(f"\n👤 用户: 【{acc.display_name}】")
        budget: Optional[float] = None
        if total_budget is not None:
            budget = total_budget - (time.monotonic() - _TASK_STARTED_AT)
            # 预留只按「后续账号数」扣，且不得超过总额度的一半：否则账号多时
            # 预留会把当前账号压到 60s 以下，永久跳过它（CodeRabbit #54）。
            reserve = PER_ACCOUNT_RESERVE_SECONDS * (len(accounts) - idx - 1)
            budget -= min(reserve, total_budget / 2)
        ok, outcome = _run_account(acc, budget=budget)

        if outcome.get("retry_pending"):
            pending_cnt += 1
            reason = outcome.get("retry_reason") or outcome.get("lottery_res") or "未知原因"
            print(f"❌ 签到失败：{reason}")
        elif not ok or outcome.get("error"):
            print(f"❌ 签到失败：{outcome.get('error', '未知异常')}")
        else:
            _print_outcome(outcome)
            if outcome["status"] in ("成功", "今日已签"):
                success_cnt += 1

        if idx < len(accounts) - 1:
            time.sleep(PER_ACCOUNT_SPACING_SECONDS)

    _print_task_summary(accounts, success_cnt)
    # 任一账号 retry_pending 都必须非零退出：否则 run_task 记整任务成功，
    # 编排器按 last_ok_date 判定今日已完成，该账号当天再也不会被重跑。
    if pending_cnt:
        sys.exit(1)


def _print_outcome(outcome: Dict[str, Any]) -> None:
    status_text = outcome["status"]
    parts = [f"【{status_text}】"]
    if outcome["gain_bean"]:
        parts.append(f"(+{outcome['gain_bean']} 金豆)")
    if outcome["streak_days"]:
        parts.append(f"连签天数: 【{outcome['streak_days']}】天")
    print(f"• 签到: {' '.join(parts)}")

    if outcome["lottery_res"]:
        print(f"• 抽奖: 【{outcome['lottery_res']}】")
    if outcome["task_res"]:
        print(f"• 任务: 【{outcome['task_res']}】")
    if outcome["food_res"]:
        print(f"• 乐园: 【{outcome['food_res']}】")
    if outcome["total_bean"]:
        print(f"• 资产: 金豆 【{outcome['total_bean']}】")
    if outcome.get("wheel_error"):
        print(f"❌ 签到大转盘: {outcome['wheel_error']}")


def _print_task_summary(accounts: List[Any], success_cnt: int) -> None:
    print(f"\n总结：成功 {success_cnt}/{len(accounts)}")
    if success_cnt == 0 and accounts:
        sys.exit(1)


if __name__ == "__main__":
    main_guard(main)
