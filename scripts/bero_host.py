#!/usr/bin/env python3
"""BERO HOST advent calendar daily check-in (multi-account).

The activity is a Laravel Livewire page.  A check-in is the Livewire action
``openDoor(<today's door>)``; success is confirmed by the returned component
snapshot changing ``openedDoor`` to that door.  No bespoke retry/backoff logic
lives here: failures are reported to the orchestrator/circuit breaker.

Credentials are read from ``bero_host_COOKIE_1..N`` (case variants are handled
by ``env_seq``).  All requests must leave through the fixed Taiwan residential
egress injected by CI (``BERO_HOST_PROXY``) unless explicitly opted out for
local debugging with ``BERO_HOST_ALLOW_DIRECT=1``.
"""
from __future__ import annotations

import html
import json
import math
import os
import random
import re
import sys
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Dict, Optional, Tuple
from urllib.parse import urljoin, urlparse

BASE_DIR = Path(__file__).resolve().parent
ROOT_DIR = BASE_DIR.parent
if str(BASE_DIR) not in sys.path:
    sys.path.insert(0, str(BASE_DIR))

# Local convenience: load repository .env without overwriting exported values.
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

from common import Http, env_seq, main_guard, redact_pii, sanitize_snippet
from proxy_manager import get_task_proxy_endpoints

BASE_URL = "https://bero-host.de"
ADVENT_URL = f"{BASE_URL}/aktion/advent"
ORIGIN = BASE_URL
EVENT_COMPONENT = "promotion.advent.calendar"
OPENED_EVENT = "advent-door-opened"

# Canonical mobile UAs.  Selection is deterministic per account index so one
# account always presents the same identity across runs.
UA_POOL: Tuple[str, ...] = (
    "Mozilla/5.0 (Linux; Android 16; Pixel 10) AppleWebKit/537.36 "
    "(KHTML, like Gecko) Chrome/158.0.0.0 Mobile Safari/537.36",
    "Mozilla/5.0 (Linux; Android 15; SM-S928B) AppleWebKit/537.36 "
    "(KHTML, like Gecko) Chrome/157.0.0.0 Mobile Safari/537.36",
    "Mozilla/5.0 (Linux; Android 14; Pixel 8) AppleWebKit/537.36 "
    "(KHTML, like Gecko) Chrome/156.0.0.0 Mobile Safari/537.36",
)

ACCOUNT_STAGGER_SEC = (20.0, 60.0)

# Maximum accounts this task will process. Kept in sync with the registry
# timeout so the 20-60s per-account stagger can never exhaust the runner
# deadline (a late-account timeout would silently drop remaining accounts).
MAX_ACCOUNTS = 8


@dataclass
class AdventPage:
    csrf: str
    snapshot_raw: str
    snapshot_data: Dict[str, Any]
    update_uri: str
    today_door: Optional[int]
    today_opened: bool


def _bool_env(name: str, default: bool = False) -> bool:
    raw = os.getenv(name)
    if raw is None:
        return default
    return raw.strip().lower() in ("1", "true", "yes", "on")


def _safe_reason(text: Any, limit: int = 180) -> str:
    # Redact the full text before truncating: truncation can split emails /
    # phone numbers and defeat pattern redaction (same order as glados/telecom).
    return redact_pii(sanitize_snippet(str(text), None))[:limit]


def _as_int(value: Any) -> Optional[int]:
    """Canonicalize a door value to int; reject bool, non-integral/non-finite
    floats and non-decimal strings so ``true``/``1.5`` never satisfy a door match.
    """
    if isinstance(value, bool):
        return None
    if isinstance(value, int):
        return value
    if isinstance(value, float):
        if not math.isfinite(value) or not value.is_integer():
            return None
        return int(value)
    if isinstance(value, str):
        s = value.strip()
        if re.fullmatch(r"[+-]?\d+", s):
            return int(s)
        return None
    return None


def parse_advent_page(page_html: str) -> AdventPage:
    """Extract CSRF, Livewire snapshot, update URI and today's door from HTML.

    Raises ``ValueError`` when the page is not the expected activity page; the
    caller reports that as a real failure instead of guessing a result.
    """
    if not page_html:
        raise ValueError("页面为空")

    csrf = ""
    m = re.search(r'<meta[^>]*name=["\']csrf-token["\'][^>]*>', page_html, re.I)
    if m:
        cm = re.search(r'content=["\']([^"\']+)["\']', m.group(0), re.I)
        if cm:
            csrf = html.unescape(cm.group(1)).strip()
    if not csrf:
        m = re.search(r'data-csrf=["\']([^"\']+)["\']', page_html, re.I)
        if m:
            csrf = html.unescape(m.group(1)).strip()

    m = re.search(r'data-update-uri=["\']([^"\']+)["\']', page_html, re.I)
    update_uri = urljoin(ADVENT_URL, html.unescape(m.group(1)).strip()) if m else ""

    snapshot_raw = ""
    snapshot_data: Dict[str, Any] = {}
    for m in re.finditer(r'wire:snapshot=(["\'])(.+?)\1', page_html, re.S):
        raw = html.unescape(m.group(2))
        try:
            parsed = json.loads(raw)
        except (TypeError, ValueError):
            continue
        memo = parsed.get("memo") if isinstance(parsed, dict) else None
        if isinstance(memo, dict) and memo.get("name") == EVENT_COMPONENT:
            snapshot_raw = raw
            data = parsed.get("data")
            snapshot_data = data if isinstance(data, dict) else {}
            break

    if not snapshot_raw:
        raise ValueError("未找到活动组件（会话失效或活动不可用）")
    if not csrf:
        raise ValueError("未找到 CSRF token")
    if not update_uri:
        raise ValueError("未找到 Livewire 更新端点")

    parsed_uri = urlparse(update_uri)
    if parsed_uri.scheme != "https" or (parsed_uri.hostname or "").lower() != "bero-host.de":
        raise ValueError("Livewire 更新端点不在 bero-host.de 域内")

    today_door: Optional[int] = None
    today_opened = False
    # Match the exact class tokens (split on whitespace) so `adv-door--today-extra`
    # or an unrelated attribute containing `adv-door--opened` cannot mislead.
    for tag in re.finditer(r"<[^>]*?class=(['\"])[^>]*?adv-door--today[^>]*>", page_html, re.I):
        tag_text = tag.group(0)
        cls_m = re.search(r"class=([\"'])(.*?)\1", tag_text, re.I | re.S)
        classes = set((cls_m.group(2) or "").split()) if cls_m else set()
        if "adv-door--today" not in classes:
            continue
        m = re.search(r'aria-label=["\'](?:Tür|Door)\s*(\d+)["\']', tag_text, re.I)
        if not m:
            m = re.search(r"\$wire\.openDoor\(\s*(\d+)\s*\)", tag_text, re.I)
        if not m:
            raise ValueError("今日门缺少门号")
        today_door = int(m.group(1))
        today_opened = "adv-door--opened" in classes
        break

    return AdventPage(
        csrf=csrf,
        snapshot_raw=snapshot_raw,
        snapshot_data=snapshot_data,
        update_uri=update_uri,
        today_door=today_door,
        today_opened=today_opened,
    )


def resolve_egress() -> Optional[Any]:
    """Resolve the single fixed Taiwan residential egress.

    Falls back to the NodeSeek/GLaDOS sing-box tunnel when BERO_HOST_PROXY is
    not set.  Missing egress is a hard failure by default: silently going
    direct would both violate the requirement and mask proxy faults.
    """
    endpoints = get_task_proxy_endpoints("bero_host")
    if not endpoints:
        endpoints = get_task_proxy_endpoints("nodeseek") or get_task_proxy_endpoints("glados")
    if endpoints:
        return endpoints[0]
    if _bool_env("BERO_HOST_ALLOW_DIRECT"):
        print("⚠️ 未配置 BERO_HOST 代理出口，按 BERO_HOST_ALLOW_DIRECT=1 直连出网")
        return None
    raise RuntimeError(
        "未找到 BERO_HOST 代理出口（BERO_HOST_PROXY / BERO_HOST_PROXIES / "
        "BERO_HOST_BACKUP_PROXIES，或工作流注入的 NODESEEK/GLADOS 台湾出口）；"
        "本机直连排查请设 BERO_HOST_ALLOW_DIRECT=1"
    )


def build_http(egress: Optional[Any]) -> Http:
    # follow_redirects=False: urllib's redirect handler would re-send Cookie /
    # Origin / X-Livewire to whatever Location the server returns, without
    # re-checking the update_uri allow-list — a cross-host redirect would leak
    # the session cookie and turn the fixed egress into an open proxy. The live
    # flow returns 200 directly; a 3xx is surfaced as a real HTTP status and
    # handled as a failure (e.g. session expired → login redirect).
    return Http(
        follow_redirects=False,
        proxy=egress or "",
        task_name="bero_host",
        infer_proxy=bool(egress),
    )


def _page_headers(cookie: str, ua: str) -> Dict[str, str]:
    return {
        "Cookie": cookie,
        "User-Agent": ua,
        "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
        "Accept-Language": "de-DE,de;q=0.9,en;q=0.7",
        "Referer": ADVENT_URL,
        "Origin": ORIGIN,
    }


def _livewire_headers(ua: str) -> Dict[str, str]:
    """Headers for the Livewire update POST.

    Deliberately does NOT set a Cookie header. The server re-issues
    `laravel-session` and `XSRF-TOKEN` on the advent-page GET (the user's cookie
    is stale), and the HTTP client's cookie jar keeps exactly those values. A
    hand-written Cookie header is sent verbatim and overrides the jar, so the
    POST then carries the stale session while the CSRF token comes from the
    freshly issued one — Laravel rejects that mismatch with 419
    ("Deine Sitzung ist abgelaufen", 2026-12-03), confirmed by re-probing with
    and without the header. Letting the jar supply the cookies makes the
    request consistent with the page it was parsed from.
    """
    return {
        "User-Agent": ua,
        "Accept": "*/*",
        "Accept-Language": "de-DE,de;q=0.9,en;q=0.7",
        "Content-Type": "application/json",
        "Origin": ORIGIN,
        "Referer": ADVENT_URL,
        "X-Livewire": "1",
    }


def _response_opened_door(payload: Any) -> Optional[int]:
    if not isinstance(payload, dict):
        return None
    components = payload.get("components")
    if not isinstance(components, list) or not components:
        return None
    comp = components[0]
    if not isinstance(comp, dict):
        return None
    snapshot = comp.get("snapshot")
    if not isinstance(snapshot, str):
        return None
    try:
        parsed = json.loads(snapshot)
    except (TypeError, ValueError):
        return None
    data = parsed.get("data") if isinstance(parsed, dict) else None
    if not isinstance(data, dict):
        return None
    return _as_int(data.get("openedDoor"))


def _response_dispatched(payload: Any, event: str) -> bool:
    if not isinstance(payload, dict):
        return False
    components = payload.get("components")
    if not isinstance(components, list) or not components:
        return False
    comp = components[0]
    effects = comp.get("effects") if isinstance(comp, dict) else None
    dispatches = effects.get("dispatches") if isinstance(effects, dict) else None
    if not isinstance(dispatches, list):
        return False
    return any(isinstance(d, dict) and d.get("name") == event for d in dispatches)


def checkin_account(
    idx: int,
    total: int,
    cookie: str,
    egress: Optional[Any],
    http: Optional[Any] = None,
) -> bool:
    """Run one account. Returns True for success/already/no-door, False for a
    protocol-level failure.  Unexpected exceptions bubble up to the caller.
    """
    cookie = (cookie or "").strip()
    if not cookie:
        print(f"[{idx}/{total}] 👤 账号: #{idx}")
        print("❌ 签到失败：Cookie 为空")
        return False

    ua = UA_POOL[(idx - 1) % len(UA_POOL)]
    client = http or build_http(egress)
    print(f"[{idx}/{total}] 👤 账号: #{idx}")

    page_resp = client.request("GET", ADVENT_URL, headers=_page_headers(cookie, ua))
    if page_resp.code != 200:
        print(f"❌ 签到失败：活动页 HTTP {page_resp.code}")
        return False

    try:
        page = parse_advent_page(page_resp.text)
    except ValueError as exc:
        print(f"❌ 签到失败：{_safe_reason(exc)}")
        return False

    if page.today_door is None:
        print("✅ 今日无门（活动未开始或已结束）")
        return True

    door = page.today_door
    if page.today_opened:
        print(f"✅ 今日已开启第 {door} 扇门")
        return True

    opened_now = _as_int(page.snapshot_data.get("openedDoor"))
    if opened_now == door:
        print(f"✅ 今日已开启第 {door} 扇门")
        return True

    payload = {
        "_token": page.csrf,
        "components": [
            {
                # Pass the page snapshot through verbatim (HTML-unescaped):
                # re-serialising it can change field order and invalidate the
                # Livewire checksum.
                "snapshot": page.snapshot_raw,
                "updates": {},
                "calls": [
                    {
                        "method": "openDoor",
                        "params": [door],
                        "metadata": {},
                    }
                ],
            }
        ],
    }

    resp = client.request(
        "POST",
        page.update_uri,
        headers=_livewire_headers(ua),
        json_data=payload,
    )
    if resp.code != 200:
        print(f"❌ 签到失败：Livewire HTTP {resp.code}")
        if _bool_env("BERO_HOST_DEBUG"):
            # Diagnostic only: 419 usually means CSRF/session mismatch, and the
            # response body is the only way to tell which. Redacted before
            # printing because the page may echo cookies or tokens.
            print(f"[DEBUG] csrf_len={len(page.csrf)} uri={page.update_uri}")
            print(f"[DEBUG] resp: {_safe_reason(resp.text)}")
        return False

    body = resp.json(default=None)
    if body is None:
        print("❌ 签到失败：Livewire 响应不是有效 JSON")
        return False

    opened = _response_opened_door(body)
    if opened != door:
        got = "无" if opened is None else str(opened)
        print(f"❌ 签到失败：服务端未确认开门（openedDoor={got}，期望 {door}）")
        return False

    if not _response_dispatched(body, OPENED_EVENT):
        print(f"⚠️ 服务端状态已更新但未返回 {OPENED_EVENT} 事件，按成功处理")
    print(f"🎉 已开启第 {door} 扇门")
    return True


def main() -> None:
    cookies = env_seq("bero_host_", "COOKIE", required=False, with_index=True)
    cookies = [(idx, cookie.strip()) for idx, cookie in cookies if cookie.strip()]
    if not cookies:
        raise RuntimeError("未检测到 Bero-Host 登录凭据，请配置 bero_host_COOKIE_1")
    if len(cookies) > MAX_ACCOUNTS:
        raise RuntimeError(
            f"配置了 {len(cookies)} 个账号，超过本任务上限 {MAX_ACCOUNTS}；"
            "请拆分到多台 runner 或精简账号数（超限会因 20-60s 错峰超出任务超时）"
        )

    egress = resolve_egress()
    if egress is not None:
        print(f"出口: {getattr(egress, 'display_name', '台湾家宽')}")
    else:
        print("出口: 直连（BERO_HOST_ALLOW_DIRECT=1）")

    total = len(cookies)
    ok = 0
    for pos, (idx, cookie) in enumerate(cookies):
        if pos > 0:
            time.sleep(random.uniform(*ACCOUNT_STAGGER_SEC))
        try:
            if checkin_account(idx, total, cookie, egress):
                ok += 1
        except Exception as exc:  # report and continue with remaining accounts
            print(f"❌ 账号 #{idx} 签到失败：{_safe_reason(exc)}")

    print(f"成功 {ok}/{total}")
    if ok < total:
        raise RuntimeError(f"{total - ok} 个账号签到失败")


if __name__ == "__main__":
    main_guard(main)
