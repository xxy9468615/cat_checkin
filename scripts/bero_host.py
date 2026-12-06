"""BERO HOST advent calendar daily check-in (multi-account).

The activity is a Laravel Livewire page.  A check-in is the Livewire action
``openDoor(<today's door>)``; success is confirmed by the returned component
snapshot changing ``openedDoor`` to that door.  Prize text is display-only and
never participates in success detection.

Credentials are read from ``bero_host_COOKIE_1..N`` (case variants are handled
by ``env_seq``).  All requests must leave through the fixed Taiwan residential
egress injected by CI (``BERO_HOST_PROXY``) unless explicitly opted out for
local debugging with ``BERO_HOST_ALLOW_DIRECT=1``.

Prize extraction is configured by ``BERO_HOST_PRIZE_FIELDS`` (comma separated
dot paths) and ``BERO_HOST_PRIZE_MAX_LEN``; invalid values fail before any
network request.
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
from typing import Any, Dict, List, Optional, Sequence, Tuple
from urllib.parse import urljoin, urlparse

BASE_DIR = Path(__file__).resolve().parent
ROOT_DIR = BASE_DIR.parent
if str(BASE_DIR) not in sys.path:
    sys.path.insert(0, str(BASE_DIR))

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

PRIZE_FIELDS_ENV = "BERO_HOST_PRIZE_FIELDS"
PRIZE_MAX_LEN_ENV = "BERO_HOST_PRIZE_MAX_LEN"
DEFAULT_PRIZE_MAX_LEN = 160
MAX_PRIZE_DEPTH = 3
_FIELD_PATH_PATTERN = r"[A-Za-z_][A-Za-z0-9_]*(?:\.[A-Za-z_][A-Za-z0-9_]*)*"
_PRICE_HINT_RE = re.compile(
    r"(?:€|\bEUR\b|\d+(?:[.,]\d+)?\s*%|rabatt|preis|gratis|geschenk|"
    r"gutschein|voucher|discount|prize|reward|gewinn)",
    re.I,
)
DEFAULT_PRIZE_FIELDS: Tuple[str, ...] = (
    "prize",
    "prizeName",
    "prize_name",
    "reward",
    "rewardName",
    "reward_name",
    "gift",
    "giftName",
    "award",
    "awardName",
    "title",
    "name",
    "label",
    "message",
    "description",
    "price",
    "priceAmount",
    "price_amount",
    "amount",
    "currency",
)
SAFE_PRIZE_VALUE_KEYS = frozenset(
    field.casefold()
    for field in DEFAULT_PRIZE_FIELDS
) | {"text", "value"}

UA_POOL: Tuple[str, ...] = (
    "Mozilla/5.0 (Linux; Android 16; Pixel 10) AppleWebKit/537.36 "
    "(KHTML, like Gecko) Chrome/158.0.0.0 Mobile Safari/537.36",
    "Mozilla/5.0 (Linux; Android 15; SM-S928B) AppleWebKit/537.36 "
    "(KHTML, like Gecko) Chrome/157.0.0.0 Mobile Safari/537.36",
    "Mozilla/5.0 (Linux; Android 14; Pixel 8) AppleWebKit/537.36 "
    "(KHTML, like Gecko) Chrome/156.0.0.0 Mobile Safari/537.36",
)

ACCOUNT_STAGGER_SEC = (20.0, 60.0)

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
    return redact_pii(sanitize_snippet(str(text), None))[:limit]


def prize_config() -> Tuple[Tuple[str, ...], int]:
    """Return the configured prize field paths and per-text length limit.

    Invalid configuration raises ``RuntimeError`` before any request is made.
    Completely empty ``BERO_HOST_PRIZE_FIELDS`` disables named-field
    extraction while leaving the HTML fallback available.
    """
    raw_fields = os.getenv(PRIZE_FIELDS_ENV)
    if raw_fields is None:
        fields: Sequence[str] = DEFAULT_PRIZE_FIELDS
    else:
        parsed: List[str] = []
        for item in raw_fields.split(","):
            item = item.strip()
            if not item:
                continue
            if not re.fullmatch(_FIELD_PATH_PATTERN, item):
                raise RuntimeError(f"{PRIZE_FIELDS_ENV} 配置无效: {item!r}")
            parsed.append(item)
        fields = parsed

    seen: set[str] = set()
    unique_fields: List[str] = []
    for field in fields:
        key = field.casefold()
        if key in seen:
            continue
        seen.add(key)
        unique_fields.append(field)

    raw_limit = os.getenv(PRIZE_MAX_LEN_ENV)
    if raw_limit is None or not raw_limit.strip():
        max_len = DEFAULT_PRIZE_MAX_LEN
    else:
        try:
            max_len = int(raw_limit.strip())
        except ValueError as exc:
            raise RuntimeError(f"{PRIZE_MAX_LEN_ENV} 配置无效: {raw_limit!r}") from exc
        if max_len <= 0:
            raise RuntimeError(f"{PRIZE_MAX_LEN_ENV} 配置无效: {raw_limit!r}")

    return tuple(unique_fields), max_len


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

    The Cookie header is intentionally absent. The server re-issues
    ``laravel-session`` and ``XSRF-TOKEN`` on the advent-page GET, and the HTTP
    client's cookie jar keeps exactly those values. A hand-written Cookie header
    overrides the jar and pairs the stale session with the fresh CSRF token,
    which Laravel rejects with HTTP 419.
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


def _snapshot_data_from_component(comp: Any) -> Dict[str, Any]:
    if not isinstance(comp, dict):
        return {}
    snapshot = comp.get("snapshot")
    if not isinstance(snapshot, str):
        return {}
    try:
        parsed = json.loads(snapshot)
    except (TypeError, ValueError):
        return {}
    data = parsed.get("data") if isinstance(parsed, dict) else None
    return data if isinstance(data, dict) else {}


def _response_opened_door(payload: Any) -> Optional[int]:
    if not isinstance(payload, dict):
        return None
    components = payload.get("components")
    if not isinstance(components, list) or not components:
        return None
    return _as_int(_snapshot_data_from_component(components[0]).get("openedDoor"))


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


def _response_debug_shape(payload: Any) -> str:
    if not isinstance(payload, dict):
        return "invalid"
    components = payload.get("components")
    if not isinstance(components, list) or not components or not isinstance(components[0], dict):
        return "components=0"
    comp = components[0]
    data = _snapshot_data_from_component(comp)
    effects = comp.get("effects") if isinstance(comp.get("effects"), dict) else {}
    dispatches = effects.get("dispatches") if isinstance(effects, dict) else []
    names: List[str] = []
    param_keys: set[str] = set()
    if isinstance(dispatches, list):
        for dispatch in dispatches:
            if not isinstance(dispatch, dict):
                continue
            name = dispatch.get("name")
            if isinstance(name, str):
                names.append(name)
            params = dispatch.get("params")
            if isinstance(params, dict):
                param_keys.update(str(key) for key in params)
    html_len = len(effects.get("html")) if isinstance(effects.get("html"), str) else 0
    return (
        f"opened={_as_int(data.get('openedDoor'))} "
        f"data_keys={','.join(sorted(str(key) for key in data))} "
        f"effect_keys={','.join(sorted(str(key) for key in effects))} "
        f"dispatches={','.join(names)} "
        f"param_keys={','.join(sorted(param_keys))} "
        f"html_len={html_len}"
    )


def _prize_text(value: Any, limit: int) -> str:
    if isinstance(value, bool) or value is None or isinstance(value, (dict, list)):
        return ""
    if isinstance(value, float) and not math.isfinite(value):
        return ""
    text = html.unescape(str(value))
    text = re.sub(r"<[^>]+>", " ", text)
    text = html.unescape(text)
    text = re.sub(r"\s+", " ", text).strip()
    if not text:
        return ""
    return _safe_reason(text, limit)


def _value_texts(value: Any, depth: int, limit: int) -> List[str]:
    if depth < 0 or value is None or isinstance(value, bool):
        return []
    if isinstance(value, (str, int, float)):
        text = _prize_text(value, limit)
        return [text] if text else []
    if isinstance(value, list):
        texts: List[str] = []
        for item in value:
            texts.extend(_value_texts(item, depth - 1, limit))
        return texts
    if isinstance(value, dict):
        texts = []
        for key, item in value.items():
            if str(key).casefold() not in SAFE_PRIZE_VALUE_KEYS:
                continue
            texts.extend(_value_texts(item, depth - 1, limit))
        return texts
    return []


def _collect_field_values(
    node: Any,
    path: Tuple[str, ...],
    depth: int,
    limit: int,
    out: List[str],
) -> None:
    if depth < 0 or not path:
        return
    if isinstance(node, dict):
        for key, value in node.items():
            if str(key).casefold() == path[0]:
                if len(path) == 1:
                    out.extend(_value_texts(value, depth, limit))
                else:
                    _collect_field_values(value, path[1:], depth - 1, limit, out)
        for value in node.values():
            if isinstance(value, (dict, list)):
                _collect_field_values(value, path, depth - 1, limit, out)
    elif isinstance(node, list):
        for item in node:
            _collect_field_values(item, path, depth - 1, limit, out)


def _dedupe_texts(values: Sequence[str]) -> List[str]:
    seen: set[str] = set()
    unique: List[str] = []
    for value in values:
        text = (value or "").strip()
        if not text:
            continue
        key = text.casefold()
        if key in seen:
            continue
        seen.add(key)
        unique.append(text)
    return unique


def _named_prizes(data: Any, door: int, fields: Sequence[str], limit: int) -> List[str]:
    collected: List[str] = []
    for field in fields:
        path = tuple(part.casefold() for part in field.split("."))
        _collect_field_values(data, path, MAX_PRIZE_DEPTH, limit, collected)
    blocked = {str(door).casefold(), OPENED_EVENT.casefold(), "openeddoor"}
    return _dedupe_texts([text for text in collected if text.casefold() not in blocked])


def _html_note(raw_html: Any, limit: int) -> str:
    if not isinstance(raw_html, str) or not raw_html:
        return ""
    text = re.sub(r"<(script|style)\b[^>]*>.*?</\1\s*>", " ", raw_html[:50000], flags=re.I | re.S)
    text = re.sub(r"<[^>]+>", " ", text)
    text = html.unescape(text)
    text = re.sub(r"\s+", " ", text).strip()
    if not text:
        return ""
    text = redact_pii(sanitize_snippet(text, None))
    chunks: List[str] = []
    for match in _PRICE_HINT_RE.finditer(text):
        start = max(0, match.start() - 60)
        end = min(len(text), match.end() + 90)
        chunk = text[start:end].strip()
        if chunk:
            chunks.append(chunk)
        if len(chunks) >= 2:
            break
    if not chunks:
        return ""
    return _prize_text(" · ".join(_dedupe_texts(chunks)), limit)


def _response_prizes(
    payload: Any,
    door: int,
    fields: Sequence[str],
    limit: int,
) -> Tuple[List[str], List[str]]:
    if not isinstance(payload, dict):
        return [], []
    components = payload.get("components")
    if not isinstance(components, list) or not components:
        return [], []
    comp = components[0]
    if not isinstance(comp, dict):
        return [], []

    prizes = _named_prizes(_snapshot_data_from_component(comp), door, fields, limit)
    effects = comp.get("effects") if isinstance(comp.get("effects"), dict) else {}
    dispatches = effects.get("dispatches") if isinstance(effects, dict) else None
    if isinstance(dispatches, list):
        for dispatch in dispatches:
            if not isinstance(dispatch, dict) or dispatch.get("name") != OPENED_EVENT:
                continue
            params = dispatch.get("params")
            if isinstance(params, dict):
                prizes.extend(_named_prizes(params, door, fields, limit))
            elif isinstance(params, list):
                raw_texts: List[str] = []
                for item in params:
                    if isinstance(item, dict):
                        prizes.extend(_named_prizes(item, door, fields, limit))
                    elif isinstance(item, (str, int, float)):
                        raw_texts.append(_prize_text(item, limit))
                prizes.extend(text for text in raw_texts if text and text.casefold() != str(door))
    prizes = _dedupe_texts(prizes)

    notes: List[str] = []
    if not prizes:
        note = _html_note(effects.get("html"), limit)
        if note:
            notes.append(note)
    return prizes, notes


def _format_prize_suffix(prizes: Sequence[str], notes: Sequence[str]) -> str:
    if prizes:
        return " · 🎁 奖品：" + "；".join(prizes)
    if notes:
        return " · 服务端说明：" + "；".join(notes)
    return ""


def _already_open_line(
    page: AdventPage,
    door: int,
    fields: Sequence[str],
    limit: int,
) -> str:
    prizes = _named_prizes(page.snapshot_data, door, fields, limit)
    return f"✅ 今日已开启第 {door} 扇门{_format_prize_suffix(prizes, [])}"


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
    fields, prize_limit = prize_config()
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
        print(_already_open_line(page, door, fields, prize_limit))
        return True

    opened_now = _as_int(page.snapshot_data.get("openedDoor"))
    if opened_now == door:
        print(_already_open_line(page, door, fields, prize_limit))
        return True

    payload = {
        "_token": page.csrf,
        "components": [
            {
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
            print(f"[DEBUG] csrf_len={len(page.csrf)} uri={page.update_uri}")
            print(f"[DEBUG] resp: {_safe_reason(resp.text)}")
        return False

    body = resp.json(default=None)
    if body is None:
        print("❌ 签到失败：Livewire 响应不是有效 JSON")
        return False

    if _bool_env("BERO_HOST_DEBUG"):
        print(f"[DEBUG] resp_shape: {_response_debug_shape(body)}")

    opened = _response_opened_door(body)
    if opened != door:
        got = "无" if opened is None else str(opened)
        print(f"❌ 签到失败：服务端未确认开门（openedDoor={got}，期望 {door}）")
        return False

    if not _response_dispatched(body, OPENED_EVENT):
        print(f"⚠️ 服务端状态已更新但未返回 {OPENED_EVENT} 事件，按成功处理")
    prizes, notes = _response_prizes(body, door, fields, prize_limit)
    print(f"🎉 已开启第 {door} 扇门{_format_prize_suffix(prizes, notes)}")
    return True


def main() -> None:
    prize_config()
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
        except Exception as exc:
            print(f"❌ 账号 #{idx} 签到失败：{_safe_reason(exc)}")

    print(f"成功 {ok}/{total}")
    if ok < total:
        raise RuntimeError(f"{total - ok} 个账号签到失败")


if __name__ == "__main__":
    main_guard(main)
