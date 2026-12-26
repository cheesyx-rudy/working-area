#!/usr/bin/env python3
"""Build the extensionless AeryxMIX Happ/Xray JSON-array subscription.

No connectivity, tunnel, latency, DNS, blocklist, Core, Xray, or sing-box
validation is performed. This only retrieves feeds, extracts supported entries,
converts them to Xray outbounds, and groups them by service and location.
"""
from __future__ import annotations

import base64
import copy
import gzip
import hashlib
import json
import re
import sys
import time
import urllib.request
from collections import Counter, OrderedDict
from datetime import datetime, timezone
from concurrent.futures import ThreadPoolExecutor, as_completed
from pathlib import Path
from urllib.parse import parse_qs, unquote, urlsplit

import yaml
from babel import Locale

ROOT = Path(__file__).resolve().parent
SOURCE_TEXT_FILE = ROOT / "sourcet.txt"
SOURCES_FILE = ROOT / "mix-sources.json"  # Generated automatically from sourcet.txt.
TEMPLATE_FILE = ROOT / "mix-profile-template.json"
OUTPUT_FILE = ROOT / "AeryxMIX"  # No extension by design.
REPORT_FILE = ROOT / "AeryxMIX.metadata.json"
MAX_BYTES = 20 * 1024 * 1024
TIMEOUT = 25
SCHEMES = ("vless", "vmess", "trojan", "ss", "hysteria2", "hy2", "socks", "socks5", "http", "https")
URI_RE = re.compile(r"(?i)(?:" + "|".join(SCHEMES) + r")://[^\s\"'<>]+")
FLAG_BASE = 0x1F1E6
RU = dict(Locale.parse("ru").territories)
EN = dict(Locale.parse("en").territories)
NAME_TO_CODE: dict[str, str] = {}
for _code, _name in RU.items():
    if len(_code) == 2:
        NAME_TO_CODE[_name.casefold()] = _code
for _code, _name in EN.items():
    if len(_code) == 2:
        NAME_TO_CODE[_name.casefold()] = _code
NAME_TO_CODE.update({"россия": "RU", "russia": "RU", "сша": "US", "usa": "US",
                     "uk": "GB", "великобритания": "GB", "нидерланды": "NL",
                     "голландия": "NL", "юар": "ZA", "оаэ": "AE", "чехия": "CZ",
                     "южная корея": "KR", "европа": "EU"})
DISPLAY = {"US": "США", "GB": "Великобритания", "ZA": "ЮАР", "AE": "ОАЭ", "KR": "Южная Корея"}


def _display(code: str, fallback: str = "") -> str:
    return "Европа" if code == "EU" else DISPLAY.get(code, RU.get(code, fallback or code))


def _decode_b64(value: str) -> str:
    compact = "".join(value.strip().split()).replace("-", "+").replace("_", "/")
    raw = base64.b64decode(compact + "=" * (-len(compact) % 4), validate=True)
    return raw.decode("utf-8-sig")


def _text_layers(text: str) -> list[str]:
    layers, current = [text], text.strip()
    for _ in range(3):
        compact = "".join(current.split())
        if len(compact) < 24 or not re.fullmatch(r"[A-Za-z0-9_+/-]+={0,2}", compact):
            break
        try:
            decoded = _decode_b64(compact)
        except Exception:
            break
        if decoded.strip() == current:
            break
        layers.append(decoded)
        current = decoded.strip()
    return layers


def _clean_uri(value: str) -> str:
    return value.strip().strip("\"'<>[]{}(),;").rstrip(".,;\"'<>]")


def _flag_code(label: str) -> str | None:
    for match in re.finditer(r"[\U0001F1E6-\U0001F1FF]{2}", label):
        code = "".join(chr(ord(ch) - FLAG_BASE + 65) for ch in match.group(0))
        if code == "EU" or code in RU:
            return code
    return None


def _country(label: str, host: str = "") -> str:
    label = unquote(label or "").strip()
    code = _flag_code(label)
    if code:
        return _display(code)
    low = label.casefold()
    for name in sorted(NAME_TO_CODE, key=len, reverse=True):
        if re.search(r"(?<![\w])" + re.escape(name) + r"(?![\w])", low):
            return _display(NAME_TO_CODE[name], name.title())
    try:
        suffix = (urlsplit("//" + host).hostname or host).rsplit(".", 1)[-1].lower()
        code = {"uk": "GB"}.get(suffix, suffix.upper())
        if len(code) == 2 and code in RU:
            return _display(code)
    except Exception:
        pass
    return "Неизвестная локация"


def _flag_for_location(location: str) -> str:
    """Return a regional-indicator flag for a Russian country label."""
    if location == "Европа":
        return "🇪🇺"
    if location == "Неизвестная локация":
        return "🏳️"
    code = None
    low = location.casefold().strip()
    for name, candidate in NAME_TO_CODE.items():
        if name == low:
            code = candidate
            break
    if not code:
        for candidate, russian_name in RU.items():
            if russian_name.casefold() == low:
                code = candidate
                break
    if not code or len(code) != 2 or code not in RU:
        return "🏳️"
    return "".join(chr(0x1F1E6 + ord(char) - 65) for char in code)


def _first(query: dict[str, list[str]], key: str, default: str = "") -> str:
    values = query.get(key, [])
    return str(values[0]) if values else default


def _parse_vmess(uri: str) -> tuple[dict, str, str]:
    parsed = urlsplit(uri)
    payload = json.loads(_decode_b64(unquote(parsed.netloc + parsed.path)))
    host, port, uid = str(payload.get("add") or ""), int(payload.get("port") or 0), str(payload.get("id") or "")
    if not host or not (1 <= port <= 65535) or not uid:
        raise ValueError("VMess address, port, or UUID missing")
    network = str(payload.get("net") or "tcp").lower()
    stream = {"network": network}
    if str(payload.get("tls") or "").lower() in {"tls", "true", "1"}:
        tls = {"serverName": str(payload.get("sni") or host)}
        if payload.get("fp"):
            tls["fingerprint"] = str(payload["fp"])
        stream.update({"security": "tls", "tlsSettings": tls})
    if network == "ws":
        ws = {"path": str(payload.get("path") or "/")}
        if payload.get("host"):
            ws["headers"] = {"Host": str(payload["host"])}
        stream["wsSettings"] = ws
    elif network == "grpc":
        stream["grpcSettings"] = {"serviceName": str(payload.get("path") or payload.get("serviceName") or "")}
    elif network in {"xhttp", "httpupgrade"}:
        key = "xhttpSettings" if network == "xhttp" else "httpupgradeSettings"
        opts = {"path": str(payload.get("path") or "/")}
        if payload.get("host"):
            opts["host"] = str(payload["host"])
        stream[key] = opts
    user = {"id": uid, "alterId": int(payload.get("aid") or 0), "security": str(payload.get("scy") or "auto"), "level": 8}
    out = {"tag": "proxy", "protocol": "vmess", "settings": {"vnext": [{"address": host, "port": port, "users": [user]}]}, "streamSettings": stream}
    return out, str(payload.get("ps") or unquote(parsed.fragment) or ""), host


def _parse_ss(uri: str) -> tuple[dict, str, str]:
    parsed = urlsplit(uri)
    host, port = parsed.hostname, parsed.port
    method = password = ""
    if parsed.username is not None and parsed.password is not None:
        method, password = unquote(parsed.username), unquote(parsed.password)
    else:
        token = (parsed.netloc or parsed.path).split("@", 1)[0]
        decoded = _decode_b64(unquote(token))
        if "@" in decoded:
            credentials, server = decoded.rsplit("@", 1)
            method, password = credentials.split(":", 1)
            hp = urlsplit("//" + server)
            host, port = hp.hostname, hp.port
        elif ":" in decoded:
            method, password = decoded.split(":", 1)
    if not host or not port or not method or not password:
        raise ValueError("Shadowsocks fields missing")
    out = {"tag": "proxy", "protocol": "shadowsocks", "settings": {"servers": [{"address": host, "port": int(port), "method": method, "password": password}]}}
    return out, unquote(parsed.fragment), host


def _parse_uri(uri: str) -> tuple[dict, str, str]:
    parsed = urlsplit(uri)
    scheme = parsed.scheme.lower()
    if scheme == "vmess":
        return _parse_vmess(uri)
    if scheme == "ss":
        return _parse_ss(uri)
    query = parse_qs(parsed.query, keep_blank_values=True)
    host = parsed.hostname or ""
    port = parsed.port or 0
    if not host or not (1 <= port <= 65535):
        raise ValueError("host or port missing")
    label = unquote(parsed.fragment or "")
    network = _first(query, "type", _first(query, "network", "tcp")).lower()
    network = {"http-upgrade": "httpupgrade", "h2": "http", "splithttp": "xhttp"}.get(network, network)
    if network not in {"tcp", "ws", "grpc", "httpupgrade", "xhttp", "http", "kcp"}:
        raise ValueError("unsupported transport: " + network)
    security = _first(query, "security", "none").lower()
    stream: dict = {"network": network}
    if security == "reality":
        reality = {"serverName": _first(query, "sni", host), "fingerprint": _first(query, "fp", "chrome"),
                   "publicKey": _first(query, "pbk"), "shortId": _first(query, "sid")}
        if _first(query, "spx"):
            reality["spiderX"] = _first(query, "spx")
        stream.update({"security": "reality", "realitySettings": reality})
    elif security == "tls" or scheme in {"trojan", "hysteria2", "hy2", "https"}:
        tls = {"serverName": _first(query, "sni", host)}
        if _first(query, "fp"):
            tls["fingerprint"] = _first(query, "fp")
        if _first(query, "alpn"):
            tls["alpn"] = [x.strip() for x in _first(query, "alpn").split(",") if x.strip()]
        stream.update({"security": "tls", "tlsSettings": tls})
    elif security not in {"", "none"}:
        raise ValueError("unsupported security: " + security)
    if network == "ws":
        ws = {"path": _first(query, "path", "/")}
        if _first(query, "host"):
            ws["headers"] = {"Host": _first(query, "host")}
        stream["wsSettings"] = ws
    elif network == "grpc":
        stream["grpcSettings"] = {"serviceName": _first(query, "serviceName", _first(query, "path"))}
        if _first(query, "authority"):
            stream["grpcSettings"]["authority"] = _first(query, "authority")
    elif network in {"xhttp", "httpupgrade"}:
        key = "xhttpSettings" if network == "xhttp" else "httpupgradeSettings"
        opts = {"path": _first(query, "path", "/")}
        if _first(query, "mode") and network == "xhttp":
            opts["mode"] = _first(query, "mode")
        if _first(query, "host"):
            opts["host"] = _first(query, "host")
        if network == "xhttp" and _first(query, "extra"):
            try:
                extra = json.loads(_first(query, "extra"))
            except Exception:
                extra = None
            # Xray requires xhttpSettings.extra to be an object; a raw string makes
            # the whole profile invalid, so malformed values are dropped.
            if isinstance(extra, dict):
                opts["extra"] = extra
        stream[key] = opts
    elif network == "http":
        opts = {"path": _first(query, "path", "/")}
        if _first(query, "host"):
            opts["host"] = [_first(query, "host")]
        stream["httpSettings"] = opts
    if security in {"", "none"} and scheme not in {"trojan", "hysteria2", "hy2", "https"}:
        stream.pop("security", None)
    if scheme == "vless":
        user = {"id": unquote(parsed.username or ""), "encryption": _first(query, "encryption", "none"), "level": 8}
        if _first(query, "flow"):
            user["flow"] = _first(query, "flow")
        if not user["id"]:
            raise ValueError("VLESS UUID missing")
        out = {"tag": "proxy", "protocol": "vless", "settings": {"vnext": [{"address": host, "port": port, "users": [user]}]}, "streamSettings": stream}
    elif scheme == "trojan":
        password = unquote(parsed.username or "")
        if not password:
            raise ValueError("Trojan password missing")
        out = {"tag": "proxy", "protocol": "trojan", "settings": {"servers": [{"address": host, "port": port, "password": password}]}, "streamSettings": stream}
    elif scheme in {"hysteria2", "hy2"}:
        password = unquote(parsed.username or parsed.password or "")
        stream = {"network": "hysteria", "security": "tls", "method": "hysteria", "tlsSettings": stream.get("tlsSettings", {"serverName": host}), "hysteriaSettings": {"version": 2, "auth": password}}
        obfs, obfs_password = _first(query, "obfs"), _first(query, "obfs-password", _first(query, "obfs_password"))
        if obfs == "salamander" and obfs_password:
            stream["finalmask"] = {"udp": [{"type": "salamander", "settings": {"password": obfs_password}}]}
        out = {"tag": "proxy", "protocol": "hysteria", "settings": {"version": 2, "address": host, "port": port}, "streamSettings": stream}
    elif scheme in {"socks", "socks5", "http", "https"}:
        protocol = "socks" if scheme in {"socks", "socks5"} else "http"
        server = {"address": host, "port": port}
        if parsed.username is not None:
            server["users"] = [{"user": unquote(parsed.username), "pass": unquote(parsed.password or "")}]
        out = {"tag": "proxy", "protocol": protocol, "settings": {"servers": [server]}}
        if scheme == "https":
            out["streamSettings"] = stream
    else:
        raise ValueError("unsupported scheme: " + scheme)
    return out, label, host


def _xray_record(out: dict, label: str = "") -> tuple[dict, str, str] | None:
    protocol = str(out.get("protocol") or "").lower()
    if protocol not in {"vless", "vmess", "trojan", "shadowsocks", "socks", "http", "hysteria"}:
        return None
    copied = copy.deepcopy(out)
    copied["tag"] = "proxy"
    settings = copied.get("settings") or {}
    entries = settings.get("vnext") or settings.get("servers") or []
    host = str((entries[0] if entries else {}).get("address") or settings.get("address") or "")
    return (copied, label or str(out.get("tag") or ""), host) if host else None


def _mihomo_record(proxy: dict) -> tuple[dict, str, str] | None:
    kind = str(proxy.get("type") or "").lower()
    host, name = str(proxy.get("server") or ""), str(proxy.get("name") or "")
    try:
        port = int(proxy.get("port") or 0)
    except (TypeError, ValueError):
        return None
    if not host or not (1 <= port <= 65535):
        return None
    network = str(proxy.get("network") or "tcp").lower()
    stream: dict = {"network": network}
    if proxy.get("tls") or kind in {"trojan", "hysteria2", "hy2"}:
        tls = {"serverName": str(proxy.get("servername") or proxy.get("sni") or host)}
        if proxy.get("client-fingerprint"):
            tls["fingerprint"] = str(proxy["client-fingerprint"])
        stream.update({"security": "tls", "tlsSettings": tls})
    if network == "ws":
        ws = proxy.get("ws-opts") or {}
        stream["wsSettings"] = {"path": str(ws.get("path") or "/"), "headers": ws.get("headers") or {}}
    elif network == "grpc":
        grpc = proxy.get("grpc-opts") or {}
        stream["grpcSettings"] = {"serviceName": str(grpc.get("grpc-service-name") or grpc.get("service-name") or "")}
    elif network in {"httpupgrade", "xhttp"}:
        key = "httpupgradeSettings" if network == "httpupgrade" else "xhttpSettings"
        opts = proxy.get("http-upgrade-opts" if network == "httpupgrade" else "xhttp-opts") or {}
        stream[key] = {"path": str(opts.get("path") or "/"), **({"host": opts.get("host")} if opts.get("host") else {})}
        if network == "xhttp":
            if opts.get("mode"):
                stream[key]["mode"] = str(opts["mode"])
            extra = opts.get("extra") if isinstance(opts.get("extra"), dict) else {}
            extra = dict(extra)
            for source_key, target_key in (
                ("x-padding-bytes", "xPaddingBytes"),
                ("reuse-settings", "xmux"),
                ("no-sse-header", "noSSEHeader"),
            ):
                if source_key in opts and target_key not in extra:
                    extra[target_key] = opts[source_key]
            if extra:
                stream[key]["extra"] = extra
    if kind == "vless":
        user = {"id": str(proxy.get("uuid") or ""), "encryption": "none", "level": 8}
        if proxy.get("flow"):
            user["flow"] = str(proxy["flow"])
        out = {"tag": "proxy", "protocol": "vless", "settings": {"vnext": [{"address": host, "port": port, "users": [user]}]}, "streamSettings": stream}
        if proxy.get("reality-opts"):
            reality = proxy["reality-opts"]
            stream.update({"security": "reality", "realitySettings": {"serverName": str(proxy.get("servername") or host), "fingerprint": str(proxy.get("client-fingerprint") or "chrome"), "publicKey": str(reality.get("public-key") or ""), "shortId": str(reality.get("short-id") or "")}})
    elif kind == "vmess":
        user = {"id": str(proxy.get("uuid") or ""), "alterId": int(proxy.get("alterId") or 0), "security": str(proxy.get("cipher") or "auto"), "level": 8}
        out = {"tag": "proxy", "protocol": "vmess", "settings": {"vnext": [{"address": host, "port": port, "users": [user]}]}, "streamSettings": stream}
    elif kind == "trojan":
        out = {"tag": "proxy", "protocol": "trojan", "settings": {"servers": [{"address": host, "port": port, "password": str(proxy.get("password") or "")}]}, "streamSettings": stream}
    elif kind == "ss":
        out = {"tag": "proxy", "protocol": "shadowsocks", "settings": {"servers": [{"address": host, "port": port, "method": str(proxy.get("cipher") or ""), "password": str(proxy.get("password") or "")}]}}
    elif kind in {"socks5", "http"}:
        server = {"address": host, "port": port}
        if proxy.get("username"):
            server["users"] = [{"user": str(proxy["username"]), "pass": str(proxy.get("password") or "")}]
        out = {"tag": "proxy", "protocol": "socks" if kind == "socks5" else "http", "settings": {"servers": [server]}}
    elif kind in {"hysteria2", "hy2"}:
        stream.update({"network": "hysteria", "security": "tls", "method": "hysteria", "hysteriaSettings": {"version": 2, "auth": str(proxy.get("password") or "")}})
        out = {"tag": "proxy", "protocol": "hysteria", "settings": {"version": 2, "address": host, "port": port}, "streamSettings": stream}
    else:
        return None
    return out, name, host


def _records_from_object(obj: Any, inherited_label: str = "") -> list[tuple[dict, str, str]]:
    result: list[tuple[dict, str, str]] = []
    if isinstance(obj, list):
        ordered = sorted(obj, key=lambda x: 1 if isinstance(x, dict) and "автовыбор" in str(x.get("remarks", "")).casefold() else 0)
        for item in ordered:
            result.extend(_records_from_object(item, inherited_label))
    elif isinstance(obj, dict):
        label = str(obj.get("remarks") or obj.get("name") or obj.get("profile-title") or inherited_label)
        for out in obj.get("outbounds", []) if isinstance(obj.get("outbounds"), list) else []:
            if isinstance(out, dict):
                record = _xray_record(out, label)
                if record:
                    result.append(record)
        for proxy in obj.get("proxies", []) if isinstance(obj.get("proxies"), list) else []:
            if isinstance(proxy, dict):
                record = _mihomo_record(proxy)
                if record:
                    result.append(record)
        for key, value in obj.items():
            if key not in {"outbounds", "proxies"} and isinstance(value, (dict, list)):
                result.extend(_records_from_object(value, label))
    return result


def _extract_records(text: str) -> list[tuple[dict, str, str]]:
    result: list[tuple[dict, str, str]] = []
    seen_layers: set[str] = set()
    for layer in _text_layers(text):
        if layer in seen_layers:
            continue
        seen_layers.add(layer)
        for raw in layer.splitlines():
            line = raw.strip().lstrip("\ufeff")
            if not line or line.startswith(("#", ";", "//")):
                continue
            candidates = [_clean_uri(line)] if any(line.lower().startswith(s + "://") for s in SCHEMES) else [_clean_uri(m.group(0)) for m in URI_RE.finditer(line)]
            for uri in candidates:
                try:
                    result.append(_parse_uri(uri))
                except Exception as exc:
                    print(f"  [skip] link parse failed ({type(exc).__name__})")
        try:
            result.extend(_records_from_object(json.loads(layer)))
        except Exception:
            pass
        try:
            parsed = yaml.safe_load(layer)
            if isinstance(parsed, (dict, list)):
                result.extend(_records_from_object(parsed))
        except Exception:
            pass
    return result


def _fetch(url: str) -> tuple[str, str]:
    request = urllib.request.Request(url, headers={"User-Agent": "AeryxMIX-Parser/1.0", "Accept": "*/*", "Accept-Encoding": "gzip"})
    with urllib.request.urlopen(request, timeout=TIMEOUT) as response:
        raw = response.read(MAX_BYTES + 1)
        if len(raw) > MAX_BYTES:
            raise ValueError("feed exceeds 20 MiB")
        if response.headers.get("Content-Encoding", "").lower() == "gzip" or raw.startswith(b"\x1f\x8b"):
            raw = gzip.decompress(raw)
        if len(raw) > MAX_BYTES:
            raise ValueError("decompressed feed exceeds 20 MiB")
        return raw.decode(response.headers.get_content_charset() or "utf-8", errors="replace"), response.geturl()


def _profile(template: dict, title: str, outbounds: list[dict]) -> dict:
    profile = copy.deepcopy(template)
    profile["remarks"] = title
    items = []
    for i, original in enumerate(outbounds, 1):
        out = copy.deepcopy(original)
        out["tag"] = f"proxy-{i}"
        if out.get("protocol") in {"vless", "vmess"}:
            for server in (out.get("settings") or {}).get("vnext", []):
                for user in server.get("users", []):
                    if isinstance(user, dict):
                        user.setdefault("level", 8)
        if isinstance(out.get("streamSettings"), dict):
            sockopt = {"domainStrategy": "UseIPv4", "tcpKeepAliveIdle": 60, "tcpKeepAliveInterval": 15, "tcpNoDelay": True}
            sockopt.update(out["streamSettings"].get("sockopt") or {})
            out["streamSettings"]["sockopt"] = sockopt
        items.append(out)
    base = [x for x in profile.get("outbounds", []) if not str(x.get("tag", "")).startswith("proxy")]
    profile["outbounds"] = items + base
    profile.setdefault("burstObservatory", {})["subjectSelector"] = ["proxy"]
    balancers = profile.setdefault("routing", {}).setdefault("balancers", [])
    if not balancers:
        balancers.append({"tag": "balancer", "selector": ["proxy"], "strategy": {"type": "leastPing"}})
    else:
        balancers[0]["tag"], balancers[0]["selector"] = "balancer", ["proxy"]
        balancers[0]["strategy"] = {"type": "leastPing"}
    return profile


def _parse_source_text(text: str) -> list[dict]:
    """Parse the human-friendly [project] / URL-per-line source list."""
    merged: OrderedDict[str, dict] = OrderedDict()
    current: dict | None = None
    for line_number, raw_line in enumerate(text.splitlines(), 1):
        line = raw_line.strip().lstrip("\ufeff")
        if not line or line.startswith(("#", ";", "//")):
            continue
        if line.startswith("[") and line.endswith("]"):
            name = line[1:-1].strip()
            if not name:
                raise ValueError(f"sourcet.txt:{line_number}: project name cannot be empty")
            key = name.casefold()
            current = merged.setdefault(key, {"name": name, "urls": []})
            continue
        if current is None:
            raise ValueError(f"sourcet.txt:{line_number}: add a [project name] line before the URL")
        if not line.lower().startswith(("https://", "http://")) or any(ch.isspace() for ch in line):
            raise ValueError(f"sourcet.txt:{line_number}: expected a full http(s) URL or [project name]")
        if line not in current["urls"]:
            current["urls"].append(line)
    sources = [entry for entry in merged.values() if entry["urls"]]
    if not sources:
        raise ValueError("sourcet.txt contains no sources; use [project name] followed by one or more URLs")
    return sources


def _load_sources() -> list[dict]:
    if not SOURCE_TEXT_FILE.is_file():
        raise FileNotFoundError(f"Missing source list: {SOURCE_TEXT_FILE}")
    sources = _parse_source_text(SOURCE_TEXT_FILE.read_text(encoding="utf-8-sig"))
    generated = {"sources": sources}
    SOURCES_FILE.write_text(json.dumps(generated, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    print(f"Source list converted: {SOURCE_TEXT_FILE.name} -> {SOURCES_FILE.name}")
    return sources


def _group_records(records: list[tuple[dict, str, str]]) -> OrderedDict[str, list[dict]]:
    groups: OrderedDict[str, list[dict]] = OrderedDict()
    seen: set[str] = set()
    for out, label, host in records:
        fingerprint = json.dumps(out, ensure_ascii=False, sort_keys=True, separators=(",", ":"))
        if fingerprint in seen:
            continue
        seen.add(fingerprint)
        groups.setdefault(_country(label, host), []).append(out)
    return groups



def _write_report(report: dict) -> None:
    temp = REPORT_FILE.with_name(REPORT_FILE.name + ".tmp")
    temp.write_text(json.dumps(report, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    temp.replace(REPORT_FILE)


def _failure_report(message: str, error_type: str, started_at: str | None = None) -> None:
    _write_report({
        "report_type": "aeryxmix-build-report",
        "report_version": 1,
        "status": "failed",
        "generated_at": datetime.now(timezone.utc).isoformat(timespec="seconds").replace("+00:00", "Z"),
        "started_at": started_at,
        "error_type": error_type,
        "message": message[:500],
        "connectivity_validation_performed": False,
        "core_validation_performed": False,
        "xray_validation_performed": False,
        "note": "The MIX parser retrieves published feeds, extracts supported entries, removes duplicates within each project, and groups entries by project and location. It does not test connectivity or run Core/Xray validation.",
    })


def build() -> int:
    started_clock = time.perf_counter()
    started_at = datetime.now(timezone.utc).isoformat(timespec="seconds").replace("+00:00", "Z")
    if not TEMPLATE_FILE.is_file():
        raise FileNotFoundError(f"Missing template: {TEMPLATE_FILE}")
    template = json.loads(TEMPLATE_FILE.read_text(encoding="utf-8-sig"))
    if not isinstance(template, dict):
        raise ValueError("Profile template must be an object")

    profiles: list[dict] = []
    active_sources = total_nodes = 0
    total_extracted = feed_total = feed_successful = feed_failed = 0
    unique_protocol_counts: Counter[str] = Counter()
    source_results: list[dict] = []
    sources = _load_sources()

    for source in sources:
        name, urls = source["name"], source["urls"]
        print(f"\n=== {name} ===")
        feed_total += len(urls)
        fetched: dict[int, tuple[str, str] | Exception] = {}
        with ThreadPoolExecutor(max_workers=max(1, min(6, len(urls)))) as pool:
            futures = {pool.submit(_fetch, url): i for i, url in enumerate(urls)}
            for future in as_completed(futures):
                try:
                    fetched[futures[future]] = future.result()
                except Exception as exc:
                    fetched[futures[future]] = exc

        records: list[tuple[dict, str, str]] = []
        source_extracted = source_feed_successful = source_feed_failed = 0
        source_feed_details: list[dict] = []

        for i, url in enumerate(urls):
            result = fetched.get(i)
            if isinstance(result, Exception) or result is None:
                source_feed_failed += 1
                feed_failed += 1
                source_feed_details.append({
                    "feed_number": i + 1,
                    "status": "failed",
                    "error_type": type(result).__name__ if isinstance(result, Exception) else "MissingResult",
                })
                print(f"  [warning] feed unavailable: {url} ({type(result).__name__ if isinstance(result, Exception) else 'no result'})")
                continue

            body, final_url = result
            extracted = _extract_records(body)
            source_feed_successful += 1
            feed_successful += 1
            source_extracted += len(extracted)
            total_extracted += len(extracted)
            records.extend(extracted)
            source_feed_details.append({
                "feed_number": i + 1,
                "status": "success",
                "bytes_received": len(body.encode("utf-8")),
                "extracted_entries": len(extracted),
            })
            print(f"  [feed {i + 1}] {final_url}: {len(extracted)} extracted items")

        groups = _group_records(records)
        count = sum(map(len, groups.values()))
        source_protocols: Counter[str] = Counter()
        for nodes in groups.values():
            for node in nodes:
                protocol = str(node.get("protocol") or "unknown").lower()
                source_protocols[protocol] += 1
        unique_protocol_counts.update(source_protocols)

        source_profile_count = 0
        if count:
            active_sources += 1
            total_nodes += count
            source_profile_count = 1 + len(groups)
            profiles.append(_profile(template, f"🇪🇺 Автовыбор | {name}", [node for nodes in groups.values() for node in nodes]))
            for location in sorted(groups, key=lambda x: (x == "Неизвестная локация", x.casefold())):
                flag = _flag_for_location(location)
                profiles.append(_profile(template, f"{flag} {location} | {name}", groups[location]))
            print(f"  [ok] {count} unique entries in {len(groups)} location profiles")
        else:
            print("  [warning] no supported entries; skipping this source")

        source_results.append({
            "project": name,
            "status": "success" if count else "empty",
            "feeds_total": len(urls),
            "feeds_successful": source_feed_successful,
            "feeds_failed": source_feed_failed,
            "extracted_entries": source_extracted,
            "unique_entries_after_project_deduplication": count,
            "location_groups": len(groups),
            "profiles_created": source_profile_count,
            "protocol_unique": dict(sorted(source_protocols.items())),
            "feeds": source_feed_details,
        })

    if not profiles:
        report = {
            "report_type": "aeryxmix-build-report",
            "report_version": 1,
            "status": "failed",
            "generated_at": datetime.now(timezone.utc).isoformat(timespec="seconds").replace("+00:00", "Z"),
            "started_at": started_at,
            "duration_seconds": round(time.perf_counter() - started_clock, 3),
            "sources_total": len(sources),
            "sources_with_entries": active_sources,
            "feeds_total": feed_total,
            "feeds_successful": feed_successful,
            "feeds_failed": feed_failed,
            "extracted_entries": total_extracted,
            "unique_config_count": total_nodes,
            "profile_count": 0,
            "source_results": source_results,
            "protocol_unique": dict(sorted(unique_protocol_counts.items())),
            "connectivity_validation_performed": False,
            "core_validation_performed": False,
            "xray_validation_performed": False,
            "message": "No supported entries; the previously published AeryxMIX file was left untouched.",
        }
        _write_report(report)
        print("ERROR: no supported entries; existing AeryxMIX left untouched", file=sys.stderr)
        return 2

    payload = json.dumps(profiles, ensure_ascii=False, indent=2) + "\n"
    temp = OUTPUT_FILE.with_name(OUTPUT_FILE.name + ".tmp")
    temp.write_text(payload, encoding="utf-8")
    temp.replace(OUTPUT_FILE)

    output_bytes = OUTPUT_FILE.read_bytes()
    output_hash = hashlib.sha256(output_bytes).hexdigest()
    protocol_profile_entries: Counter[str] = Counter()
    config_entries_in_profiles = 0
    for profile in profiles:
        for outbound in profile.get("outbounds", []):
            if not isinstance(outbound, dict):
                continue
            tag = str(outbound.get("tag") or "")
            protocol = str(outbound.get("protocol") or "").lower()
            if tag.startswith("proxy") and protocol:
                protocol_profile_entries[protocol] += 1
                config_entries_in_profiles += 1

    report = {
        "report_type": "aeryxmix-build-report",
        "report_version": 1,
        "status": "success",
        "generated_at": datetime.now(timezone.utc).isoformat(timespec="seconds").replace("+00:00", "Z"),
        "started_at": started_at,
        "duration_seconds": round(time.perf_counter() - started_clock, 3),
        "sources_total": len(sources),
        "sources_with_entries": active_sources,
        "feeds_total": feed_total,
        "feeds_successful": feed_successful,
        "feeds_failed": feed_failed,
        "extracted_entries": total_extracted,
        "unique_config_count": total_nodes,
        "profile_count": len(profiles),
        "config_entries_in_profiles": config_entries_in_profiles,
        "protocol_unique": dict(sorted(unique_protocol_counts.items())),
        "protocol_profile_entries": dict(sorted(protocol_profile_entries.items())),
        "source_results": source_results,
        "output_file": OUTPUT_FILE.name,
        "output_size_bytes": len(output_bytes),
        "output_sha256": output_hash,
        "connectivity_validation_performed": False,
        "core_validation_performed": False,
        "xray_validation_performed": False,
        "note": "Extracted entries are counted before per-project deduplication. unique_config_count counts entries after deduplication within each project. config_entries_in_profiles includes repeats caused by auto-select and regional profiles. Network/Core/Xray validation is not performed by AeryxMIX.",
    }
    _write_report(report)

    print("\n=== AeryxMIX build summary ===")
    print(f"Sources with entries: {active_sources}/{len(sources)}")
    print(f"Feeds: {feed_successful}/{feed_total} successful")
    print(f"Extracted entries: {total_extracted}")
    print(f"Profiles: {len(profiles)}")
    print(f"Unique entries after project deduplication: {total_nodes}")
    print(f"Config entries in published profiles: {config_entries_in_profiles}")
    print(f"Output: {OUTPUT_FILE.name} ({len(output_bytes)} bytes)")
    print("Connectivity/Core/Xray validation: disabled")
    print("SHA-256:", output_hash)
    print("Report:", REPORT_FILE.name)
    return 0


if __name__ == "__main__":
    try:
        raise SystemExit(build())
    except SystemExit:
        raise
    except Exception as exc:
        _failure_report(str(exc), type(exc).__name__)
        raise
