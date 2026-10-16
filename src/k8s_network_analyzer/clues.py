"""Network string candidates, with byte provenance and no DNS/network queries."""

import hashlib
import ipaddress
import re
from urllib.parse import urlsplit, urlunsplit

URL = re.compile(r"\b[a-zA-Z][a-zA-Z0-9+.-]{1,15}://[^\s\"'<>]+")
TOKEN = re.compile(
    r"(?<![\w.:-])(?:\[[0-9a-fA-F:.%]+\](?::\d{1,5})?"
    r"|[0-9a-fA-F:]*:[0-9a-fA-F:.%]+"
    r"|[a-zA-Z0-9_][a-zA-Z0-9_.:%-]*)(?![\w.:-])"
)
CONFIG = re.compile(
    r"""(?<![\w])(?:["']?)([a-zA-Z_][a-zA-Z0-9_.-]{0,127})(?:["']?)"""
    r"""\s*[:=]\s*["']?([^\s"'<>;,}]+)"""
)
NETWORK_KEY = re.compile(
    r"(?:^|[_.-])(?:host|hostname|port|url|uri|endpoint|service|service_name|"
    r"server|address|addr|dsn|brokers|bootstrap_servers)$",
    re.I,
)
DEFAULT_PORTS = {"http": 80, "https": 443, "ws": 80, "wss": 443}


def host_value(text, *, short=False):
    text = text.rstrip(".").lower()
    try:
        return str(ipaddress.ip_address(text)), "ip"
    except ValueError:
        pass
    if not text or len(text) > 253 or (not short and "." not in text):
        return None
    labels = text.split(".")
    if any(not re.fullmatch(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?", label) for label in labels):
        return None
    if not re.search(r"[a-z]", labels[-1]):
        return None
    return text, "domain"


def endpoint_value(text, *, short=False):
    text = text.rstrip(",;)")
    if text.startswith("["):
        match = re.fullmatch(r"\[([^\]]+)\](?::(\d{1,5}))?", text)
        if not match:
            return None
        host, port = match.groups()
    elif text.count(":") == 1:
        host, port = text.rsplit(":", 1)
        if not port.isdigit() or len(port) > 5:
            return None
    else:
        host, port = text, None
    value = host_value(host, short=short)
    if value is None or (port is not None and not 0 < int(port) < 65536):
        return None
    return {
        "host": value[0],
        "host_kind": value[1],
        "port": int(port) if port is not None else None,
    }


def url_value(text):
    try:
        parts = urlsplit(text.rstrip(",;)"))
        host = host_value(parts.hostname or "", short=True)
        port = parts.port
        if host is None or (port is not None and not 0 < port < 65536):
            return None
        display_host = f"[{host[0]}]" if ":" in host[0] else host[0]
        netloc = display_host + (f":{port}" if port is not None else "")
        # Credentials/query/fragment are not needed for the peer clue; original bytes stay in core.
        value = urlunsplit((parts.scheme, netloc, parts.path, "", ""))
        return {
            "value": value,
            "host": host[0],
            "host_kind": host[1],
            "port": port if port is not None else DEFAULT_PORTS.get(parts.scheme),
            "port_source": "explicit" if port is not None else "scheme_default",
            "scheme": parts.scheme,
            "redacted_components": bool(
                parts.username or parts.password or parts.query or parts.fragment
            ),
        }
    except ValueError:
        return None


def extract(data: bytes):
    text = data.decode("ascii")
    occupied, found = [], set()

    def result(kind, start, end, values):
        key = (kind, start, end)
        if key in found:
            return None
        found.add(key)
        return {
            "kind": kind,
            "string_offset": start,
            "byte_length": end - start,
            "bytes_sha256": hashlib.sha256(data[start:end]).hexdigest(),
            "interpretation": "memory_string_candidate",
            **values,
        }

    for match in URL.finditer(text):
        occupied.append(match.span())
        values = url_value(match.group())
        if values:
            yield result("url", *match.span(), values)
    for match in CONFIG.finditer(text):
        key, value = match.groups()
        if not NETWORK_KEY.search(key):
            continue
        # Do not mistake '=' inside a URL's query for an independent configuration setting.
        if any(start <= match.start() < end for start, end in occupied):
            continue
        values = url_value(value) if "://" in value else endpoint_value(value, short=True)
        lower = key.lower()
        if (
            lower.endswith("port")
            and value.isdigit()
            and len(value) <= 5
            and 0 < int(value) < 65536
        ):
            values = {"port": int(value), "value": value}
        elif values and "://" not in value and re.search(r"(?:^|[_.-])service(?:_name)?$", lower):
            values = {"value": value, "service_name": value}
        elif values:
            values = dict(values, value=values.get("value", value))
        if values:
            yield result("config", *match.span(2), {"key": key, **values})
    for match in TOKEN.finditer(text):
        if any(start <= match.start() < end for start, end in occupied):
            continue
        value = match.group().rstrip(".")
        values = endpoint_value(value)
        if values:
            kind = "endpoint" if values["port"] is not None else values["host_kind"]
            yield result(
                kind, match.start(), match.start() + len(value), {"value": value, **values}
            )
