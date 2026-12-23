import base64
import hashlib
import html
import json
import re
import urllib.request
from pathlib import Path
from urllib.parse import parse_qs, unquote, urlparse

import yaml

ROOT = Path(__file__).parent
OUT = ROOT / "public"
OUT.mkdir(exist_ok=True)
SUPPORTED = {"vmess", "vless", "ss", "trojan"}
TIMEOUT = 18
UA = "Mozilla/5.0 (compatible; MyProxySubscription/1.0)"


def fetch(url):
    req = urllib.request.Request(url, headers={"User-Agent": UA})
    with urllib.request.urlopen(req, timeout=TIMEOUT) as response:
        return response.read().decode("utf-8", "replace")


def decode_source(src):
    text = html.unescape(fetch(src["url"])).strip()
    if src.get("format") == "base64":
        compact = re.sub(r"\s+", "", text)
        try:
            text = base64.b64decode(compact + "=" * (-len(compact) % 4)).decode("utf-8", "replace")
        except Exception:
            pass
    return text


def parse_vmess(uri):
    raw = uri[8:]
    raw += "=" * (-len(raw) % 4)
    obj = json.loads(base64.urlsafe_b64decode(raw).decode("utf-8"))
    server, port = str(obj["add"]), int(obj["port"])
    return {
        "type": "vmess", "name": obj.get("ps") or server, "server": server, "port": port,
        "uuid": obj["id"], "alterId": int(obj.get("aid", 0)), "cipher": obj.get("scy", "auto"),
        "network": obj.get("net", "tcp"), "tls": str(obj.get("tls", "")).lower() == "tls",
        "sni": obj.get("sni") or obj.get("host", ""), "host": obj.get("host", ""),
        "path": obj.get("path", ""), "fingerprint": obj.get("fp", "")
    }


def parse_uri(uri):
    uri = uri.strip()
    scheme = uri.split(":", 1)[0].lower()
    if scheme not in SUPPORTED:
        return None
    if scheme == "vmess":
        return parse_vmess(uri)
    p = urlparse(uri)
    if not p.hostname or not p.port:
        return None
    q = parse_qs(p.query)
    node = {"type": scheme, "name": unquote(p.fragment) or p.hostname,
            "server": p.hostname.lower(), "port": int(p.port),
            "network": q.get("type", ["tcp"])[0], "tls": q.get("security", [""])[0] in ("tls", "reality"),
            "sni": q.get("sni", q.get("peer", [""]))[0],
            "host": q.get("host", [""])[0], "path": q.get("path", [""])[0],
            "flow": q.get("flow", [""])[0], "fingerprint": q.get("fp", [""])[0]}
    if scheme == "vless":
        node["uuid"] = unquote(p.username or "")
        node["encryption"] = q.get("encryption", ["none"])[0]
        if q.get("security", [""])[0] == "reality":
            node["reality-opts"] = {"public-key": q.get("pbk", [""])[0], "short-id": q.get("sid", [""])[0]}
    elif scheme == "trojan":
        node["password"] = unquote(p.username or "")
    elif scheme == "ss":
        token = p.netloc.rsplit("@", 1)[0]
        if ":" not in token:
            token = base64.urlsafe_b64decode(token + "=" * (-len(token) % 4)).decode()
        method, password = token.split(":", 1)
        node["cipher"], node["password"] = method, unquote(password)
    return node


def fingerprint(n):
    keys = ("type", "server", "port", "uuid", "password", "cipher", "alterId",
            "encryption", "network", "tls", "sni", "host", "path", "flow",
            "fingerprint", "reality-opts")
    canonical = json.dumps({k: n.get(k) for k in keys}, sort_keys=True, separators=(",", ":"))
    return hashlib.sha256(canonical.encode()).hexdigest()


def main():
    config = json.loads((ROOT / "config/sources.json").read_text())
    nodes, errors, source_stats = {}, [], []
    for src in config["sources"]:
        if not src.get("enabled") or not src.get("url"):
            continue
        try:
            raw = decode_source(src)
            found = 0
            for line in raw.splitlines():
                line = line.strip()
                if not line or line.startswith("#"):
                    continue
                # URI lists may contain comments or subscription metadata.
                for token in re.findall(r"(?:vmess|vless|ss|trojan)://[^\s]+", line):
                    try:
                        n = parse_uri(token.rstrip(",;"))
                        if n:
                            nodes.setdefault(fingerprint(n), n)
                            found += 1
                    except Exception:
                        continue
            source_stats.append({"source": src["name"], "nodes_parsed": found, "status": "ok"})
        except Exception as exc:
            errors.append({"source": src["name"], "error": str(exc)[:240]})
            source_stats.append({"source": src["name"], "nodes_parsed": 0, "status": "error"})
    all_nodes = list(nodes.values())
    if not all_nodes:
        raise SystemExit("No nodes parsed; refusing to publish empty subscriptions.")
    # v2rayN share-link format; Clash YAML is a Mihomo-compatible proxy list.
    v2ray_text = "\n".join(
        ("vmess://" + base64.urlsafe_b64encode(json.dumps({
            "v": "2", "ps": n["name"], "add": n["server"], "port": str(n["port"]),
            "id": n["uuid"], "aid": str(n.get("alterId", 0)), "scy": n.get("cipher", "auto"),
            "net": n.get("network", "tcp"), "tls": "tls" if n.get("tls") else "",
            "sni": n.get("sni", ""), "host": n.get("host", ""), "path": n.get("path", "")
        }, separators=(",", ":")).encode()).decode().rstrip("=")) if n["type"] == "vmess"
        else make_uri(n)
        for n in all_nodes
    ) + "\n"
    proxies = [to_clash(n) for n in all_nodes]
    clash = {"mixed-port": 7890, "allow-lan": False, "mode": "rule", "log-level": "info",
             "proxies": proxies, "proxy-groups": [{"name": "AUTO", "type": "select",
             "proxies": [p["name"] for p in proxies]}], "rules": ["MATCH,AUTO"]}
    (OUT / "v2ray.txt").write_text(base64.b64encode(v2ray_text.encode()).decode() + "\n")
    (OUT / "clash.yaml").write_text(yaml.safe_dump(clash, allow_unicode=True, sort_keys=False))
    report = {"unique_nodes": len(all_nodes), "sources": source_stats, "errors": errors,
              "generated_utc": __import__("datetime").datetime.now(__import__("datetime").timezone.utc).isoformat()}
    (OUT / "report.json").write_text(json.dumps(report, ensure_ascii=False, indent=2) + "\n")
    (OUT / "index.html").write_text("""<!doctype html><meta charset=utf-8><title>My Proxy Subscription</title><h1>My Proxy Subscription</h1><p><a href=v2ray.txt>v2rayN subscription</a></p><p><a href=clash.yaml>Clash/Mihomo config</a></p><p><a href=report.json>Update report</a></p>""")


def make_uri(n):
    from urllib.parse import quote
    if n["type"] == "trojan":
        return "trojan://" + quote(n["password"], safe="") + "@" + n["server"] + ":" + str(n["port"]) + "#"+quote(n["name"])
    if n["type"] == "ss":
        token = base64.urlsafe_b64encode((n["cipher"]+":"+n["password"]).encode()).decode().rstrip("=")
        return "ss://" + token + "@" + n["server"] + ":" + str(n["port"]) + "#"+quote(n["name"])
    params = []
    for k, v in (("type", n.get("network")), ("security", "tls" if n.get("tls") else "none"),
                 ("sni", n.get("sni")), ("host", n.get("host")), ("path", n.get("path")),
                 ("flow", n.get("flow")), ("fp", n.get("fingerprint"))):
        if v:
            params.append(k+"="+quote(str(v), safe=""))
    return "vless://" + quote(n.get("uuid", ""), safe="") + "@" + n["server"] + ":" + str(n["port"]) + ("?"+"&".join(params) if params else "") + "#"+quote(n["name"])


def to_clash(n):
    p = {"name": n["name"], "type": n["type"], "server": n["server"], "port": n["port"]}
    if n["type"] == "vmess":
        p.update({"uuid": n["uuid"], "alterId": n.get("alterId", 0), "cipher": n.get("cipher", "auto"),
                  "tls": n.get("tls", False), "network": n.get("network", "tcp")})
        if n.get("sni"): p["servername"] = n["sni"]
    elif n["type"] == "vless":
        p.update({"uuid": n["uuid"], "tls": n.get("tls", False), "network": n.get("network", "tcp")})
        if n.get("flow"): p["flow"] = n["flow"]
        if n.get("reality-opts"): p["reality-opts"] = n["reality-opts"]
    elif n["type"] == "trojan":
        p["password"] = n["password"]
    else:
        p.update({"cipher": n["cipher"], "password": n["password"]})
    if n.get("sni"): p["servername"] = n["sni"]
    if n.get("network") == "ws":
        p["network"] = "ws"
        p["ws-opts"] = {"path": n.get("path") or "/", "headers": {"Host": n.get("host") or n["server"]}}
    return p


if __name__ == "__main__":
    main()
