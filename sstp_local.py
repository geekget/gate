"""VPN Gate SSTP 节点检测与发布（纯本地执行，不依赖 Cloudflare Worker）

为什么不用 Cloudflare Worker：
  本账号的 Workers 出站 TCP（cloudflare:sockets connect()）被平台侧拒绝，
  所有目标都秒回 "TCP Loop detected"，无法握手 SSTP，也就拿不到出口 IP。
  因此改为在 GitHub Actions runner 上直接检测（runner 有完整出网能力）。

产物（public/）：
  nodes.txt          每行一个 sstp://vpn:vpn@ip:port#国家-属性-序号
  data.json          结构化结果
  index.html         仪表盘
  ovpn/*.ovpn        可直接导入 OpenVPN Connect / 路由器 的配置文件（住宅优先）

环境变量：
  MAX_PROBE        最多探测多少个候选（0=全部）
  PROBE_TIMEOUT    单节点 TCP 超时秒（默认 6）
  CONCURRENCY      并发（默认 24）
  OVPN_EXPORT      导出多少个 .ovpn（默认 30，0=不导出）
  MIN_RESIDENTIAL  只发布住宅节点？(1=是，默认 0 同时发布机房)
  PUBLIC_DIR       产物目录（默认 ./public）
"""
from __future__ import annotations

import base64
import csv
import io
import json
import os
import re
import socket
import sys
import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from datetime import datetime, timezone
from typing import Any

import requests

VPNGATE_API = os.environ.get("VPNGATE_API", "http://www.vpngate.net/api/iphone/")
VPNGATE_MIRROR = os.environ.get(
    "VPNGATE_MIRROR",
    "https://raw.githubusercontent.com/hezhanleiou/vpngate-mirror/main/vpngate.json",
)
PUBLIC_DIR = os.environ.get("PUBLIC_DIR", os.path.join(os.path.dirname(os.path.abspath(__file__)), "public"))
MAX_PROBE = int(os.environ.get("MAX_PROBE", "0") or 0)
PROBE_TIMEOUT = float(os.environ.get("PROBE_TIMEOUT", "6") or 6)
CONCURRENCY = int(os.environ.get("CONCURRENCY", "24") or 24)
OVPN_EXPORT = int(os.environ.get("OVPN_EXPORT", "30") or 30)
MIN_RESIDENTIAL = os.environ.get("MIN_RESIDENTIAL", "0") == "1"
DRY_RUN = os.environ.get("DRY_RUN", "0") == "1"  # 仅本地调试：跳过 TCP 探测

COUNTRY_ZH = {
    "JP": "日本", "KR": "韩国", "US": "美国", "CA": "加拿大", "RU": "俄罗斯", "RO": "罗马尼亚",
    "TH": "泰国", "VN": "越南", "DE": "德国", "FR": "法国", "GB": "英国", "UK": "英国",
    "SG": "新加坡", "TW": "台湾", "HK": "香港", "CN": "中国", "AU": "澳大利亚", "NL": "荷兰",
    "SE": "瑞典", "CH": "瑞士", "IT": "意大利", "ES": "西班牙", "PL": "波兰", "IN": "印度",
    "BR": "巴西", "MX": "墨西哥", "ID": "印度尼西亚", "MY": "马来西亚", "PH": "菲律宾",
    "TR": "土耳其", "UA": "乌克兰", "CZ": "捷克", "GR": "希腊", "PT": "葡萄牙", "FI": "芬兰",
    "NO": "挪威", "DK": "丹麦", "IE": "爱尔兰", "BE": "比利时", "AT": "奥地利", "HU": "匈牙利",
    "AR": "阿根廷", "CL": "智利", "CO": "哥伦比亚", "NZ": "新西兰", "ZA": "南非", "IL": "以色列",
    "AE": "阿联酋", "SA": "沙特", "EG": "埃及", "HR": "克罗地亚", "BY": "白俄罗斯",
    "LV": "拉脱维亚", "EE": "爱沙尼亚", "LT": "立陶宛", "SK": "斯洛伐克", "SI": "斯洛文尼亚",
    "BG": "保加利亚", "RS": "塞尔维亚", "GE": "格鲁吉亚", "MD": "摩尔多瓦", "AM": "亚美尼亚",
    "KZ": "哈萨克斯坦", "UZ": "乌兹别克斯坦", "MN": "蒙古", "NP": "尼泊尔", "LK": "斯里兰卡",
    "MM": "缅甸",
}

DATA_CENTER_KEYWORDS = [
    "GOOGLE", "AMAZON", "AWS", "MICROSOFT", "OVH", "HETZNER", "DIGITALOCEAN", "AKAMAI",
    "CLOUDFLARE", "FASTLY", "RACKSPACE", "EQUINIX", "LINODE", "VULTR", "HURRICANE",
    "TENCENT", "ALIBABA", "ALIYUN", "LEASEWEB", "SOFTETHER",
]

PROTO_TCP_RE = re.compile(r"^proto\s+(tcp|tcp4|tcp6|tcp-client)\b", re.M)
REMOTE_RE = re.compile(r"^remote\s+(\S+)\s+(\d+)", re.M)


def log(tag: str, msg: str = "") -> None:
    print(f"[{tag}] {msg}", flush=True)


def fetch_rows(session: requests.Session) -> tuple[list[dict[str, Any]], str]:
    try:
        log("VPNGATE", f"抓取官方 API {VPNGATE_API}")
        resp = session.get(VPNGATE_API, timeout=60)
        resp.raise_for_status()
        rows = parse_csv(resp.text)
        if rows:
            log("VPNGATE", f"官方 API 得到 {len(rows)} 行")
            return rows, "vpngate.net/api/iphone"
        raise RuntimeError("官方 API 返回 0 行")
    except Exception as exc:  # noqa: BLE001
        log("VPNGATE", f"官方 API 失败：{exc}；尝试镜像")
    try:
        resp = session.get(VPNGATE_MIRROR, timeout=60)
        resp.raise_for_status()
        data = resp.json()
        servers = data if isinstance(data, list) else data.get("servers", [])
        rows = []
        for s in servers:
            rows.append({
                "host": str(s.get("hostname") or s.get("host") or "").strip(),
                "ip": str(s.get("ip") or "").strip(),
                "country_long": str(s.get("countrylong") or s.get("country") or "").strip(),
                "country_short": str(s.get("countryshort") or "").strip().upper(),
                "config_b64": str(s.get("openvpn_configdata_base64") or "").strip(),
                "ping": s.get("ping"),
                "score": s.get("score"),
            })
        if not rows:
            raise RuntimeError("镜像也没有数据")
        log("VPNGATE", f"镜像得到 {len(rows)} 行")
        return rows, "github-mirror"
    except Exception as exc:  # noqa: BLE001
        log("VPNGATE", f"镜像失败：{exc}")
        sys.exit("VPN Gate 数据源全部不可用")


def parse_csv(text: str) -> list[dict[str, Any]]:
    lines = [ln for ln in text.splitlines() if ln.strip()]
    header_idx = next((i for i, ln in enumerate(lines) if ln.lstrip("#").startswith("HostName")), None)
    if header_idx is None:
        raise RuntimeError("找不到 CSV 表头")
    header = [h.strip().lstrip("*").lower() for h in lines[header_idx].lstrip("#").split(",")]
    col = {name: i for i, name in enumerate(header) if name}
    idx = {
        "host": col.get("hostname", 0),
        "ip": col.get("ip", 1),
        "country_long": col.get("countrylong", 5),
        "country_short": col.get("countryshort", 6),
        "ping": col.get("ping"),
        "score": col.get("score"),
        "cfg": col.get("openvpn_configdata_base64", len(header) - 1),
    }
    rows = []
    for ln in lines[header_idx + 1:]:
        if ln.startswith(("*", "#")):
            continue
        try:
            fields = next(csv.reader(io.StringIO(ln)))
        except Exception:  # noqa: BLE001
            continue
        if len(fields) <= idx["cfg"]:
            continue

        def cell(key: str) -> str:
            i = idx[key]
            return fields[i].strip() if isinstance(i, int) and i < len(fields) else ""

        def num(key: str) -> int | None:
            raw = cell(key)
            return int(raw) if raw.isdigit() else None

        if not cell("host") or not cell("ip"):
            continue
        rows.append({
            "host": cell("host"),
            "ip": cell("ip"),
            "country_long": cell("country_long"),
            "country_short": cell("country_short").upper(),
            "config_b64": cell("cfg"),
            "ping": num("ping"),
            "score": num("score"),
        })
    return rows


def to_nodes(rows: list[dict[str, Any]]) -> list[dict[str, Any]]:
    nodes = []
    for row in rows:
        b64 = row.get("config_b64") or ""
        if not b64:
            continue
        try:
            cfg = base64.b64decode(b64).decode("utf-8", "replace")
        except Exception:  # noqa: BLE001
            continue
        if not PROTO_TCP_RE.search(cfg):
            continue
        m = REMOTE_RE.search(cfg)
        if not m:
            continue
        port = int(m.group(2))
        if not 1 <= port <= 65535:
            continue
        nodes.append({
            "host": row["host"],
            "ip": row["ip"],
            "port": port,
            "country": row.get("country_long") or "",
            "country_code": row.get("country_short") or "",
            "ping": row.get("ping"),
            "score": row.get("score"),
            "ovpn": cfg,
        })
    # 去重（同 IP:端口）
    seen = set()
    uniq = []
    for n in nodes:
        key = (n["ip"], n["port"])
        if key in seen:
            continue
        seen.add(key)
        uniq.append(n)
    return uniq


def tcp_probe(node: dict[str, Any]) -> dict[str, Any]:
    started = time.perf_counter()
    try:
        with socket.create_connection((node["ip"], node["port"]), timeout=PROBE_TIMEOUT):
            ms = int((time.perf_counter() - started) * 1000)
            return {**node, "tcp": True, "latency_ms": ms, "error": None}
    except Exception as exc:  # noqa: BLE001
        return {**node, "tcp": False, "latency_ms": None, "error": str(exc)[:80]}


def geo_lookup(session: requests.Session, ips: list[str]) -> dict[str, dict[str, Any]]:
    result: dict[str, dict[str, Any]] = {}
    fields = "query,isp,org,as,hosting,countryCode,city"
    for i in range(0, len(ips), 100):
        chunk = ips[i:i + 100]
        try:
            resp = session.post(
                f"http://ip-api.com/batch?fields={fields}",
                json=chunk,
                timeout=45,
            )
            resp.raise_for_status()
            for item in resp.json():
                if item.get("query"):
                    result[item["query"]] = item
        except Exception as exc:  # noqa: BLE001
            log("GEO", f"批量查询失败（{exc}），退化为逐个查询")
            for ip in chunk:
                try:
                    r = session.get(f"http://ip-api.com/json/{ip}?fields={fields}", timeout=20)
                    item = r.json()
                    if item.get("query"):
                        result[ip] = item
                    time.sleep(1.5)
                except Exception:  # noqa: BLE001
                    continue
        time.sleep(1.5)
    return result


def classify(node: dict[str, Any], geo: dict[str, Any] | None) -> str:
    if not geo:
        return "unknown"
    if geo.get("hosting") is True:
        return "datacenter"
    text = f"{geo.get('org', '')} {geo.get('isp', '')} {geo.get('as', '')}".upper()
    if any(k in text for k in DATA_CENTER_KEYWORDS):
        return "datacenter"
    return "residential"


def sanitize(text: str) -> str:
    return re.sub(r"[#$\s]+", "-", (text or "").strip())[:24]


def build_nodes_text(nodes: list[dict[str, Any]]) -> str:
    lines = []
    counter: dict[tuple[str, str], int] = {}
    for n in nodes:
        code = n.get("country_code") or "XX"
        kind = {"residential": "住宅", "datacenter": "机房", "unknown": "未知"}[n["kind"]]
        key = (code, kind)
        counter[key] = counter.get(key, 0) + 1
        name = COUNTRY_ZH.get(code, n.get("country") or code)
        remark = sanitize(f"{name}-{kind}-{counter[key]:02d}")
        lines.append(f"ip:{n['port']}#{remark}")  # 占位，稍后替换
        lines[-1] = f"{n['ip']}:{n['port']}#{remark}"
    return "\n".join(lines) + ("\n" if lines else "")


def write_outputs(data: dict[str, Any], nodes: list[dict[str, Any]]) -> None:
    os.makedirs(PUBLIC_DIR, exist_ok=True)
    with open(os.path.join(PUBLIC_DIR, "data.json"), "w", encoding="utf-8") as fh:
        json.dump(data, fh, ensure_ascii=False, indent=1)
    with open(os.path.join(PUBLIC_DIR, "nodes.txt"), "w", encoding="utf-8", newline="\n") as fh:
        fh.write(build_nodes_text(nodes))

    ovpn_dir = os.path.join(PUBLIC_DIR, "ovpn")
    os.makedirs(ovpn_dir, exist_ok=True)
    for old in os.listdir(ovpn_dir):
        if old.endswith(".ovpn"):
            os.remove(os.path.join(ovpn_dir, old))
    exported = 0
    for n in nodes:
        if OVPN_EXPORT and exported >= OVPN_EXPORT:
            break
        name = sanitize(f"{n['country_code'] or 'XX'}-{n['kind']}-{exported + 1:02d}")
        with open(os.path.join(ovpn_dir, f"{name}.ovpn"), "w", encoding="utf-8", newline="\n") as fh:
            fh.write(n["ovpn"].strip() + "\n")
        exported += 1

    stats = data["stats"]
    rows = "".join(
        f"<tr><td>{c['code']}</td><td>{c['name']}</td><td>{c['residential']}</td>"
        f"<td>{c['datacenter']}</td><td>{c['unknown']}</td></tr>"
        for c in sorted(data["countries"].values(), key=lambda x: -x["count"])
    )
    html = f"""<!doctype html><html lang="zh-CN"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>VPN Gate SSTP 住宅节点</title>
<style>
body{{font-family:system-ui,-apple-system,"Segoe UI",sans-serif;margin:0;padding:24px;background:#0b0f17;color:#e6edf3}}
h1{{font-size:20px;margin:0 0 6px}}small{{color:#8b949e}}
.cards{{display:grid;grid-template-columns:repeat(auto-fit,minmax(150px,1fr));gap:12px;margin:18px 0}}
.card{{background:#151b26;border:1px solid #232b3a;border-radius:10px;padding:14px}}
.card b{{display:block;font-size:22px;margin-top:4px}}
table{{width:100%;border-collapse:collapse;margin-top:14px;font-size:13px}}
th,td{{padding:6px 8px;border-bottom:1px solid #232b3a;text-align:left}}
a{{color:#58a6ff}}code{{background:#151b26;padding:2px 6px;border-radius:6px}}
</style></head><body>
<h1>VPN Gate SSTP 节点（住宅优先）</h1>
<small>生成时间 {data['generated_at']} · 数据源 {data['source']} · 检测耗时 {data['duration_s']}s</small>
<div class="cards">
<div class="card">原始 SSTP<B>{stats['sstp_nodes']}</b></div>
<div class="card">TCP 可达<b>{stats['tcp_ok']}</b></div>
<div class="card">住宅出口<b>{stats['residential']}</b></div>
<div class="card">机房出口<b>{stats['datacenter']}</b></div>
</div>
<p>订阅文件：<a href="nodes.txt">nodes.txt</a> · OpenVPN 配置：<a href="ovpn/">ovpn/</a> · 原始数据：<a href="data.json">data.json</a></p>
<table><thead><tr><th>代码</th><th>国家/地区</th><th>住宅</th><th>机房</th><th>未知</th></tr></thead><tbody>{rows}</tbody></table>
</body></html>"""
    with open(os.path.join(PUBLIC_DIR, "index.html"), "w", encoding="utf-8", newline="\n") as fh:
        fh.write(html)
    log("PUBLISH", f"写出 {PUBLIC_DIR}（nodes.txt / data.json / index.html / ovpn {exported} 个）")


def main() -> int:
    started = time.time()
    session = requests.Session()
    session.headers["User-Agent"] = "gate-local-check/1.0"
    rows, source = fetch_rows(session)
    nodes = to_nodes(rows)
    log("PARSE", f"原始 {len(rows)} 行，SSTP(TCP) 候选 {len(nodes)} 个")
    if not nodes:
        sys.exit("没有解析出任何 SSTP 候选")

    if MAX_PROBE:
        nodes.sort(key=lambda n: n.get("ping") or 10**9)
        nodes = nodes[:MAX_PROBE]

    log("PROBE", f"TCP 探测 {len(nodes)} 个（并发 {CONCURRENCY}，超时 {PROBE_TIMEOUT}s）")
    probed = []
    if DRY_RUN:
        probed = [{**n, "tcp": True, "latency_ms": 0, "error": None} for n in nodes]
    else:
        with ThreadPoolExecutor(max_workers=CONCURRENCY) as pool:
            futures = [pool.submit(tcp_probe, n) for n in nodes]
            for fut in as_completed(futures):
                probed.append(fut.result())
    ok = [n for n in probed if n["tcp"]]
    ok.sort(key=lambda n: n["latency_ms"])
    log("PROBE", f"TCP 可达 {len(ok)} / {len(probed)}")
    if not ok:
        sys.exit("没有任何节点 TCP 可达，拒绝发布空订阅")

    geo = geo_lookup(session, sorted({n["ip"] for n in ok}))
    for n in ok:
        n["kind"] = classify(n, geo.get(n["ip"]))
        n["geo"] = geo.get(n["ip"]) or {}

    residential = [n for n in ok if n["kind"] == "residential"]
    published = residential if MIN_RESIDENTIAL and residential else ok

    countries: dict[str, dict[str, Any]] = {}
    for n in published:
        code = n["country_code"] or "XX"
        item = countries.setdefault(code, {
            "code": code,
            "name": COUNTRY_ZH.get(code, n["country"] or code),
            "count": 0, "residential": 0, "datacenter": 0, "unknown": 0, "nodes": [],
        })
        item["count"] += 1
        item[n["kind"]] += 1
        item["nodes"].append({
            "host": n["host"], "ip": n["ip"], "port": n["port"],
            "country": n["country"], "country_code": code,
            "latency_ms": n["latency_ms"], "ping": n["ping"],
            "residential": n["kind"],
            "org": n["geo"].get("org") or n["geo"].get("isp") or "",
            "asn": n["geo"].get("as") or "",
            "city": n["geo"].get("city") or "",
            "link": f"sstp://vpn:vpn@{n['ip']}:{n['port']}",
        })

    data = {
        "schema_version": 1,
        "generated_at": datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC"),
        "source": source,
        "duration_s": round(time.time() - started, 1),
        "stats": {
            "raw_nodes": len(rows),
            "sstp_nodes": len(nodes),
            "probed": len(probed),
            "tcp_ok": len(ok),
            "residential": sum(1 for n in ok if n["kind"] == "residential"),
            "datacenter": sum(1 for n in ok if n["kind"] == "datacenter"),
            "unknown": sum(1 for n in ok if n["kind"] == "unknown"),
            "published": len(published),
            "countries": len(countries),
        },
        "countries": countries,
    }
    for item in data["countries"].values():
        for n in item["nodes"]:
            n.pop("ovpn", None)

    write_outputs(data, published)
    log("DONE", f"发布 {len(published)} 个节点，住宅 {data['stats']['residential']} 个")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())