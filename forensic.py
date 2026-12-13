#!/usr/bin/env python3
"""forensic.py — llm-connection-forensics v2.0 驱动脚本（执行层）

控制反转：脚本持有状态机的确定性部分，模型降级为判断预言机。

子命令：
  route "<错误文本>"              段A路由：错误→嫌疑层（确定性映射，机判）
  probe L0 <config_dir> <agent>   L0机械检查：锁/多实例/env
  probe L1 <domain> [次数]        L1机械检查：hosts遮蔽/多源dig/证书subject/ASN
  probe L2 <url> [次数]           L2机械检查：直连+代理双路径curl
  check-slots <ledger.json>       校验判断槽：字段齐全/枚举合法/证据引用非空
  gate <ledger.json>              C3硬规则机判：4绿/3绿1红/叠加/证据不足

所有输出为 JSON（stdout），人读模式加 --pretty。
"""
import json, subprocess, sys, re, os, argparse
from pathlib import Path

DIG_SERVERS = ["8.8.8.8", "1.1.1.1"]

def sh(cmd, timeout=15):
    """跑 shell 命令，返回 (rc, stdout, stderr)。"""
    try:
        r = subprocess.run(cmd, shell=True, capture_output=True, text=True, timeout=timeout)
        return r.returncode, r.stdout.strip(), r.stderr.strip()
    except subprocess.TimeoutExpired:
        return 124, "", "TIMEOUT"

# ---------------- 段 A 路由（确定性映射） ----------------

ROUTE_RULES = [
    # (正则, layers=段B探查顺序, layer=第一嫌疑层, 是否跳段D)
    # 多嫌疑层忠实协议表：timeout类=L1或L2按序；401类=先查L0(env)再查L3(认证)
    (r"no alternative certificate subject name", ["L1"], "L1", True),          # 证书不匹配→DNS污染确定
    (r"EEXIST.*mkdir.*\.lock|Credential store read failed", ["L0"], "L0", True),  # 锁冲突确定
    (r"MissingSessionID", ["L3"], "L3", False),
    (r"HTTP\s*403|(?:^|[^0-9a-z])403(?:[^0-9]|$)|\"type\":\s*\"forbidden\"", ["L2"], "L2", False),
    (r"HTTP\s*401|No API key found|(?:^|[^0-9a-z])401(?:[^0-9]|$)|unauthorized|未授权", ["L0", "L3"], "L3", False),
    (r"HTTP\s*404|(?:^|[^0-9a-z])404(?:[^0-9]|$)", ["L3"], "L3", False),
    (r"(?:^|[^0-9])429(?:[^0-9]|$)|频率限制|rate.?limit|too many requests", ["L4"], "L4", False),
    (r"error parsing (?:the )?stream|stream (?:parse|ended|unexpect)|incomplete chunked|JSON parse|SyntaxError", ["L4"], "L4", False),
    (r"HTTP\s*5\d\d|(?:^|[^0-9])5\d\d(?:[^0-9]|$)|server error|bad gateway|service unavailable", ["L4"], "L4", False),
    (r"getaddrinfo.*(ENOTFOUND|EAI_AGAIN)", ["L1"], "L1", False),
    (r"timeout|timed out|connection error|ECONNRESET|连接超时|重试失败", ["L1", "L2"], "L1", False),
]

def cmd_route(text):
    for pat, layers, layer, skip in ROUTE_RULES:
        if re.search(pat, text, re.I):
            return {"ok": True, "layer": layer, "layers": layers, "skip_to_D": skip,
                    "matched_rule": pat,
                    "note": "layers=段B探查顺序（协议表全部嫌疑层，多嫌疑层按序探查，勿只查layers[0]）；layer=第一嫌疑层；跳段D仍需快速C段证伪（核心原则5）"}
    return {"ok": False, "layer": None, "layers": [], "skip_to_D": None,
            "error": "路由表未命中：报错文本不匹配任何已知模式，人工归类"}

# ---------------- L0 机械检查 ----------------

def cmd_probe_l0(config_dir, agent):
    out = {"layer": "L0", "checks": {}}
    # 锁
    locks = sorted(str(p) for p in Path(config_dir).glob("*.lock")) if Path(config_dir).exists() else []
    out["checks"]["locks"] = {
        "found": locks,
        "verdict": "FAIL:先清锁（确认无其他实例后 rm -rf *.lock）" if locks else "PASS",
    }
    # 多实例（词边界匹配，防子串误报如 rabbitmq 的 -P 匹配 "pi"）
    rc, so, _ = sh(f"pgrep -fl '[ /]{agent}( |$)'")
    procs = [l for l in so.splitlines() if l.strip()] if so else []
    out["checks"]["multi_instance"] = {
        "processes": procs[:5],
        "verdict": ("FAIL:互抢锁，只留一个" if len(procs) > 1 else
                    ("WARN:无运行实例（若预期在跑则是另一问题）" if not procs else "PASS")),
    }
    # env
    rc, so, _ = sh("printenv | grep -E 'API_KEY|PROXY|NO_PROXY' | sed 's/=.*/=<redacted>/'")
    out["checks"]["env_loaded"] = {"vars": so.splitlines() if so else [],
                                   "verdict": "PASS" if so else "WARN:无API_KEY/PROXY类变量（GUI App不读zshrc属正常）"}
    # CLI 可用性（先解析路径再跑版本，防管道吃掉 rc）
    rc, which, _ = sh(f"command -v {agent} 2>/dev/null || which {agent} 2>/dev/null")
    cli_path = which.splitlines()[0] if which else ""
    if cli_path:
        rc2, so, se = sh(f"{cli_path} --version", timeout=20)
        first = ((so or se).splitlines() or [""])[0]
        out["checks"]["cli_alive"] = {
            "path": cli_path, "version_line": first[:100],
            "verdict": "PASS" if rc2 == 0 and first else f"FAIL:CLI存在但启动异常(rc={rc2})→降级为纯md协议+人工执行",
        }
    else:
        out["checks"]["cli_alive"] = {
            "path": None,
            "verdict": f"WARN:{agent} 不在PATH（可能是GUI-only或需绝对路径），人工确认调用方式",
        }
    return out

# ---------------- L1 机械检查 ----------------

def _dig(server, domain, n):
    ips = []
    for _ in range(n):
        rc, so, _ = sh(f"dig +short @{server} {domain} +time=3 +tries=1 2>/dev/null | grep -E '^[0-9]+\\.' | head -1")
        ips.append(so or "EMPTY")
    return ips

def cmd_probe_l1(domain, n=5):
    out = {"layer": "L1", "domain": domain, "samples_per_source": n, "checks": {}}
    # 门禁1: hosts 遮蔽
    rc, so, _ = sh(f"grep -E '\\s{re.escape(domain)}(\\s|$)' /etc/hosts")
    out["checks"]["hosts_masking"] = {
        "entries": so.splitlines() if so else [],
        "verdict": "FAIL:hosts遮蔽DNS测试，先撤条目再测" if so else "PASS",
    }
    # 门禁2: 多源对比（公网两源 + 系统默认源）
    sources = {}
    for srv in DIG_SERVERS:
        sources[srv] = _dig(srv, domain, n)
    # 系统默认（走 scutil 解析器，可能含路由器）
    sys_ips = []
    for _ in range(n):
        rc, so, _ = sh(f"dscacheutil -q host -a name {domain} 2>/dev/null | grep ip_address | head -1 | awk '{{print $2}}'")
        sys_ips.append(so or "EMPTY")
    sources["system(scutil)"] = sys_ips
    # 一致性判定：CDN 域名天然多 IP 轮询，按 /24 网段比较而非精确 IP
    KNOWN_CDN = ("cloudflare", "akamai", "fastly", "amazon", "google", "azure",
                 "microsoft", "tencent", "alibaba", "tencent cloud")
    def _prefix(ip): return ".".join(ip.split(".")[:3]) if re.match(r"^\d+\.\d+\.\d+\.\d+$", str(ip)) else str(ip)
    all_ips = set()
    for v in sources.values(): all_ips |= set(v)
    prefixes = {_prefix(ip) for ip in all_ips if ip != "EMPTY"}
    consistent = len(prefixes) <= 1
    out["checks"]["multi_source"] = {
        "sources": {k: sorted(set(v)) for k, v in sources.items()},
        "distinct_prefixes": sorted(prefixes),
        "verdict": ("PASS:各源网段一致" if consistent else
                    "FAIL:多源网段不一致→疑似DNS污染（本地源被抢答），记录差异IP"),
    }
    # 证书 subject
    rc, so, _ = sh(f"echo | openssl s_client -connect {domain}:443 -servername {domain} 2>/dev/null | openssl x509 -noout -subject 2>/dev/null")
    subj = so.replace("subject=", "").strip()
    matched = domain in subj if subj else False
    out["checks"]["cert_subject"] = {
        "subject": subj,
        "verdict": ("FAIL:证书subject不匹配→DNS污染强信号（短路候选，仍需C2a证伪）" if subj and not matched
                    else ("PASS" if subj else "ERROR:未取到证书")),
    }
    # 交叉IP的ASN（各源独有IP查归属；知名CDN轮询IP不算可疑）
    suspicious_ips = set()
    common = {_prefix(ip) for ip in sources[DIG_SERVERS[0]] if ip != "EMPTY"}
    for k, v in sources.items():
        if k == DIG_SERVERS[0]: continue
        for ip in v:
            if ip != "EMPTY" and _prefix(ip) not in common:
                suspicious_ips.add(ip)
    asn_info = {}
    for ip in sorted(suspicious_ips)[:3]:
        rc, so, _ = sh(f"whois {ip} 2>/dev/null | grep -iE '^(orgname|netname|org-name)' | head -2")
        asn_info[ip] = "; ".join(so.splitlines()) if so else "whois无结果"
    # 判定：无可疑IP，或可疑IP属知名CDN（多IP轮询正常）→ PASS
    cdn_suspicious = {ip: org for ip, org in asn_info.items()
                      if not any(c in org.lower() for c in KNOWN_CDN)}
    out["checks"]["asn_crosscheck"] = {
        "off_prefix_ips": asn_info or "无网段外IP",
        "verdict": ("PASS:差异IP均为知名CDN轮询" if asn_info and not cdn_suspicious else
                    ("PASS:无网段外IP" if not asn_info else
                     f"FAIL:网段外IP归属非知名CDN→污染证据加强: {cdn_suspicious}")),
    }
    return out

# ---------------- L2 机械检查 ----------------

def cmd_probe_l2(url, n=5):
    out = {"layer": "L2", "url": url, "samples_per_path": n, "checks": {}}
    def _loop(extra):
        codes = []
        for _ in range(n):
            rc, so, _ = sh(f"curl -s -o /dev/null -w '%{{http_code}}' --max-time 8 {extra} '{url}'")
            codes.append(so or "ERR")
        return codes
    direct = _loop("--noproxy '*'")
    via_proxy = _loop("")
    # 链路可达性判定：任何 3 位 HTTP 状态码（含 4xx/5xx）= 传输层通（本脚本只判链路，不判业务）
    # 仅 ERR/超时/000（curl 未完成请求）= 链路失败
    def _reach(codes): return sum(1 for c in codes if len(c) == 3 and c.isdigit()) / len(codes)
    out["checks"]["dual_path"] = {
        "direct": direct, "proxy": via_proxy,
        "direct_reachable_rate": f"{_reach(direct):.0%}", "proxy_reachable_rate": f"{_reach(via_proxy):.0%}",
        "status_codes_direct": sorted(set(direct)), "status_codes_proxy": sorted(set(via_proxy)),
        "note": "状态码只证明链路通（TLS握手+HTTP响应完成），4xx/5xx业务含义不在probe范围",
    }
    d_ok, p_ok = _reach(direct), _reach(via_proxy)
    if d_ok >= 0.8 and p_ok >= 0.8:
        v = "PASS:双路径链路均可达（业务状态码另行判读）"
    elif d_ok >= 0.8 and p_ok < 0.8:
        v = "FAIL:仅代理路径链路异常→代理出口被WAF/代理服务拦截（L2独立故障），建议NO_PROXY豁免该域名"
    elif d_ok < 0.8 and p_ok >= 0.8:
        v = "FAIL:仅直连链路异常→本地网络/防火墙拦截直连"
    else:
        v = "FAIL:双路径链路均异常→上游服务不可达或DNS问题，回查L1"
    out["checks"]["dual_path"]["verdict"] = v
    return out

# ---------------- 判断槽校验 ----------------

VALID_VERDICTS = {"pass", "fail", "pending"}
VALID_FAIL_KINDS = {"邻层独立故障", "本层假设副作用", "邻层不成立"}

def cmd_check_slots(path):
    try:
        ledger = json.loads(Path(path).read_text(encoding="utf-8"))
    except Exception as e:
        return {"ok": False, "errors": [f"JSON解析失败: {e}"]}
    errors = []
    if not isinstance(ledger.get("hypothesis"), str) or not ledger.get("hypothesis").strip():
        errors.append("hypothesis 缺失或为空（C1冻结假设必填）")
    c2 = ledger.get("c2")
    if not isinstance(c2, dict) or set(c2.keys()) < {"a", "b", "c", "d"}:
        errors.append("c2 四项不齐全（须含 a/b/c/d）")
        c2 = c2 if isinstance(c2, dict) else {}
    for k in ("a", "b", "c", "d"):
        item = c2.get(k)
        if not isinstance(item, dict):
            errors.append(f"c2.{k} 缺失"); continue
        vd = item.get("verdict")
        if vd not in VALID_VERDICTS:
            errors.append(f"c2.{k}.verdict 非法: {vd!r}（合法: pass/fail/pending）")
        if vd in ("pass", "fail") and not item.get("evidence_ref"):
            errors.append(f"c2.{k}.evidence_ref 为空（pass/fail 必须引用证据编号；pending 可空）")
        if vd == "fail" and k == "b" and item.get("fail_kind") not in VALID_FAIL_KINDS:
            errors.append(f"c2.b.fail_kind 非法: {item.get('fail_kind')!r}（合法: {sorted(VALID_FAIL_KINDS)}）")
        if vd == "pending" and not item.get("pending_reason"):
            errors.append(f"c2.{k}.pending 缺 pending_reason")
    return {"ok": not errors, "errors": errors,
            "hint": "校验通过后运行 gate 子命令做C3机判"}

# ---------------- C3 硬规则机判 ----------------

def cmd_gate(path):
    chk = cmd_check_slots(path)
    if not chk["ok"]:
        return {"ok": False, "stage": "check-slots未通过，先修账本格式",
                "errors": chk["errors"]}
    ledger = json.loads(Path(path).read_text(encoding="utf-8"))
    c2 = ledger["c2"]
    green = [k for k in "abcd" if c2[k]["verdict"] == "pass"]
    red = [k for k in "abcd" if c2[k]["verdict"] == "fail"]
    pending = [k for k in "abcd" if c2[k]["verdict"] == "pending"]
    b_fail_kind = c2["b"].get("fail_kind") if c2["b"]["verdict"] == "fail" else None
    result = {"green": green, "red": red, "pending": pending}
    if "b" in red and b_fail_kind == "邻层独立故障":
        result.update({
            "judgment": "叠加判定",
            "action": "本层假设仍成立（进入段D输出）；邻层为独立根因（另列段D）；分别输出并标注「叠加因素」",
            "adjacent_layer_hint": c2["b"].get("adjacent_layer", "未填"),
        })
    elif len(green) == 4:
        result.update({"judgment": "X是根因", "action": "进段D"})
    elif len(green) == 3 and len(red) == 1:
        result.update({"judgment": "X是症状不是根因",
                       "action": f"红项{red[0]}指向真根因→重置假设→回C1"})
    elif len(green) <= 2:
        result.update({"judgment": "证据不足，不许下结论",
                       "action": "输出待补证据清单（pending项即待补项）"})
    result["note"] = "叠加判定优先于计数规则：C2b红且fail_kind=邻层独立故障时，两层都进段D"
    return result

# ---------------- main ----------------

def main():
    ap = argparse.ArgumentParser(description="llm-connection-forensics 驱动脚本")
    ap.add_argument("--pretty", action="store_true")
    sub = ap.add_subparsers(dest="cmd", required=True)
    p = sub.add_parser("route"); p.add_argument("error_text")
    p = sub.add_parser("probe"); p.add_argument("layer", choices=["L0", "L1", "L2"])
    p.add_argument("target"); p.add_argument("extra", nargs="?", default="")
    p.add_argument("--samples", type=int, default=5)
    p = sub.add_parser("check-slots"); p.add_argument("ledger")
    p = sub.add_parser("gate"); p.add_argument("ledger")
    a = ap.parse_args()
    if a.cmd == "route":
        out = cmd_route(a.error_text)
    elif a.cmd == "probe":
        if a.layer == "L0":
            out = cmd_probe_l0(a.target, a.extra or a.target)
        elif a.layer == "L1":
            out = cmd_probe_l1(a.target, a.samples)
        else:
            out = cmd_probe_l2(a.target, a.samples)
    elif a.cmd == "check-slots":
        out = cmd_check_slots(a.ledger)
    else:
        out = cmd_gate(a.ledger)
    print(json.dumps(out, ensure_ascii=False, indent=2 if a.pretty else None))

if __name__ == "__main__":
    main()
