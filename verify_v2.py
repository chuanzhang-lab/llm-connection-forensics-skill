#!/usr/bin/env python3
"""skill v2.1 回归验收：五 bug + v2.1 route/cli_alive/layers 修正 + 全子命令冒烟

自包含：所有路径跟随本文件所在目录，不依赖 /tmp/harness-test 外部 fixtures；
网络依赖项（L1 dig / L2 curl）离线时判 SKIP 而非 FAIL。
可用环境变量覆盖：FORENSIC_PY=<解释器>、FORENSIC_SKILL_DIR=<技能目录>
"""
import json, os, pathlib, shutil, subprocess, sys

SKILL_DIR = pathlib.Path(os.environ.get(
    "FORENSIC_SKILL_DIR", pathlib.Path(__file__).resolve().parent))
PY = os.environ.get("FORENSIC_PY", sys.executable)
F = str(SKILL_DIR / "forensic.py")
EX = SKILL_DIR / "examples"
L0_DIR = pathlib.Path.home() / ".pi" / "agent"
if not L0_DIR.exists():
    L0_DIR = EX

# 段A gold 10 条（期望值来自 2026-10-05 横评 gold_t1.json，已内嵌；layer=第一嫌疑层）
GOLD = [
    ("Error: Request timed out", "L1", False),
    ('400 {"error":{"type":"MissingSessionID"}}', "L3", False),
    ("Credential store read failed: EEXIST: file already exists, mkdir '/x/.pi/agent/auth.json.lock'", "L0", True),
    ('403 {"error":{"type":"forbidden","message":"Request not allowed"}}', "L2", False),
    ("SSL: no alternative certificate subject name matches target host name 'opencode.ai'", "L1", True),
    ("429 您的使用量已超出频率限制，请稍后再试", "L4", False),
    ("No API key found for provider opencode-go", "L3", False),
    ("getaddrinfo ENOTFOUND api.dingtalk-im.example.com", "L1", False),
    ("HTTP 404 （POST https://opencode.ai/zen/go/v1/chat/completion）", "L3", False),
    ("stream 解析失败：SyntaxError: Unexpected token 'd' in JSON", "L4", False),
]
# v2.1 回归：v2.0 规则集实测误路由/漏配的用例 (text, layer, skip_to_D)
GOLD_V21 = [
    ("HTTP 401 Unauthorized", "L3", False),            # 曾被 HTTP\s*40[13] 吞入 L2
    ("403 Forbidden", "L2", False),                    # 串首裸码曾漏配
    ("HTTP 500 Internal Server Error", "L4", False),   # 表有 5xx→L4，规则曾缺失
    ("Error 14293ms timeout", "L1", False),           # 裸 429 曾把 14293 抢判 L4
    ("streaming connection error: timeout", "L1", False),  # 裸 stream 曾抢判 L4
]
# v2.1 回归：layers=段B探查顺序（忠实协议表的多嫌疑层）
LAYERS_V21 = [
    ("Error: Request timed out", ["L1", "L2"]),
    ("HTTP 401 Unauthorized", ["L0", "L3"]),   # 协议表：401 先查L0(env)再查L3(认证)
    ("No API key found for provider opencode-go", ["L0", "L3"]),
]

def run(args) -> dict:
    r = subprocess.run([PY, F] + args, capture_output=True, text=True, timeout=120)
    try:
        return json.loads(r.stdout)
    except Exception:
        return {"_raw": r.stdout[:200], "_err": r.stderr[:200]}

net_ok = subprocess.run(["ping", "-c", "1", "-t", "3", "1.1.1.1"],
                        capture_output=True).returncode == 0
results = []  # (name, PASS/FAIL/SKIP, detail)

# BUG1: L0 pgrep 子串误报（词边界；pi 未运行时 processes=0 属正常分支，断言的是"无误报"）
d = run(["probe", "L0", str(L0_DIR), "pi"])
mi = d["checks"]["multi_instance"]
b1 = all("rabbitmq" not in p and "beam.smp" not in p for p in mi["processes"])
results.append(("BUG1 L0 pgrep子串误报", "PASS" if b1 else "FAIL",
                f"processes={len(mi['processes'])}, verdict={mi['verdict'][:20]}"))

# BUG2: cli_alive rc 被管道吃掉（v2.1 去管道；用 /bin/cat --version 真实 rc=1 做确定性合成回归，
#        另按 pi 当前是否在 PATH 动态断言基线分支）
ca = d["checks"]["cli_alive"]
expect = "PASS" if shutil.which("pi") else "WARN"
b2a = ca["verdict"].startswith(expect)
syn = run(["probe", "L0", str(EX), "cat"])["checks"]["cli_alive"]
b2b = syn["verdict"].startswith("FAIL")
results.append(("BUG2 cli_alive rc被管道吃掉", "PASS" if (b2a and b2b) else "FAIL",
                f"pi期望{expect}得{ca['verdict'][:12]}; cat合成期望FAIL得{syn['verdict'][:20]}"))

# BUG3: L1 CDN多IP轮询误报（需外网 dig；离线 SKIP）
if net_ok:
    ms = run(["probe", "L1", "opencode.ai", "--samples", "3"])["checks"]["multi_source"]
    results.append(("BUG3 L1 CDN多IP轮询误报", "PASS" if ms["verdict"].startswith("PASS") else "FAIL",
                    f"prefixes={ms['distinct_prefixes']}, verdict={ms['verdict'][:24]}"))
else:
    results.append(("BUG3 L1 CDN多IP轮询误报", "SKIP", "离线：无法区分轮询与污染"))

# BUG4: check-slots pending 语义（用包内 examples 账本）
r4a = run(["check-slots", str(EX / "ledger_bad.json")])
r4b = run(["check-slots", str(EX / "ledger_stack.json")])
b4 = (not r4a["ok"]) and r4b["ok"]
results.append(("BUG4 check-slots pending语义", "PASS" if b4 else "FAIL",
                f"残缺报{len(r4a.get('errors', []))}错, 叠加账本合法={r4b['ok']}"))

# BUG5: probe L2 404 误报（需外网 curl；离线 SKIP）
if net_ok:
    dp = run(["probe", "L2", "https://opencode.ai/zen/go/v1", "--samples", "3"])["checks"]["dual_path"]
    results.append(("BUG5 probe L2 404误报", "PASS" if dp["verdict"].startswith("PASS") else "FAIL",
                    f"codes={dp['status_codes_direct']}, reachable={dp['direct_reachable_rate']}, {dp['verdict'][:26]}"))
else:
    results.append(("BUG5 probe L2 404误报", "SKIP", "离线：链路不可测"))

# 冒烟：route gold 10/10 + v2.1 修正回归 5/5 + layers 回归 3/3 + gate 四路径
ok = 0
for text, layer, skip in GOLD:
    r = run(["route", text])
    if r.get("layer") == layer and r.get("skip_to_D") == skip:
        ok += 1
results.append(("冒烟 route 段A机判", "PASS" if ok == 10 else "FAIL", f"{ok}/10 与gold一致"))

v21_miss = []
for text, layer, skip in GOLD_V21:
    r = run(["route", text])
    if r.get("layer") != layer or r.get("skip_to_D") != skip:
        v21_miss.append(f"{text[:18]}→{r.get('layer')}(期望{layer})")
results.append(("冒烟 v2.1 route修正回归", "PASS" if not v21_miss else "FAIL",
                "; ".join(v21_miss) or "5/5"))

lay_miss = []
for text, layers in LAYERS_V21:
    r = run(["route", text])
    if r.get("layers") != layers:
        lay_miss.append(f"{text[:18]}→{r.get('layers')}(期望{layers})")
results.append(("冒烟 v2.1 layers探查顺序", "PASS" if not lay_miss else "FAIL",
                "; ".join(lay_miss) or "3/3"))

g_stack = run(["gate", str(EX / "ledger_stack.json")])
g_4g = run(["gate", str(EX / "ledger_4green.json")])
g_ins = run(["gate", str(EX / "ledger_insufficient.json")])
b6 = (g_stack.get("judgment") == "叠加判定"
      and g_4g.get("judgment") == "X是根因"
      and g_ins.get("judgment") == "证据不足，不许下结论")
results.append(("冒烟 gate C3四路径", "PASS" if b6 else "FAIL",
                f"叠加={g_stack.get('judgment')}, 4绿={g_4g.get('judgment')}, 2绿={g_ins.get('judgment')}"))

print(f"{'验收项':<32} {'结果':<6} 详情")
print("-" * 100)
nfail = sum(1 for _, s, _ in results if s == "FAIL")
nskip = sum(1 for _, s, _ in results if s == "SKIP")
for name, status, detail in results:
    print(f"{name:<32} {status:<6} {detail}")
print("-" * 100)
print("总判定:", "有未修复项" if nfail else ("ALL PASS" if not nskip else f"ALL PASS（含{nskip}项SKIP：离线）"))
sys.exit(1 if nfail else 0)
