---
name: llm-connection-forensics
description: "LLM API/agent connection failed? Run this structured forensic protocol before guessing."
version: "2.1"
author: "economic_officer"
license: "MIT"
agent_created: true
metadata:
  hermes:
    tags: [networking, debugging, llm, cli-agent, dns, proxy, forensic]
    related_skills: [code-plan-investigation-before-fix, systematic-debugging]
triggers:
  - LLM API 调用失败 / 连接超时 / retry failed
  - agent 连不上网关 / 模型返回 4xx/5xx
  - Connection error / Request timed out / ECONNRESET / SSL error
  - 401/403/400/404/429 报错贴出来
  - '"No API key found" / "Credential store read failed"'
  - 任何"调模型报错"且原因不明
---

## When to Use

LLM CLI agent (pi / Hermes / ZCode / openclaw 等) 或代码调用 LLM API 失败、原因不明时。本 skill 把诊断做成决策树——不要靠模型"想"根因，按 A/B/C/D 四段执行。

适用范围：从进程到模型的五层全栈。不适用：纯应用逻辑 bug（如 prompt 写错返回结果不对）。

## 三种运行模式（控制反转架构）

本 skill 由三层组成：**执行层**（`forensic.py` driver）+ **数据层**（判断槽 JSON）+ **语义层**（本 md 协议）。

| 模式 | 条件 | 工作方式 |
|---|---|---|
| **driver 模式（推荐）** | 有 Python 3 环境 | 脚本执行确定性检查（路由映射/probe），模型只填判断槽 JSON，脚本校验格式并机判 C3 |
| **混合模式** | 有 Python 但部分检查需临场判断 | 机械检查用 driver，判断槽手动维护，最后 `check-slots` + `gate` 收口 |
| **纯 md 模式** | 无 Python 环境 | 按本协议全文人工/模型执行（v1.2 行为），账本用 markdown 表格 |

**driver 模式流程**（模型按此驱动，不许跳步）：
```
1. forensic.py route "<错误文本>"          # 段A机判：layers探查顺序 + 第一嫌疑层 + 是否跳段D
2. forensic.py probe L0 <config_dir> <agent>   # 段B机械检查（锁/多实例/env/CLI可用性）
   forensic.py probe L1 <domain> [--samples N] # （hosts遮蔽/多源dig按网段/证书/ASN）
   forensic.py probe L2 <url> [--samples N]    # （直连+代理双路径统计）
3. 模型填判断槽 ledger.json（见下方 schema）   # 唯一的模型判断环节
4. forensic.py check-slots ledger.json     # 格式校验：缺格/非法枚举/空证据引用 → 修了再过
5. forensic.py gate ledger.json            # C3硬规则机判：4绿/3绿1红/叠加判定/证据不足
6. 按判定结果输出段 D（模板见下）
```

**判断槽 schema**（ledger.json，模型只填这个）：
```json
{
  "hypothesis": "C1冻结假设：L? 层的 ? 原因（必填非空）",
  "c2": {
    "a": {"verdict": "pass|fail|pending", "evidence_ref": ["E1"], "pending_reason": "仅pending必填"},
    "b": {"verdict": "...", "evidence_ref": ["E5"],
          "fail_kind": "邻层独立故障|本层假设副作用|邻层不成立（仅b为fail必填）",
          "adjacent_layer": "L2（fail_kind=邻层独立故障时必填）"},
    "c": {"verdict": "...", "evidence_ref": []},
    "d": {"verdict": "...", "evidence_ref": []}
  }
}
```
校验规则：`pass/fail` 必须有非空 evidence_ref（引用 probe 输出的证据编号）；`pending` 必须有 pending_reason；`b=fail` 必须填 fail_kind——这是叠加判定的触发开关。

**为什么这样分**：可枚举的确定性检查（路由表、多源对比、双路径统计、C3 计数规则）全部由脚本物理强制，模型无法"没跑就填✅"；不可枚举的临场判断（C2 各项归因、D 段旁证与输出）留给模型。2026-10-05 横评实证：DeepSeek V4.1 Flash 在纯 md 模式 14/14，但那是"证据已喂好"的纸面场景；driver 模式把"证据采集"也管起来，弱模型（长程基准垫底档）也能走完流程。

## 核心原则（执行前必读）

1. **不要相信任何单层证据**：dig 一次不够、curl 一次不够、单次结果不可下结论
2. **跨源对比 + 重复取样**：多 DNS 源、多次请求、直连 vs 代理，至少取二
3. **隔离变量**：`curl --resolve` 隔离 DNS 层、env var 隔离 credential store、新终端隔离 shell profile
4. **从证据反推层级，不从假设正推**：先看错误码 → 证书 subject → IP ASN，不要先猜"可能是 key 没带"
5. **协议内部冲突时，核心原则 > 段表规则**：段 A 的"跳段D"短路规则是强信号不是免证金牌；若短路结论与本原则 1「不信单层证据」冲突，按本原则处理——可快速跑 C 段证伪（C2a 一项即可），但不许完全跳过证据账本

## 五层模型（CLI agent 调用 LLM 的必要条件）

| 层 | 必要条件 | 典型失败症状 |
|---|---|---|
| **L0 进程/环境** | 单实例运行、env 加载、config 目录可读、shell profile 已 source | "Credential store read failed"、"No API key found"、锁冲突 |
| **L1 DNS 解析** | 多源一致、ASN 归属正确、证书 subject 匹配域名 | 间歇超时、假 IP、证书不匹配 |
| **L2 网络/TLS** | 直连 vs 代理路径明确、NO_PROXY 配置、TLS 握手完成 | "Connection error"、握手挂起、走代理通直连不通 |
| **L3 网关/认证** | API key 有效、session header 注入、client attribution header、base URL 正确 | 400 MissingSessionID、401、404、模型 ID 不在 catalog |
| **L4 应用/模型** | 请求体 schema 匹配 API 格式、参数对该模型合法、模型在线 | 400 参数错、429、5xx、stream 解析失败 |

---

## 段 A · 路由（症状 → 怀疑层，确定性映射，无 if 分支）

把报错贴进来后，按下表确定**第一嫌疑层**，直接进段 B。**禁止跳过这步自由猜测**。

| 错误码/消息 | 第一嫌疑层 | 跳过段B直接判? |
|---|---|---|
| timeout / connection error / ECONNRESET | L1 或 L2 | 否 |
| `SSL: no alternative certificate subject name matches` | **L1 DNS 污染（确定）** | **是，跳段D** |
| TLS handshake 挂起（Client hello 后无响应） | L1 或 L2 | 否 |
| HTTP 400 `MissingSessionID` | L3 header 注入 | 否 |
| HTTP 401 / "No API key found" | L3 认证 或 L0 env | 否（先查 L0） |
| HTTP 403 `forbidden` / `Request not allowed` | L2 代理出口被 WAF | 否 |
| HTTP 404 | L3 base URL 或模型 ID | 否 |
| HTTP 429 / 5xx | L4 模型/限流 | 否 |
| "Credential store read failed" / `EEXIST mkdir ...lock` | **L0 锁冲突（确定）** | **是，跳段D** |
| stream 解析失败 / JSON parse error | L4 schema 不匹配 | 否 |
| 报错含中文"连接超时"/"重试失败"且无码 | L1 或 L2 | 否 |

> **注**：「是，跳段D」表示该证据是强信号可直接进段 D，但段 D 输出前仍允许快速 C 段证伪（C2a 同层深化一项即可），不许完全跳过证据账本——避免单层强信号遮蔽邻层叠加因素。

---

## 段 B · 探查（层内取证 + 门禁陷阱）

进入嫌疑层后，**先过该层门禁（陷阱），再跑专属检查**。门禁不通过 → 当前层证据无效，必须先解决门禁项再继续。

**门禁判定三态**（每条门禁必须标一态，不许空白）：
- ✅ **已检通过**：跑过检查且结果符合预期
- ⛔ **不适用**（必填理由）：当前场景不适用此门禁（如 L1 门禁对 L0 嫌疑层不适用）
- ⚠️ **跳过**（必填理由 + 风险）：未跑但场景本应跑——标注跳过会引入什么误判风险

不许用"应该没问题""大概率正常"等推断替代实际检查；未跑就标 ⚠️ 跳过并填风险。

### L0 进程/环境

**门禁（必过）：**
- `ls <config_dir>/*.lock` — 有 lock 目录/文件 → 当前进程读不到配置，**先清锁**（确认无其他实例后 `rm -rf *.lock`），再跑后续
- 区分启动方式：GUI App 不读 `.zshrc`；改了 zshrc 后 GUI App 必须重启；CLI 必须新终端或 `source`
- 多实例检查：`pgrep -fl <agent名>`，有多个 → 互抢锁，**只留一个**
- **CLI 可用性前置检查**（通过 CLI 驱动本协议时）：先跑 `<harness> --version` 或最小请求确认 CLI 能启动；CLI 启动挂起/卡死/被 sandbox 拦截 → 降级为「纯 md 协议 + 人工执行」，不要在不可驱动的 harness 上浪费诊断窗口

**专属检查：**
- `printenv | grep -E "API_KEY|PROXY|NO_PROXY"` 看 env 是否真加载
- 读 config 文件确认 key/baseUrl 字段存在
- shell profile 改动后是否在新 shell 里 `echo $VAR` 验证生效

### L1 DNS 解析

**门禁（必过）：**
- `grep <域名> /etc/hosts` — 有条目 → **hosts 在遮蔽 DNS 测试结果**，当前 dig/dscacheutil 结果不可信；先撤 hosts（或临时注释）再测
- 必须 ≥3 源对比（路由器 DNS / 8.8.8.8 / 1.1.1.1），少一源判证据不足
- 同一源连测 ≥5 次（间隔 2s），单次结果不可下结论（间歇性污染必漏）
- 看到证书 subject 不匹配域名 → **短路判 DNS 污染，跳段D**，不许继续线性查

**专属检查：**
- `dig +short @<路由器IP> <域名>` vs `dig +short @8.8.8.8 <域名>` — IP 网段是否一致
- `echo | openssl s_client -connect <域名>:443 -servername <域名> 2>/dev/null | openssl x509 -noout -subject` — 证书 subject 是否匹配
- IP ASN 归属：`whois <IP> | grep -i orgname` — 是否是真实托管方（如 Cloudflare/Azure）

**反向否证（L1 最容易误判，命中即停）：**

日志里出现成百上千条 `getaddrinfo ENOTFOUND/EAI_AGAIN` 时，**先证明它不是 DNS 层**，再谈 DNS。三条硬判据：

| 判据 | 命令 | 指向 |
|---|---|---|
| 失败域名是否唯一 | `grep -oE "getaddrinfo (ENOTFOUND\|EAI_AGAIN) [a-z.]+" app.log \| sort \| uniq -c` | 只有 1 个域名 → **不是系统 DNS**，是那一条链路 |
| 同刻其他 provider 是否正常 | 同窗口 grep 其他上游的 `status=200` | 其他上游成功 → **整机网络正常**，故障域隔离 |
| 是否有第二个独立通道同刻崩 | grep 其他 channel/plugin 的 error | 有 → **系统级链路抖动**（网卡/DNS 服务未就绪） |

**`ENOTFOUND` ≠ DNS 配置错误**——它同样由「网卡刚从睡眠唤醒、`mDNSResponder` 还没接上 DHCP 续租」产生。判别特征：
- 错误时间集中在**凌晨/固定时段**（睡眠唤醒窗口）
- 重试呈**固定节律**（如精确 120s / 300s）而非随机 → 是 SDK 退避重连在同一个坏窗口内空转
- 同毫秒或紧邻毫秒出现"连接成功"日志（如 `ws client ready` 紧跟 ENOTFOUND）→ 进程拿到新连接但底层网络未恢复
- 独立 SDK + 独立域名（如另一条 IM 通道）在**前几分钟**先崩 → 系统级而非单链路

**这类根因没有配置可修。** 别去改 key / header / hosts / baseUrl——它们全是好的。正确结论是「链路抖动，判定不修」，可交付的只有：给重连加指数退避上限、把 `ENOTFOUND` 与 `timeout` 拆成不同日志类别、建议关闭自动睡眠。详见段 D 的「判定不修」分支。

### L2 网络/TLS

**门禁（必过）：**
- 代理会话轮换：同一代理路径连测 ≥2 次，单次结果不可外推
- WAF 间歇：同一路径连测 ≥5 次；单次通/不通都不能下结论
- 必须同时测**直连（`--noproxy '*'`）+ 走代理**两条路径，只测一条判证据不足

**专属检查：**
- `curl -sv --noproxy '*' --max-time 10 <URL>` 看握手到哪一步挂（CONNECT 完成 / TLS hello / 证书 / 应用层）
- `curl -sv --max-time 10 <URL>` 走代理对比
- 走代理失败时看是 CONNECT 隧道失败（代理问题）还是 CONNECT 后 TLS 挂（出口被拦）

### L3 网关/认证

**门禁（必过）：**
- API key 必须从 credential store / env / config 三处至少一处**实际读出来**，不能假设存在
- session header（如 `x-opencode-session`）必须**抓包验证**实际发出，不能从代码"应该会发"推断

**专属检查：**
- `curl` 带 key + header 实测：先最小请求（`max_tokens=5`），看返回码
- 抓包确认 header：本地起 `node http` 捕获服务器，把 baseUrl 暂指过去，看真实请求头（参考今天的 capture.js 方法）
- 模型 ID 必须用 curl 实测**每一个候选**，不能只信 catalog（`models-store.json` 与实际 API 可能不一致）

### L4 应用/模型

**门禁（必过）：**
- 必须区分该模型走哪个 API 格式（Chat Completions / Responses / Anthropic Messages），不能用错 schema
- 不同模型对参数合法性不同（如 `max_tokens` vs `max_output_tokens`），4xx 先查参数

**专属检查：**
- 用该模型文档最小合法请求体实测
- 切换到已知能跑的模型（如 deepseek-v4-flash）对比，隔离是模型问题还是路径问题
- stream=true 时看第一个 chunk 内容，server_error 在第一个 chunk 里就出现

---

## 段 C · 锁定（发现疑点后的强制协议，不许自由发挥）

**触发条件**：在段 B 任一层发现一个"看起来像根因"的疑点。

发现疑点那一刻起，**段 B 的开放探查模式结束，进入强制 SOP**。flash 模型最大的失败是"找到第一个合理就停"——C 段把这一步焊死。

### C1 冻结假设（不许当结论）

写下：
```
【待证假设】疑点 = L? 层的 ? 原因
【证据】目前支持这个假设的证据：（列已得的）
【反证缺口】如果这不是根因，应该出现但还没查的现象：（列待查）
```

### C2 发散取证（四项并行，缺一项不许进 C3）

| 项 | 动作 | 输出（必填） |
|---|---|---|
| **C2a 同层深化** | 用同层另一种方法再验（DNS 层 → 既 dig 又 dscacheutil 又看证书） | □ 通过 / □ 不通过 + 证据 |
| **C2b 邻层取证** | 查 L?-1（上游必要条件）+ L?+1（下游症状是否自洽） | □ 通过 / □ 不通过 + 证据 |
| **C2c 反证取证** | 找一个"如果不是 ? 就该出现的现象"，看出不出现 | □ 通过 / □ 不通过 + 证据 |
| **C2d 隔离复现** | `--resolve` / env var / 新终端隔离变量，看疑点是否独立成立 | □ 通过 / □ 不通过 + 证据 |

**关键**：C2b 是反线性追查的核心——它强制查邻层。今天这种 DNS+代理+WAF 三重叠加，单查 DNS 会漏；C2b 查 L2 立刻发现代理路径也不通，两证据交叉确认根因不是单点。

### C3 收敛判定（硬规则，不许主观判断）

| C2 结果 | 判定 | 动作 |
|---|---|---|
| 4 项全绿 | X 是根因 | 进段 D |
| 3 绿 1 红 | X 是症状，不是根因 | 红的那项指向真根因 → 重置假设 → 回 C1 |
| C2b 红且指向邻层独立故障 | **叠加判定** | 两层都是根因，分别进段 D 输出（见下方「叠加判定」） |
| ≤2 绿 | 证据不足 | **不许下结论**；输出待补证据清单，告诉用户还缺什么 |

**叠加判定**：当 C2b（邻层取证）判不通过，且不通过的原因是**邻层存在独立故障**（不是本层假设的副作用）时，不归入"证据不足"——这是多因叠加场景。此时：
- 本层假设仍成立（C2a/C2c 支持本层）
- 邻层有独立根因（C2b 红项指向）
- 动作：两层都进段 D，分别输出根因/证据/修复路径，标注"叠加因素"
- 典型场景：DNS 污染（L1）+ 代理 WAF 拦截（L2）三重叠加——单查 DNS 会漏 L2

### 证据账本（C 段必须输出，缺格不能进 C3）

```
| 项 | 结果 | 证据 |
|----|------|------|
| C2a | ☐通过/☐不通过 | （命令+输出摘要）|
| C2b | ☐通过/☐不通过 | （命令+输出摘要）|
| C2c | ☐通过/☐不通过 | （命令+输出摘要）|
| C2d | ☐通过/☐不通过 | （命令+输出摘要）|
```

---

## 段 D · 输出（确定性模板）

**旁证鼓励**：若执行环境有工具访问能力（如 hermes/pi 的 Bash/Read/Grep），在 C 段或 D 段对相关进程/日志做旁证取样，验证场景给定事实之外的真实状态。旁证发现场景外的独立故障时，单独标注「旁证发现」并建议另跑一次完整段 A-D（不要混入本次根因）。

```
【根因】L? 层：? 原因
【证据链】（C 段账本摘要）
【影响范围】哪些 agent / 哪些路径受影响
【修复路径】具体步骤（含命令）
【复发风险】低/中/高 + 触发条件
【未决项】如有（C3 证据不足时列出待补证据）
```

### D1 · 「判定不修」分支

C3 四项全绿、但根因落在**系统/运营商/物理链路**（网卡未就绪、路由器重启、运营商抖动、休眠唤醒）时，**不要伪造修复方案**。此时必须：

1. **明说无配置可修**——点名哪些东西是好的（key / header / hosts / baseUrl / 证书），避免下游误改
2. **区分「问题」与「可交付」**：问题=根因，可交付=降低影响面的三件事
   - 重连加**指数退避上限**（固定 interval 在坏窗口里会空转刷屏百条日志）
   - 把 `ENOTFOUND` 与 `timeout` 拆成不同日志类别（当前混在一起，掩盖了链路层性质）
   - 建议关闭自动睡眠 / 给出规避开关（若用户接受）
3. **给复发风险 + 触发条件**，让用户自行判断值不值得处理
4. **区分「重启修好了」与「重启时恰好不抖了」**——不要把时间相关性当因果。若重启前网络窗口已关闭，重启只是让日志干净，必须说明
5. **纠正用户对故障范围的误判**（如「网关 DNS 报错」实为某条 IM 通道故障，LLM 侧全程健康）

**用户说「那就算了」时**：接受结论，不硬推方案。只留一句最低成本开关（如「设成永不休眠可自然消失」），然后收尾。诊断本身已交付，不再追加操作。

---

## 反模式（禁止）

| 反模式 | 正确做法 |
|---|---|
| 看到报错就猜"可能是 key 没带" | 按段 A 路由表确定嫌疑层 |
| dig 一次 → "DNS 没问题" | L1 门禁要求 ≥3 源 + ≥5 次 |
| 单 curl 测试就下结论 | L2 门禁要求直连+代理双路径各 ≥5 次 |
| 找到一个疑点就修 | 必须进段 C 跑完 4 项发散取证 |
| 把 8 个陷阱当参考浏览 | 每个陷阱是层入口门禁，不过不能进 |
| 修改前不思考 | 改任何配置前先确认 C3 判定为根因（4绿或重置后4绿） |

## 与其他 skill 的关系

- 改代码修 bug 前先跑本 skill 定位根因，再用 `code-plan-investigation-before-fix` 写修复方案
- 本 skill 只诊断不改代码；修复方案归 `code-plan-investigation-before-fix`
- 复杂多步骤修复归 `comprehensive-fix-protocol`

## 附：常用诊断命令速查

**driver 模式（优先用）**——所有 agent / 域名 / URL 都是参数，本 skill 不绑定任何具体 agent 或模型：
```bash
python3 forensic.py route "<错误文本>"                          # 段A机判
python3 forensic.py probe L0 <agent_config_dir> <agent_name>   # L0机械检查（锁/多实例/env/CLI可用性）
python3 forensic.py probe L1 <domain> [--samples N]            # L1多源/证书/ASN
python3 forensic.py probe L2 <url> [--samples N]               # L2双路径
python3 forensic.py check-slots <ledger.json>                  # 判断槽校验
python3 forensic.py gate <ledger.json>                         # C3机判（含叠加判定）
```
占位符说明：`<agent_config_dir>` 是被诊断 agent 的配置目录（如 pi 的 `~/.pi/agent`、hermes 的 `~/.hermes` 等）；`<agent_name>` 是进程名（用于 pgrep 多实例检查）。这两个参数由调用方传入，**脚本本身不假设任何具体 agent**。

**纯 md 模式手动命令**：
```bash
# L0 进程
pgrep -fl <agent>; ls <config_dir>/*.lock; printenv | grep -E "API_KEY|PROXY"

# L1 DNS（多源对比 + 证书）
dig +short @192.168.1.1 <域名>; dig +short @8.8.8.8 <域名>; dig +short @1.1.1.1 <域名>
echo | openssl s_client -connect <域名>:443 -servername <域名> 2>/dev/null | openssl x509 -noout -subject -ext subjectAltName
whois <IP> | grep -iE "orgname|netname|country"

# L2 网络（双路径 + 重复）
curl -sv --noproxy '*' --max-time 10 <URL>
curl -sv --max-time 10 <URL>
for i in 1 2 3 4 5; do curl -s -o /dev/null -w "%{http_code}\n" --max-time 8 <URL>; sleep 2; done

# L3 网关（带 header 实测 + 抓包）
curl -X POST <baseUrl>/chat/completions -H "Authorization: Bearer $KEY" -H "x-opencode-session: test" -d '{...}'
# 抓包：本地 node http server，models.json 覆盖 baseUrl 指过去，看真实请求头

# 隔离变量
curl --resolve <域名>:443:<真IP> <URL>      # 隔离 DNS 层
<agent_env_var>=/tmp/test <agent_cli> "..."  # 隔离 credential store（按被诊断 agent 的环境变量名替换）
env -u HTTP_PROXY curl <URL>                 # 隔离代理
```
