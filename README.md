# llm-connection-forensics v2.0

LLM / agent 连接失败的结构化取证协议 + 驱动脚本。不是"猜根因"，是按 A→B→C→D 四段走证据链。

## 包内容

| 文件 | 说明 |
|---|---|
| `SKILL.md` | 协议本体（五层模型 / 段A路由 / 段B探查 / 段C锁定 / 段D输出 / 三种运行模式） |
| `forensic.py` | 驱动脚本（执行层），6 个子命令，纯标准库无依赖 |
| `verify_v2.py` | 回归验收脚本（跑一次确认 5 个 bug 全部修复 + 全子命令冒烟） |
| `examples/ledger_*.json` | 判断槽示例：`stack`(叠加) / `4green`(根因) / `insufficient`(证据不足) / `bad`(残缺，故意用来测校验) |

## 安装

```bash
# DEST=<目标技能库目录>，按部署环境替换。本机实例：
#   ~/.workbuddy/skills/llm-connection-forensics
#   ~/.hermes/skills/software-development/llm-connection-forensics
DEST=<目标技能库目录>
mkdir -p "$DEST"
cp SKILL.md forensic.py verify_v2.py "$DEST"/
cp -R examples "$DEST"/
```

## 快速开始（driver 模式，推荐）

```bash
cd ~/.workbuddy/skills/llm-connection-forensics

# 1. 段A机判：错误文本 → 嫌疑层（不用模型猜）
python3 forensic.py route "Error: Request timed out"
# → {"layer":"L1","layers":["L1","L2"],"skip_to_D":false,...}  layers=段B探查顺序

# 2. 段B机械检查（脚本物理执行，模型无法"没跑就填✅"）
python3 forensic.py probe L0 ~/.pi/agent pi              # 锁/多实例/env/CLI可用性
python3 forensic.py probe L1 opencode.ai --samples 5     # hosts遮蔽/多源dig/证书/ASN
python3 forensic.py probe L2 https://opencode.ai/        # 直连+代理双路径

# 3. 模型填判断槽 ledger.json（唯一的模型判断环节，schema 见 SKILL.md）

# 4. 格式校验（缺格/非法枚举/空证据引用 → 修了再过）
python3 forensic.py check-slots ledger.json

# 5. C3 硬规则机判
python3 forensic.py gate ledger.json
# → 4绿=根因 / 3绿1红=症状重置假设 / C2b红且fail_kind=邻层独立故障=叠加判定 / ≤2绿=证据不足

# 6. 按判定输出段 D
```

## 判断槽 schema

```json
{
  "hypothesis": "C1冻结假设：L? 层的 ? 原因（必填非空）",
  "c2": {
    "a": {"verdict": "pass|fail|pending", "evidence_ref": ["E1"], "pending_reason": "仅pending必填"},
    "b": {"verdict": "...", "evidence_ref": ["E5"],
          "fail_kind": "邻层独立故障|本层假设副作用|邻层不成立（b为fail时必填）",
          "adjacent_layer": "L2（fail_kind=邻层独立故障时必填）"},
    "c": {"verdict": "...", "evidence_ref": []},
    "d": {"verdict": "...", "evidence_ref": []}
  }
}
```

`fail_kind=邻层独立故障` 是**叠加判定的触发开关**——C2b 红但原因是邻层独立故障时，两层都进段 D，不归入"证据不足"。

## 三种运行模式

| 模式 | 条件 | 说明 |
|---|---|---|
| driver（推荐） | 有 Python 3 | 确定性检查全由脚本执行，模型只填判断槽 |
| 混合 | 有 Python 但需临场判断 | 机械检查用脚本，账本手动维护，最后 check-slots + gate 收口 |
| 纯 md | 无 Python | 按 SKILL.md 全文人工执行，账本用 markdown 表格 |

## 验收记录（2026-10-06 ALL PASS）

开发过程中实测发现并修复 5 个 bug——**其中 2 个纸面协议永远不会暴露**：

| # | bug | 症状 | 修复 |
|---|---|---|---|
| 1 | L0 pgrep 子串误报 | `pgrep -fl pi` 匹配到 rabbitmq 等无关进程 | 词边界匹配 `[ /]{agent}( \|$)` |
| 2 | L0 cli_alive rc 被管道吃掉 | `pi --version \| head` 报 command not found 却判 PASS | 先 `command -v` 解析路径再判 rc |
| 3 | L1 CDN 多 IP 轮询误报 | Cloudflare 172.65.90.20/21/22 被判"疑似 DNS 污染" | 按 /24 网段比较 + 知名 CDN 归属判定 |
| 4 | check-slots pending 语义 | pending（没做检查）无证据引用被拒 | 仅 pass/fail 强制 evidence_ref |
| 5 | probe L2 404 误报 | 404 被判"双路径异常"，实际链路全通 | 链路可达性与业务状态码分离 |

端到端验证（pi × DeepSeek V4.1 Flash 驱动全流程）：模型正确执行 route→probe→curl 计时补充取证→判读，**并发现 bug 5**——控制反转架构下脚本管纪律、模型管判断，互相补盲区。

回归验收：`python3 verify_v2.py` → ALL PASS（含 route 10/10 与 gold 一致、gate 三路径机判正确）

## 版本历史

- **v1.0** 初版五层模型 + A/B/C/D 四段
- **v1.1** L1 反向否证三条硬判据、ENOTFOUND 四识别特征、D1「判定不修」分支
- **v1.2** 基于四宿主横评改进：核心原则5（协议冲突优先级）、段A注脚、C3 叠加判定、门禁三态、旁证鼓励、CLI 可用性前置检查
- **v2.0** 三层架构（driver + 判断槽 + 语义层），三种运行模式
- **v2.1** 三路合并（文档泛化 + 代码修复 + 验收自包含）：① 文档泛化——附录命令全部改为占位符（`<agent_config_dir>`/`<agent_name>`/`<agent_env_var>` 等），skill 不绑定任何具体 agent 或模型；② 代码修复——route 401→L3 规则冲突（曾被 `40[13]` 吞入 L2）、裸 401/403/404 串首锚定、429/5xx 数字边界、裸 stream 收窄、补 5xx→L4，cli_alive 去管道取真实 rc（"CLI 存在但报错"分支回归覆盖）；③ route 新增 `layers` 数组（段B探查顺序，401 类按协议先查 L0 再查 L3）；④ verify_v2 自包含化（跟随脚本目录、gold 内嵌、离线网络项 SKIP、BUG2 动态断言 + cat 合成回归）；⑤ 清理 capture.js 悬空引用与 comprehensive-fix-protocol 死引用
