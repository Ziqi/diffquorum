# DiffQuorum

[![OpenSSF Best Practices](https://www.bestpractices.dev/projects/16755/badge)](https://www.bestpractices.dev/projects/16755)
[![SLSA 3](https://slsa.dev/images/gh-badge-level3.svg)](https://github.com/Ziqi/diffquorum/attestations)
[![CI](https://github.com/Ziqi/diffquorum/actions/workflows/ci.yml/badge.svg)](https://github.com/Ziqi/diffquorum/actions/workflows/ci.yml)

> [English](./README.md) | **简体中文** · `v0.6.0` · Python 3.10+ 标准库（零第三方依赖） · [完整 CLI 手册](./docs/CLI_REFERENCE.md)

零第三方依赖的确定性核验引擎：提供 **哈希绑定盲审（`SHA-256`）**、**训考物理隔离金库校验** 与 **Rogan-Gladen 统计评委偏差校准**。

> **模型提取，代码裁决。**  
> 审稿模型与自动评委仅输出候选裁定；提交原件的密码学指纹（`SHA-256` / `HMAC-SHA256`）、训练集与盲测金库的物理 inode 隔离以及带 95% Wilson 置信区间的纠偏真实通过率，全部由纯标准库确定性代码核验后方可放行。

## 30 秒快速体验

```bash
# 方式一：官方 Homebrew Tap（macOS / Linuxbrew）
brew install Ziqi/tap/diffquorum
diffquorum rogan-gladen --observed-passes 82 --total 100 --sensitivity 0.94 --specificity 0.92

# 方式二：克隆直跑（纯 Python 3.10+ 标准库，零 pip 依赖）
git clone https://github.com/Ziqi/diffquorum.git && cd diffquorum
python3 scripts/diffquorum.py init --root /tmp/dq-demo
python3 scripts/diffquorum.py quorum --root /tmp/dq-demo --topic "核验哈希盲审与防假会门禁"
python3 scripts/diffquorum.py rogan-gladen --observed-passes 82 --total 100 --sensitivity 0.94 --specificity 0.92
```

## 代码核验的不变量

| 核验支柱 | 确定性数学与系统不变量 | CLI 子命令 |
| :--- | :--- | :--- |
| **哈希绑定盲审（`SHA-256`）** | 拦截单模型自导自演（`SOLO_SYNTHESIS`）；强制核验至少 2 份独立作者、不同来源且哈希不重合的提交并绑定 `--diff-sha256` 后方准出具 `MULTI_SEAT_DECISION`；导出匿名化 `Peer A/B/C` 盲审包（`blind_packet.md`）与本地 `reveal_map.json`。 | `quorum`, `quorum-submit`, `quorum-blind`, `quorum-resolve`, `bundle-ast` |
| **训考物理隔离金库** | 基于 `realpath` 与双向 `(st_dev, st_ino)` 祖先路径比对证明训练集与盲测考库物理不相交（免疫软链 `..` 穿越与大小写不敏感文件系统），同步执行样本 ID 零污染门禁。 | `exam-isolation`, `blind-eval-check`, `mm-verify` |
| **Rogan-Gladen 统计校准** | 在双类黄金标注集上严格核验二值自动评委的灵敏度 `Se`、特异度 `Sp`、`Youden's J` 与 `Cohen's Kappa`（杜绝非布尔字符串误判），并输出带渐近 95% Wilson 置信区间的 Rogan-Gladen 纠偏真实通过率。 | `judge-calibrate`, `rogan-gladen` |
| **密码学锚点与发版门禁** | 校验 `HMAC-SHA256` 跨节点审批锚点（`--key-file` `0600` `O_NOFOLLOW`）、零信任 `#fragment` 能力令牌（三重 `HMAC` + 单次 `jti`）、防漏更文档提交钩子与逐比特可重现源码归档。 | `anchor-verify`, `capability-verify`, `release-preflight`, `archive` |
| **跨会话协作与治理工具集** | 提供 `fcntl.flock` 互斥锁、派活前 `<1s` 可写性预检、零删除 `SHA-256` 台账折叠、决策复盘样本导出（`RIGHT -> SFT`、`WRONG -> SFT + DPO`）与声明式流水线校验。 | [`docs/CLI_REFERENCE.md`](./docs/CLI_REFERENCE.md) · [`docs/PITFALLS_AND_FIXES.md`](./docs/PITFALLS_AND_FIXES.md) |

## 可复现性校验与质量保障

```bash
python3 -W error -m unittest discover -s tests -v
python3 -W error tests/test_coverage_gate.py --min-coverage 90.0
python3 -W error tests/fuzz_diffquorum.py --iterations 2000
python3 -W error scripts/diffquorum.py sanitize-lint --target .
```

- **质量保障**：OpenSSF Best Practices 银牌（`#16755`） · Sigstore SLSA Build L3 · `REUSE 3.3` · 核心语句覆盖率 `93.10%` · 2,000 轮模糊测试门禁 · [SECURITY_ASSURANCE_CASE.md](./SECURITY_ASSURANCE_CASE.md)。
- **模块化技能卡**：[`diffquorum-quorum`](./skills/diffquorum-quorum/SKILL.md) · [`diffquorum-gate`](./skills/diffquorum-gate/SKILL.md) · [`diffquorum-coord`](./skills/diffquorum-coord/SKILL.md)。
- **协议与文档**：[MIT License](./LICENSE) · [CHANGELOG.md](./CHANGELOG.md) · [SECURITY.md](./SECURITY.md) · [English](./README.md)。
