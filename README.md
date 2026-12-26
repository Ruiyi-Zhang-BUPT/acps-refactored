# acps-refactored — ACPs 重构版（ACPs-R）v0.1 共享核心

Python 3.12+ 共享包：ACPs 治理语义 + MCP Binding + A2A Binding + 393 号文合规控制。
被 `zhangruiyi-felix-deerflow`、`zhangruiyi-felix-chatdev`、`zhangruiyi-felix-pilotdeck`
三个本地重构项目共同依赖；`zhangruiyi-felix-testtools` 用独立 oracle 验证它导出的交互轨迹。

- 规范：`../docs/architecture/acps-refactored.md`
- 术语：`../GLOSSARY.md`
- 决策：`../docs/adr/0001`..`0008`
- spec：`.scratch/acps-r-v0.1/spec.md`
- tickets：`.scratch/acps-r-v0.1/issues/NN-*.md`
- 标准来源：`../docs/standards/393-requirements.md`、`../docs/standards/protocol-gap-and-mapping.md`

## 开发

```bash
# 测试（pytest 配置了 pythonpath=src，无需安装）
.venv/bin/python -m pytest

# 可复跑 demo（由 ticket 08 交付后可用）
.venv/bin/python -m acps_refactored.cli demo --out evidence/demo-out
.venv/bin/python -m acps_refactored.cli verify evidence/demo-out/audit-ledger.jsonl
```

> v0.1 是本地参考原型：SM3 摘要为国产化默认；保管库加密与签名是演示级实现，
> 不可当作生产密码系统。原始个人数据只允许使用合成测试数据。
