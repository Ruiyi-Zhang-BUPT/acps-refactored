"""ACPs-R v0.1 命令行入口。

子命令::

    python -m acps_refactored.cli demo --out DIR
        用固定合成数据生成五份演示证据（见 :mod:`acps_refactored.demo`）。

    python -m acps_refactored.cli verify LEDGER
        用只读路径 :func:`acps_refactored.audit.verify_ledger_file` 重新核验 JSONL
        审计账本（只读文件也可核验，不需要写权限，也不会创建/修改账本）；
        通过返回 0，失败（含账本不存在/无法解析）返回 1。
"""

from __future__ import annotations

import argparse
from collections.abc import Sequence
from pathlib import Path

from .audit import verify_ledger_file
from .demo import run_demo

__all__ = ["build_parser", "main"]


def build_parser() -> argparse.ArgumentParser:
    """Build the ``acps-refactored`` argument parser (also usable in tests)."""
    parser = argparse.ArgumentParser(
        prog="acps-refactored",
        description="ACPs-R v0.1 参考原型：可复跑 demo 与审计账本核验",
    )
    subparsers = parser.add_subparsers(dest="command", required=True)

    demo_parser = subparsers.add_parser(
        "demo", help="用固定合成数据生成 demo 证据文件"
    )
    demo_parser.add_argument(
        "--out",
        required=True,
        metavar="DIR",
        help="输出目录；会先移除其中同名的五份演示证据文件再重建",
    )

    verify_parser = subparsers.add_parser(
        "verify", help="重新核验 JSONL 审计账本的 SM3 哈希链"
    )
    verify_parser.add_argument("ledger", metavar="LEDGER", help="audit-ledger.jsonl 路径")
    return parser


def _demo_command(out: str) -> int:
    report = run_demo(out)
    counts = report["counts"]
    ok, count, first_bad_seq = report["ledger"]["verify"]
    print(f"demo evidence written to: {out}")
    print(
        "cases={cases} allowed={allowed} denied={denied} masked={masked}".format(
            **counts
        )
    )
    print(f"ledger verify: ok={ok} count={count} first_bad_seq={first_bad_seq}")
    return 0


def _verify_command(ledger_path: str) -> int:
    path = Path(ledger_path)
    if not path.exists():
        print(f"verify: FAIL: ledger not found: {path}", flush=True)
        return 1
    try:
        ok, count, first_bad_seq = verify_ledger_file(path)
    except OSError as exc:  # e.g. path is a directory or unreadable
        print(f"verify: FAIL: cannot open ledger {path}: {exc}", flush=True)
        return 1
    if ok:
        print(f"verify: OK: count={count} first_bad_seq={first_bad_seq}")
        return 0
    print(f"verify: FAIL: count={count} first_bad_seq={first_bad_seq}")
    return 1


def main(argv: Sequence[str] | None = None) -> int:
    """Run the CLI and return the process exit code (0 = success)."""
    parser = build_parser()
    args = parser.parse_args(argv)
    if args.command == "demo":
        return _demo_command(args.out)
    if args.command == "verify":
        return _verify_command(args.ledger)
    parser.error(f"unknown command: {args.command!r}")  # pragma: no cover
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
