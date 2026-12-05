from __future__ import annotations

import argparse
from pathlib import Path

from https_mon.certs import format_install_instructions, init_ca_material
from https_mon.config import load_config
from https_mon.runtime import RuntimeDependencyError, build_summary, run_proxy


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="https-mon", description="HTTPS monitoring proxy for Cursor IDE")
    subparsers = parser.add_subparsers(dest="command", required=True)

    cert_parser = subparsers.add_parser("cert", help="certificate management")
    cert_subparsers = cert_parser.add_subparsers(dest="cert_command", required=True)
    cert_init = cert_subparsers.add_parser("init", help="initialize mitmproxy CA materials")
    cert_init.add_argument("--ca-dir", default="~/.local/share/https-mon/ca")

    run_parser = subparsers.add_parser("run", help="run the proxy")
    run_parser.add_argument("--mode", choices=["scan", "proxy"], required=True)
    run_parser.add_argument("--config", required=True, type=Path)

    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    try:
        if args.command == "cert":
            info = init_ca_material(args.ca_dir)
            print(format_install_instructions(info))
            return 0

        config = load_config(args.config)
        summary = build_summary(config, args.mode)
        print(
            f"mode={summary.mode} listen={summary.listen_host}:{summary.listen_port} "
            f"ca_dir={summary.ca_dir} rules={summary.rule_count} upstream={summary.upstream_proxy}"
        )
        run_proxy(config, args.mode)
        return 0
    except RuntimeDependencyError as exc:
        print(f"dependency error: {exc}")
        return 2
    except Exception as exc:
        print(f"error: {exc}")
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
