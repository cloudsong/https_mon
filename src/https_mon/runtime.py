from __future__ import annotations

import asyncio
from dataclasses import dataclass
from typing import Callable

from https_mon.addons.proxy import ProxyAddon
from https_mon.addons.scan import ScanAddon
from https_mon.config import AppConfig
from https_mon.rules import RuleEngine


class RuntimeDependencyError(RuntimeError):
    """Raised when runtime-only dependencies are unavailable."""


@dataclass(frozen=True)
class RuntimeSummary:
    mode: str
    listen_host: str
    listen_port: int
    ca_dir: str
    upstream_proxy: str | None
    rule_count: int


def build_summary(config: AppConfig, mode: str) -> RuntimeSummary:
    return RuntimeSummary(
        mode=mode,
        listen_host=config.proxy.listen_host,
        listen_port=config.proxy.listen_port,
        ca_dir=str(config.tls.ca_dir),
        upstream_proxy=config.proxy.upstream_proxy,
        rule_count=len(config.rules),
    )


def run_proxy(config: AppConfig, mode: str, emit: Callable[[str], None] = print) -> None:
    try:
        from mitmproxy import options
        from mitmproxy.tools.dump import DumpMaster
    except ImportError as exc:
        raise RuntimeDependencyError(
            "mitmproxy is not installed. Run `python3 -m pip install -e .` first."
        ) from exc

    asyncio.run(_run_master(config, mode, emit, options.Options, DumpMaster))


def _build_addon(config: AppConfig, mode: str, emit: Callable[[str], None]) -> object:
    if mode == "scan":
        return ScanAddon(emit=emit, show_status=config.logging.scan_show_status)
    if mode == "proxy":
        return ProxyAddon(rule_engine=RuleEngine(config.rules), logging_settings=config.logging, emit=emit)
    raise ValueError(f"unsupported mode: {mode}")


async def _run_master(
    config: AppConfig,
    mode: str,
    emit: Callable[[str], None],
    options_factory: Callable[..., object],
    dump_master_cls: Callable[..., object],
) -> None:
    opts = options_factory(
        listen_host=config.proxy.listen_host,
        listen_port=config.proxy.listen_port,
        confdir=str(config.tls.ca_dir),
        ssl_insecure=config.tls.insecure_upstream,
    )
    if config.proxy.upstream_proxy:
        opts.update(mode=[f"upstream:{config.proxy.upstream_proxy}"])

    master = dump_master_cls(opts, with_termlog=False, with_dumper=False)
    master.addons.add(_build_addon(config, mode, emit))
    try:
        await master.run()
    finally:
        master.shutdown()
