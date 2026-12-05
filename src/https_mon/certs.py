from __future__ import annotations

import asyncio
from dataclasses import dataclass
from pathlib import Path


from https_mon.runtime import RuntimeDependencyError


@dataclass(frozen=True)
class CertificateInfo:
    ca_dir: Path
    cert_pem: Path
    cert_cer: Path
    cert_p12: Path


def init_ca_material(ca_dir: str | Path) -> CertificateInfo:
    ca_path = Path(ca_dir).expanduser()
    ca_path.mkdir(parents=True, exist_ok=True)

    try:
        from mitmproxy import options
        from mitmproxy.tools.dump import DumpMaster
    except ImportError as exc:
        raise RuntimeDependencyError(
            "mitmproxy is not installed. Run `python3 -m pip install -e .` before `cert init`."
        ) from exc

    asyncio.run(_prime_master(ca_path, options.Options, DumpMaster))

    info = CertificateInfo(
        ca_dir=ca_path,
        cert_pem=ca_path / "mitmproxy-ca-cert.pem",
        cert_cer=ca_path / "mitmproxy-ca-cert.cer",
        cert_p12=ca_path / "mitmproxy-ca-cert.p12",
    )
    missing = [str(path) for path in (info.cert_pem, info.cert_cer, info.cert_p12) if not path.exists()]
    if missing:
        raise RuntimeError(f"certificate files were not generated: {', '.join(missing)}")

    return info


def format_install_instructions(info: CertificateInfo) -> str:
    return "\n".join(
        [
            f"CA dir: {info.ca_dir}",
            f"PEM: {info.cert_pem}",
            f"CER: {info.cert_cer}",
            f"P12: {info.cert_p12}",
            "Win11 import suggestion: install the CER file into 'Trusted Root Certification Authorities'.",
        ]
    )


async def _prime_master(ca_path: Path, options_factory: object, dump_master_cls: object) -> None:
    master = dump_master_cls(
        options_factory(listen_host="127.0.0.1", listen_port=0, confdir=str(ca_path)),
        with_termlog=False,
        with_dumper=False,
    )
    loop = asyncio.get_running_loop()
    loop.call_later(0.1, master.shutdown)
    try:
        await master.run()
    finally:
        master.shutdown()
