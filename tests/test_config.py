from pathlib import Path

import pytest

from https_mon.config import ConfigError, load_config


def test_load_config_applies_defaults_and_expands_ca_dir(tmp_path: Path) -> None:
    config_path = tmp_path / "config.yaml"
    config_path.write_text(
        """
proxy:
  listen_port: 9090
rules: []
""".strip(),
        encoding="utf-8",
    )

    config = load_config(config_path)

    assert config.proxy.listen_host == "0.0.0.0"
    assert config.proxy.listen_port == 9090
    assert config.tls.ca_dir.is_absolute()
    assert config.logging.body_max_bytes == 4096
    assert config.rules == []


def test_load_config_rejects_invalid_port(tmp_path: Path) -> None:
    config_path = tmp_path / "config.yaml"
    config_path.write_text(
        """
proxy:
  listen_port: 70000
rules: []
""".strip(),
        encoding="utf-8",
    )

    with pytest.raises(ConfigError, match="listen_port"):
        load_config(config_path)


def test_load_config_requires_rule_name_and_actions(tmp_path: Path) -> None:
    config_path = tmp_path / "config.yaml"
    config_path.write_text(
        """
rules:
  - match:
      hosts: [api2.cursor.sh]
    actions: {}
""".strip(),
        encoding="utf-8",
    )

    with pytest.raises(ConfigError, match="rule"):
        load_config(config_path)
