from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import yaml


class ConfigError(ValueError):
    """Raised when the YAML configuration is invalid."""


@dataclass(frozen=True)
class ProxySettings:
    listen_host: str
    listen_port: int
    upstream_proxy: str | None


@dataclass(frozen=True)
class TlsSettings:
    ca_dir: Path
    insecure_upstream: bool

    def __post_init__(self) -> None:
        object.__setattr__(self, "ca_dir", Path(self.ca_dir))


@dataclass(frozen=True)
class LoggingSettings:
    level: str
    scan_show_status: bool
    body_max_bytes: int


@dataclass(frozen=True)
class InspectAction:
    headers: bool = False
    body: bool = False


@dataclass(frozen=True)
class RespondAction:
    status_code: int
    headers: dict[str, str] = field(default_factory=dict)
    body: str = ""


@dataclass(frozen=True)
class RuleMatch:
    hosts: list[str] | None
    methods: list[str] | None
    url_regex: str | None
    path_regex: str | None


@dataclass(frozen=True)
class RuleActions:
    inspect_request: InspectAction | None = None
    inspect_response: InspectAction | None = None
    rewrite_request: dict[str, Any] | None = None
    respond: RespondAction | None = None


@dataclass(frozen=True)
class Rule:
    name: str
    enabled: bool
    match: RuleMatch
    actions: RuleActions


@dataclass(frozen=True)
class AppConfig:
    proxy: ProxySettings
    tls: TlsSettings
    logging: LoggingSettings
    rules: list[Rule]


def load_config(path: str | Path) -> AppConfig:
    config_path = Path(path)
    with config_path.open("r", encoding="utf-8") as handle:
        raw = yaml.safe_load(handle) or {}

    if not isinstance(raw, dict):
        raise ConfigError("config root must be a mapping")

    proxy_section = _mapping(raw.get("proxy", {}), "proxy")
    tls_section = _mapping(raw.get("tls", {}), "tls")
    logging_section = _mapping(raw.get("logging", {}), "logging")
    raw_rules = raw.get("rules", [])

    proxy = ProxySettings(
        listen_host=_string(proxy_section.get("listen_host", "0.0.0.0"), "proxy.listen_host"),
        listen_port=_port(proxy_section.get("listen_port", 8080), "proxy.listen_port"),
        upstream_proxy=_optional_string(proxy_section.get("upstream_proxy"), "proxy.upstream_proxy"),
    )
    tls = TlsSettings(
        ca_dir=Path(_string(tls_section.get("ca_dir", "~/.local/share/https-mon/ca"), "tls.ca_dir")).expanduser(),
        insecure_upstream=_boolean(tls_section.get("insecure_upstream", False), "tls.insecure_upstream"),
    )
    logging = LoggingSettings(
        level=_string(logging_section.get("level", "info"), "logging.level"),
        scan_show_status=_boolean(logging_section.get("scan_show_status", True), "logging.scan_show_status"),
        body_max_bytes=_positive_int(logging_section.get("body_max_bytes", 4096), "logging.body_max_bytes"),
    )
    rules = _parse_rules(raw_rules)
    return AppConfig(proxy=proxy, tls=tls, logging=logging, rules=rules)


def _parse_rules(raw_rules: Any) -> list[Rule]:
    if not isinstance(raw_rules, list):
        raise ConfigError("rules must be a list")

    parsed: list[Rule] = []
    for index, item in enumerate(raw_rules):
        rule_prefix = f"rule[{index}]"
        section = _mapping(item, rule_prefix)
        name = section.get("name")
        if not isinstance(name, str) or not name.strip():
            raise ConfigError(f"{rule_prefix}.name is required")

        match_section = _mapping(section.get("match", {}), f"{rule_prefix}.match")
        actions_section = _mapping(section.get("actions", {}), f"{rule_prefix}.actions")
        actions = RuleActions(
            inspect_request=_parse_inspect_action(actions_section.get("inspect_request"), f"{rule_prefix}.actions.inspect_request"),
            inspect_response=_parse_inspect_action(actions_section.get("inspect_response"), f"{rule_prefix}.actions.inspect_response"),
            rewrite_request=_parse_rewrite_action(actions_section.get("rewrite_request"), f"{rule_prefix}.actions.rewrite_request"),
            respond=_parse_respond_action(actions_section.get("respond"), f"{rule_prefix}.actions.respond"),
        )
        if not any(
            [
                actions.inspect_request,
                actions.inspect_response,
                actions.rewrite_request,
                actions.respond,
            ]
        ):
            raise ConfigError(f"{rule_prefix} must define at least one action")

        parsed.append(
            Rule(
                name=name,
                enabled=_boolean(section.get("enabled", True), f"{rule_prefix}.enabled"),
                match=RuleMatch(
                    hosts=_optional_string_list(match_section.get("hosts"), f"{rule_prefix}.match.hosts"),
                    methods=_optional_upper_string_list(match_section.get("methods"), f"{rule_prefix}.match.methods"),
                    url_regex=_optional_string(match_section.get("url_regex"), f"{rule_prefix}.match.url_regex"),
                    path_regex=_optional_string(match_section.get("path_regex"), f"{rule_prefix}.match.path_regex"),
                ),
                actions=actions,
            )
        )
    return parsed


def _parse_inspect_action(value: Any, field_name: str) -> InspectAction | None:
    if value is None:
        return None
    section = _mapping(value, field_name)
    return InspectAction(
        headers=_boolean(section.get("headers", False), f"{field_name}.headers"),
        body=_boolean(section.get("body", False), f"{field_name}.body"),
    )


def _parse_rewrite_action(value: Any, field_name: str) -> dict[str, Any] | None:
    if value is None:
        return None
    section = _mapping(value, field_name)
    rewrite: dict[str, Any] = {}
    if "url" in section:
        rewrite["url"] = _string(section["url"], f"{field_name}.url")
    if "headers" in section:
        rewrite["headers"] = _string_map(section["headers"], f"{field_name}.headers")
    if "body" in section:
        rewrite["body"] = _string(section["body"], f"{field_name}.body")
    if not rewrite:
        raise ConfigError(f"{field_name} must define at least one change")
    return rewrite


def _parse_respond_action(value: Any, field_name: str) -> RespondAction | None:
    if value is None:
        return None
    section = _mapping(value, field_name)
    return RespondAction(
        status_code=_port_like_status(section.get("status_code", 200), f"{field_name}.status_code"),
        headers=_string_map(section.get("headers", {}), f"{field_name}.headers"),
        body=_string(section.get("body", ""), f"{field_name}.body"),
    )


def _mapping(value: Any, field_name: str) -> dict[str, Any]:
    if not isinstance(value, dict):
        raise ConfigError(f"{field_name} must be a mapping")
    return value


def _string(value: Any, field_name: str) -> str:
    if not isinstance(value, str) or not value:
        raise ConfigError(f"{field_name} must be a non-empty string")
    return value


def _optional_string(value: Any, field_name: str) -> str | None:
    if value is None:
        return None
    return _string(value, field_name)


def _boolean(value: Any, field_name: str) -> bool:
    if not isinstance(value, bool):
        raise ConfigError(f"{field_name} must be a boolean")
    return value


def _positive_int(value: Any, field_name: str) -> int:
    if not isinstance(value, int) or value <= 0:
        raise ConfigError(f"{field_name} must be a positive integer")
    return value


def _port(value: Any, field_name: str) -> int:
    if not isinstance(value, int) or not (1 <= value <= 65535):
        raise ConfigError(f"{field_name} must be between 1 and 65535")
    return value


def _port_like_status(value: Any, field_name: str) -> int:
    if not isinstance(value, int) or not (100 <= value <= 599):
        raise ConfigError(f"{field_name} must be a valid HTTP status code")
    return value


def _optional_string_list(value: Any, field_name: str) -> list[str] | None:
    if value is None:
        return None
    if not isinstance(value, list) or not value:
        raise ConfigError(f"{field_name} must be a non-empty list")
    output: list[str] = []
    for item in value:
        output.append(_string(item, field_name))
    return output


def _optional_upper_string_list(value: Any, field_name: str) -> list[str] | None:
    items = _optional_string_list(value, field_name)
    if items is None:
        return None
    return [item.upper() for item in items]


def _string_map(value: Any, field_name: str) -> dict[str, str]:
    section = _mapping(value, field_name)
    output: dict[str, str] = {}
    for key, item in section.items():
        if not isinstance(key, str) or not key:
            raise ConfigError(f"{field_name} keys must be non-empty strings")
        output[key] = _string(item, f"{field_name}.{key}")
    return output
