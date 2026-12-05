from https_mon.config import (
    AppConfig,
    InspectAction,
    LoggingSettings,
    ProxySettings,
    RespondAction,
    Rule,
    RuleActions,
    RuleMatch,
    TlsSettings,
)
from https_mon.rules import RequestContext, RuleEngine


def build_config(*rules: Rule) -> AppConfig:
    return AppConfig(
        proxy=ProxySettings(listen_host="0.0.0.0", listen_port=8080, upstream_proxy=None),
        tls=TlsSettings(ca_dir="/tmp/ca", insecure_upstream=False),
        logging=LoggingSettings(level="info", scan_show_status=True, body_max_bytes=4096),
        rules=list(rules),
    )


def test_rule_engine_matches_host_method_and_url_regex() -> None:
    config = build_config(
        Rule(
            name="match-api",
            enabled=True,
            match=RuleMatch(
                hosts=["api2.cursor.sh"],
                methods=["POST"],
                url_regex=r"^https://api2\.cursor\.sh/v1/",
                path_regex=None,
            ),
            actions=RuleActions(inspect_request=InspectAction(headers=True, body=False)),
        )
    )
    engine = RuleEngine(config.rules)
    request = RequestContext(
        host="api2.cursor.sh",
        method="POST",
        url="https://api2.cursor.sh/v1/chat",
        path="/v1/chat",
    )

    plan = engine.plan_request(request)

    assert [rule.name for rule in plan.matched_rules] == ["match-api"]
    assert [rule.name for rule in plan.inspect_request_rules] == ["match-api"]
    assert plan.inspect_request_rules[0].action == InspectAction(headers=True, body=False)


def test_rule_engine_applies_first_rewrite_and_first_respond_only() -> None:
    config = build_config(
        Rule(
            name="rewrite-first",
            enabled=True,
            match=RuleMatch(hosts=["api2.cursor.sh"], methods=None, url_regex=None, path_regex=None),
            actions=RuleActions(rewrite_request={"url": "https://mirror.cursor.sh/v1/chat"}),
        ),
        Rule(
            name="rewrite-second",
            enabled=True,
            match=RuleMatch(hosts=["api2.cursor.sh"], methods=None, url_regex=None, path_regex=None),
            actions=RuleActions(rewrite_request={"url": "https://ignored.cursor.sh/v1/chat"}),
        ),
        Rule(
            name="respond-first",
            enabled=True,
            match=RuleMatch(hosts=["api2.cursor.sh"], methods=None, url_regex=None, path_regex=None),
            actions=RuleActions(
                respond=RespondAction(status_code=200, headers={"Content-Type": "application/json"}, body='{"ok":true}')
            ),
        ),
        Rule(
            name="respond-second",
            enabled=True,
            match=RuleMatch(hosts=["api2.cursor.sh"], methods=None, url_regex=None, path_regex=None),
            actions=RuleActions(
                respond=RespondAction(status_code=500, headers={"Content-Type": "text/plain"}, body="ignored")
            ),
        ),
    )
    engine = RuleEngine(config.rules)

    plan = engine.plan_request(
        RequestContext(
            host="api2.cursor.sh",
            method="GET",
            url="https://api2.cursor.sh/v1/chat",
            path="/v1/chat",
        )
    )

    assert plan.rewrite_request == {"url": "https://mirror.cursor.sh/v1/chat"}
    assert plan.respond.status_code == 200
    assert plan.respond.body == '{"ok":true}'


def test_rule_engine_collects_response_inspection_rules() -> None:
    config = build_config(
        Rule(
            name="inspect-response",
            enabled=True,
            match=RuleMatch(hosts=["api2.cursor.sh"], methods=None, url_regex=None, path_regex=None),
            actions=RuleActions(inspect_response=InspectAction(headers=True, body=True)),
        )
    )
    engine = RuleEngine(config.rules)

    plan = engine.plan_request(
        RequestContext(
            host="api2.cursor.sh",
            method="GET",
            url="https://api2.cursor.sh/status",
            path="/status",
        )
    )

    assert [rule.name for rule in plan.inspect_response_rules] == ["inspect-response"]
    assert plan.inspect_response_rules[0].action == InspectAction(headers=True, body=True)
