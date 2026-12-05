import gzip
from dataclasses import dataclass, field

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
from https_mon.addons.proxy import ProxyAddon
from https_mon.rules import RuleEngine


@dataclass
class FakeRequest:
    host: str
    method: str
    url: str
    path: str
    headers: dict[str, str] = field(default_factory=dict)
    content: bytes = b""
    stream: bool = False


@dataclass
class FakeResponse:
    status_code: int
    headers: dict[str, str]
    content: bytes
    stream: bool = False


@dataclass
class FakeFlow:
    request: FakeRequest
    response: FakeResponse | None = None
    metadata: dict[str, object] = field(default_factory=dict)


def build_config(*rules: Rule) -> AppConfig:
    return AppConfig(
        proxy=ProxySettings(listen_host="0.0.0.0", listen_port=8080, upstream_proxy=None),
        tls=TlsSettings(ca_dir="/tmp/ca", insecure_upstream=False),
        logging=LoggingSettings(level="info", scan_show_status=True, body_max_bytes=16),
        rules=list(rules),
    )


def make_addon(config: AppConfig, sink: list[str]) -> ProxyAddon:
    return ProxyAddon(
        rule_engine=RuleEngine(config.rules),
        logging_settings=config.logging,
        emit=sink.append,
        response_factory=lambda status_code, headers, content: FakeResponse(
            status_code=status_code,
            headers=headers,
            content=content,
        ),
    )


def test_proxy_addon_rewrites_request_and_logs_response() -> None:
    sink: list[str] = []
    config = build_config(
        Rule(
            name="rewrite-and-inspect",
            enabled=True,
            match=RuleMatch(hosts=["api2.cursor.sh"], methods=["POST"], url_regex=None, path_regex=None),
            actions=RuleActions(
                inspect_request=InspectAction(headers=True, body=True),
                inspect_response=InspectAction(headers=False, body=True),
                rewrite_request={
                    "url": "https://mirror.cursor.sh/v1/chat",
                    "headers": {"X-Debug": "1"},
                    "body": '{"alt":true}',
                },
            ),
        )
    )
    addon = make_addon(config, sink)
    flow = FakeFlow(
        request=FakeRequest(
            host="api2.cursor.sh",
            method="POST",
            url="https://api2.cursor.sh/v1/chat",
            path="/v1/chat",
            headers={"Content-Type": "application/json"},
            content=b'{"hello":"world"}',
        )
    )

    addon.request(flow)

    assert flow.request.url == "https://mirror.cursor.sh/v1/chat"
    assert flow.request.headers["X-Debug"] == "1"
    assert flow.request.content == b'{"alt":true}'
    assert any("request:rewrite-and-inspect" in line for line in sink)

    flow.response = FakeResponse(
        status_code=200,
        headers={"Content-Type": "application/json"},
        content=b'{"ok":true}',
    )
    addon.response(flow)

    assert any("response:rewrite-and-inspect" in line for line in sink)


def test_proxy_addon_returns_local_response_when_respond_matches() -> None:
    sink: list[str] = []
    config = build_config(
        Rule(
            name="mock-ping",
            enabled=True,
            match=RuleMatch(hosts=["api2.cursor.sh"], methods=None, url_regex=None, path_regex="^/ping$"),
            actions=RuleActions(
                inspect_request=InspectAction(headers=True, body=False),
                respond=RespondAction(
                    status_code=200,
                    headers={"Content-Type": "application/json"},
                    body='{"ok":true}',
                ),
            ),
        )
    )
    addon = make_addon(config, sink)
    flow = FakeFlow(
        request=FakeRequest(
            host="api2.cursor.sh",
            method="GET",
            url="https://api2.cursor.sh/ping",
            path="/ping",
        )
    )

    addon.request(flow)

    assert flow.response is not None
    assert flow.response.status_code == 200
    assert flow.response.content == b'{"ok":true}'
    assert any("respond:mock-ping" in line for line in sink)


def test_proxy_addon_ignores_unmatched_response() -> None:
    sink: list[str] = []
    config = build_config(
        Rule(
            name="only-match-other-host",
            enabled=True,
            match=RuleMatch(hosts=["other.cursor.sh"], methods=None, url_regex=None, path_regex=None),
            actions=RuleActions(inspect_response=InspectAction(headers=True, body=True)),
        )
    )
    addon = make_addon(config, sink)
    flow = FakeFlow(
        request=FakeRequest(
            host="api2.cursor.sh",
            method="GET",
            url="https://api2.cursor.sh/v1/chat",
            path="/v1/chat",
        ),
        response=FakeResponse(
            status_code=200,
            headers={"Content-Type": "application/json"},
            content=b'{"ok":true}',
        ),
    )

    addon.request(flow)
    addon.response(flow)

    assert sink == []


def test_proxy_addon_logs_headers_without_body_when_configured() -> None:
    sink: list[str] = []
    config = build_config(
        Rule(
            name="headers-only",
            enabled=True,
            match=RuleMatch(hosts=["api2.cursor.sh"], methods=["POST"], url_regex=None, path_regex="^/v1/chat$"),
            actions=RuleActions(
                inspect_request=InspectAction(headers=True, body=False),
                inspect_response=InspectAction(headers=True, body=False),
            ),
        )
    )
    addon = make_addon(config, sink)
    flow = FakeFlow(
        request=FakeRequest(
            host="api2.cursor.sh",
            method="POST",
            url="https://api2.cursor.sh/v1/chat",
            path="/v1/chat",
            headers={"Content-Type": "application/json", "X-Test": "1"},
            content=b'{"hello":"world"}',
        ),
        response=FakeResponse(
            status_code=200,
            headers={"Content-Type": "application/json", "X-Trace": "abc"},
            content=b'{"ok":true}',
        ),
    )

    addon.request(flow)
    addon.response(flow)

    assert sink[0] == (
        "request:headers-only POST https://api2.cursor.sh/v1/chat "
        "headers={'Content-Type': 'application/json', 'X-Test': '1'}"
    )
    assert sink[1] == (
        "response:headers-only POST https://api2.cursor.sh/v1/chat status=200 "
        "headers={'Content-Type': 'application/json', 'X-Trace': 'abc'}"
    )


def test_proxy_addon_logs_only_base_line_when_headers_and_body_disabled() -> None:
    sink: list[str] = []
    config = build_config(
        Rule(
            name="base-only",
            enabled=True,
            match=RuleMatch(hosts=["api2.cursor.sh"], methods=["GET"], url_regex=None, path_regex="^/status$"),
            actions=RuleActions(
                inspect_request=InspectAction(headers=False, body=False),
                inspect_response=InspectAction(headers=False, body=False),
            ),
        )
    )
    addon = make_addon(config, sink)
    flow = FakeFlow(
        request=FakeRequest(
            host="api2.cursor.sh",
            method="GET",
            url="https://api2.cursor.sh/status",
            path="/status",
            headers={"Accept": "application/json"},
            content=b'{"ping":true}',
        ),
        response=FakeResponse(
            status_code=204,
            headers={"X-Trace": "abc"},
            content=b'{"ignored":true}',
        ),
    )

    addon.request(flow)
    addon.response(flow)

    assert sink[0] == "request:base-only GET https://api2.cursor.sh/status"
    assert sink[1] == "response:base-only GET https://api2.cursor.sh/status status=204"


def test_proxy_addon_logs_gzip_request_body_as_plaintext_when_short() -> None:
    sink: list[str] = []
    config = build_config(
        Rule(
            name="gzip-body",
            enabled=True,
            match=RuleMatch(hosts=["api2.cursor.sh"], methods=["POST"], url_regex=None, path_regex="^/gzip$"),
            actions=RuleActions(inspect_request=InspectAction(headers=False, body=True)),
        )
    )
    addon = make_addon(config, sink)
    payload = gzip.compress(b'{"hello":"gzip"}')
    flow = FakeFlow(
        request=FakeRequest(
            host="api2.cursor.sh",
            method="POST",
            url="https://api2.cursor.sh/gzip",
            path="/gzip",
            headers={"Content-Encoding": "gzip", "Content-Type": "application/json"},
            content=payload,
        )
    )

    addon.request(flow)

    assert sink == ['request:gzip-body POST https://api2.cursor.sh/gzip body={"hello":"gzip"}']


def test_proxy_addon_falls_back_to_raw_text_when_gzip_body_is_invalid() -> None:
    sink: list[str] = []
    config = build_config(
        Rule(
            name="gzip-invalid",
            enabled=True,
            match=RuleMatch(hosts=["api2.cursor.sh"], methods=["POST"], url_regex=None, path_regex="^/gzip$"),
            actions=RuleActions(inspect_request=InspectAction(headers=False, body=True)),
        )
    )
    addon = make_addon(config, sink)
    flow = FakeFlow(
        request=FakeRequest(
            host="api2.cursor.sh",
            method="POST",
            url="https://api2.cursor.sh/gzip",
            path="/gzip",
            headers={"Content-Encoding": "gzip", "Content-Type": "application/octet-stream"},
            content=b"not-a-valid-gzip-stream",
        )
    )

    addon.request(flow)

    assert sink == ["request:gzip-invalid POST https://api2.cursor.sh/gzip body=not-a-valid-gzip-stream"]


def test_proxy_addon_streams_chunked_request_body_when_only_inspecting() -> None:
    sink: list[str] = []
    config = build_config(
        Rule(
            name="stream-bidi",
            enabled=True,
            match=RuleMatch(hosts=["api2.cursor.sh"], methods=["POST"], url_regex=None, path_regex="^/bidi$"),
            actions=RuleActions(inspect_request=InspectAction(headers=True, body=True)),
        )
    )
    addon = make_addon(config, sink)
    flow = FakeFlow(
        request=FakeRequest(
            host="api2.cursor.sh",
            method="POST",
            url="https://api2.cursor.sh/bidi",
            path="/bidi",
            headers={"Transfer-Encoding": "chunked", "Content-Type": "application/proto"},
        )
    )

    addon.requestheaders(flow)

    assert flow.request.stream is True


def test_proxy_addon_marks_streamed_request_body_as_omitted_in_logs() -> None:
    sink: list[str] = []
    config = build_config(
        Rule(
            name="stream-bidi",
            enabled=True,
            match=RuleMatch(hosts=["api2.cursor.sh"], methods=["POST"], url_regex=None, path_regex="^/bidi$"),
            actions=RuleActions(inspect_request=InspectAction(headers=False, body=True)),
        )
    )
    addon = make_addon(config, sink)
    flow = FakeFlow(
        request=FakeRequest(
            host="api2.cursor.sh",
            method="POST",
            url="https://api2.cursor.sh/bidi",
            path="/bidi",
            headers={"Transfer-Encoding": "chunked", "Content-Type": "application/proto"},
            stream=True,
        )
    )

    addon.request(flow)

    assert sink == ["request:stream-bidi POST https://api2.cursor.sh/bidi body=<streamed body omitted>"]


def test_proxy_addon_streams_chunked_response_body_when_only_inspecting() -> None:
    sink: list[str] = []
    config = build_config(
        Rule(
            name="stream-response",
            enabled=True,
            match=RuleMatch(hosts=["api2.cursor.sh"], methods=["GET"], url_regex=None, path_regex="^/stream$"),
            actions=RuleActions(inspect_response=InspectAction(headers=False, body=True)),
        )
    )
    addon = make_addon(config, sink)
    flow = FakeFlow(
        request=FakeRequest(
            host="api2.cursor.sh",
            method="GET",
            url="https://api2.cursor.sh/stream",
            path="/stream",
        ),
        response=FakeResponse(
            status_code=200,
            headers={"Transfer-Encoding": "chunked", "Content-Type": "text/event-stream"},
            content=b"",
        ),
    )

    addon.requestheaders(flow)
    addon.responseheaders(flow)
    addon.response(flow)

    assert flow.response is not None
    assert flow.response.stream is True
    assert sink == ["response:stream-response GET https://api2.cursor.sh/stream status=200 body=<streamed body omitted>"]
