from __future__ import annotations

import gzip
from dataclasses import dataclass
from typing import Callable
from urllib.parse import urlsplit

from https_mon.config import InspectAction
from https_mon.config import LoggingSettings, RespondAction
from https_mon.log import format_bytes_for_log
from https_mon.rules import InspectRule, RequestContext, RequestPlan, RuleEngine


def _default_response_factory(status_code: int, headers: dict[str, str], content: bytes) -> object:
    from mitmproxy import http

    return http.Response.make(status_code, content, headers)


@dataclass
class ProxyAddon:
    rule_engine: RuleEngine
    logging_settings: LoggingSettings
    emit: Callable[[str], None]
    response_factory: Callable[[int, dict[str, str], bytes], object] = _default_response_factory

    def requestheaders(self, flow: object) -> None:
        request = flow.request
        plan = self._build_plan(request)
        flow.metadata["https_mon_plan"] = plan
        if self._should_stream_request(request, plan):
            request.stream = True

    def responseheaders(self, flow: object) -> None:
        plan = flow.metadata.get("https_mon_plan")
        if not isinstance(plan, RequestPlan) or flow.response is None:
            return

        if self._should_stream_response(flow.response, plan):
            flow.response.stream = True

    def request(self, flow: object) -> None:
        request = flow.request
        plan = flow.metadata.get("https_mon_plan")
        if not isinstance(plan, RequestPlan):
            plan = self._build_plan(request)
        flow.metadata["https_mon_plan"] = plan

        for inspect_rule in plan.inspect_request_rules:
            self.emit(self._format_request_log(inspect_rule, request))

        if plan.rewrite_request is not None:
            self._apply_rewrite(request, plan)

        if plan.respond is not None:
            flow.response = self._build_response(plan.respond)
            if plan.respond_rule_name is not None:
                self.emit(f"respond:{plan.respond_rule_name} {request.method} {request.url} -> {plan.respond.status_code}")

    def response(self, flow: object) -> None:
        plan = flow.metadata.get("https_mon_plan")
        if not isinstance(plan, RequestPlan) or flow.response is None:
            return

        for inspect_rule in plan.inspect_response_rules:
            self.emit(self._format_response_log(inspect_rule, flow.request, flow.response))

    def _apply_rewrite(self, request: object, plan: RequestPlan) -> None:
        rewrite = plan.rewrite_request or {}
        if "url" in rewrite:
            request.url = str(rewrite["url"])
            parsed = urlsplit(request.url)
            request.host = parsed.hostname or request.host
            request.path = parsed.path or "/"
            if parsed.query:
                request.path = f"{request.path}?{parsed.query}"
        if "headers" in rewrite:
            for key, value in dict(rewrite["headers"]).items():
                request.headers[str(key)] = str(value)
        if "body" in rewrite:
            request.content = str(rewrite["body"]).encode("utf-8")

        if plan.rewrite_rule_name is not None:
            self.emit(f"rewrite:{plan.rewrite_rule_name} {request.method} {request.url}")

    def _build_response(self, respond: RespondAction) -> object:
        return self.response_factory(respond.status_code, respond.headers, respond.body.encode("utf-8"))

    def _format_request_log(self, inspect_rule: InspectRule, request: object) -> str:
        parts = [f"request:{inspect_rule.name} {request.method} {request.url}"]
        parts.extend(self._format_optional_parts(inspect_rule.action, request))
        return " ".join(parts)

    def _format_response_log(self, inspect_rule: InspectRule, request: object, response: object) -> str:
        parts = [f"response:{inspect_rule.name} {request.method} {request.url} status={response.status_code}"]
        parts.extend(self._format_optional_parts(inspect_rule.action, response))
        return " ".join(parts)

    def _format_optional_parts(self, inspect_action: InspectAction, message: object) -> list[str]:
        parts: list[str] = []
        if inspect_action.headers:
            headers = getattr(message, "headers", {})
            parts.append(f"headers={self._format_headers(headers)}")
        if inspect_action.body:
            if getattr(message, "stream", False):
                body_preview = "<streamed body omitted>"
            else:
                content = self._decode_content_for_log(message)
                body_preview = format_bytes_for_log(content, self.logging_settings.body_max_bytes)
            parts.append(f"body={body_preview}")
        return parts

    def _format_headers(self, headers: object) -> str:
        try:
            return str(dict(headers))
        except (TypeError, ValueError):
            return str(headers)

    def _decode_content_for_log(self, message: object) -> bytes:
        content = getattr(message, "content", b"")
        if not isinstance(content, bytes):
            return b""

        if not self._is_gzip_encoded(getattr(message, "headers", {})):
            return content

        try:
            return gzip.decompress(content)
        except (gzip.BadGzipFile, OSError, EOFError):
            return content

    def _is_gzip_encoded(self, headers: object) -> bool:
        try:
            items = dict(headers).items()
        except (TypeError, ValueError):
            return False

        for key, value in items:
            if str(key).lower() != "content-encoding":
                continue
            encodings = [item.strip().lower() for item in str(value).split(",")]
            return "gzip" in encodings
        return False

    def _build_plan(self, request: object) -> RequestPlan:
        return self.rule_engine.plan_request(
            RequestContext(
                host=request.host,
                method=request.method,
                url=request.url,
                path=request.path,
            )
        )

    def _should_stream_request(self, request: object, plan: RequestPlan) -> bool:
        if plan.rewrite_request is not None or plan.respond is not None:
            return False
        if not any(rule.action.body for rule in plan.inspect_request_rules):
            return False
        return self._has_chunked_transfer_encoding(getattr(request, "headers", {}))

    def _should_stream_response(self, response: object, plan: RequestPlan) -> bool:
        if not any(rule.action.body for rule in plan.inspect_response_rules):
            return False
        return self._has_chunked_transfer_encoding(getattr(response, "headers", {}))

    def _has_chunked_transfer_encoding(self, headers: object) -> bool:
        try:
            items = dict(headers).items()
        except (TypeError, ValueError):
            return False

        for key, value in items:
            if str(key).lower() != "transfer-encoding":
                continue
            encodings = [item.strip().lower() for item in str(value).split(",")]
            return "chunked" in encodings
        return False
