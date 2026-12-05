from __future__ import annotations

import re
from dataclasses import dataclass

from https_mon.config import InspectAction, RespondAction, Rule


@dataclass(frozen=True)
class RequestContext:
    host: str
    method: str
    url: str
    path: str


@dataclass(frozen=True)
class RequestPlan:
    matched_rules: list[Rule]
    inspect_request_rules: list["InspectRule"]
    inspect_response_rules: list["InspectRule"]
    rewrite_request: dict[str, object] | None
    rewrite_rule_name: str | None
    respond: RespondAction | None
    respond_rule_name: str | None


@dataclass(frozen=True)
class InspectRule:
    name: str
    action: InspectAction


class RuleEngine:
    def __init__(self, rules: list[Rule]) -> None:
        self._rules = rules

    def plan_request(self, request: RequestContext) -> RequestPlan:
        matched_rules: list[Rule] = []
        inspect_request_rules: list[InspectRule] = []
        inspect_response_rules: list[InspectRule] = []
        rewrite_request: dict[str, object] | None = None
        rewrite_rule_name: str | None = None
        respond: RespondAction | None = None
        respond_rule_name: str | None = None

        normalized = RequestContext(
            host=request.host.lower(),
            method=request.method.upper(),
            url=request.url,
            path=request.path,
        )

        for rule in self._rules:
            if not rule.enabled or not self._matches(rule, normalized):
                continue

            matched_rules.append(rule)

            if rule.actions.inspect_request is not None:
                inspect_request_rules.append(InspectRule(name=rule.name, action=rule.actions.inspect_request))
            if rule.actions.inspect_response is not None:
                inspect_response_rules.append(InspectRule(name=rule.name, action=rule.actions.inspect_response))
            if rewrite_request is None and rule.actions.rewrite_request is not None:
                rewrite_request = rule.actions.rewrite_request
                rewrite_rule_name = rule.name
            if respond is None and rule.actions.respond is not None:
                respond = rule.actions.respond
                respond_rule_name = rule.name

        return RequestPlan(
            matched_rules=matched_rules,
            inspect_request_rules=inspect_request_rules,
            inspect_response_rules=inspect_response_rules,
            rewrite_request=rewrite_request,
            rewrite_rule_name=rewrite_rule_name,
            respond=respond,
            respond_rule_name=respond_rule_name,
        )

    def _matches(self, rule: Rule, request: RequestContext) -> bool:
        matcher = rule.match
        if matcher.hosts is not None and request.host not in {host.lower() for host in matcher.hosts}:
            return False
        if matcher.methods is not None and request.method not in {method.upper() for method in matcher.methods}:
            return False
        if matcher.url_regex is not None and re.search(matcher.url_regex, request.url) is None:
            return False
        if matcher.path_regex is not None and re.search(matcher.path_regex, request.path) is None:
            return False
        return True
