import ipaddress
from typing import List

from .ast_nodes import AstCondition, DetectionRule, Threshold
from .lexer import LexerError, Token, lex


class ParseError(ValueError):
    def __init__(self, message: str, position: int = None):
        detail = "{} at position {}".format(message, position) if position is not None else message
        super().__init__(detail)


EVENT_MAP = {
    "ssh_failed_login": ("authentication", "Status", "eq", "failure"),
    "network_connection": ("network_connection", "Protocol", "eq", "TCP"),
    "process_creation": ("process_creation", "Image", "neq", ""),
    "file_access": ("file_access", "Accesses", "neq", ""),
}

OPERATOR_MAP = {">": "gt", "<": "lt", ">=": "gte", "<=": "lte", "=": "eq", "==": "eq", "!=": "neq",
               "gt": "gt", "gte": "gte", "lt": "lt", "lte": "lte", "eq": "eq", "neq": "neq"}

LAB_INTERNAL_NETWORKS = tuple(
    ipaddress.IPv4Network(value) for value in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16")
)


def _external_lab_networks() -> List[str]:
    networks = [ipaddress.IPv4Network("0.0.0.0/0")]
    for internal in LAB_INTERNAL_NETWORKS:
        networks = [
            remaining
            for network in networks
            for remaining in (
                list(network.address_exclude(internal)) if internal.subnet_of(network) else [network]
            )
        ]
    return [str(network) for network in networks]


class Parser:
    def __init__(self, text: str):
        self.text = text
        self.tokens = lex(text)
        self.position = 0

    def parse(self) -> DetectionRule:
        self._accept("KEYWORD", "alert")
        self._accept("KEYWORD", "on")
        event = self._accept("IDENTIFIER").value
        if event not in EVENT_MAP:
            raise ParseError("Unsupported event identifier '{}'".format(event), self._current().position)

        self._accept("KEYWORD", "count")
        operator = OPERATOR_MAP.get(str(self._accept("OP").value))
        if operator not in {"gt", "gte", "lt", "lte", "eq", "neq"}:
            raise ParseError("Unsupported count comparison operator", self._previous().position)

        threshold_value = self._accept("NUMBER").value
        if not isinstance(threshold_value, int) or threshold_value <= 0:
            raise ParseError("Count threshold must be a positive integer", self._previous().position)

        self._accept("KEYWORD", "within")
        time_amount, time_unit = self._accept("TIME").value
        window_seconds = self._time_to_seconds(time_amount, time_unit)

        source = None
        if self._check("KEYWORD", "from"):
            self._advance()
            source_name = self._accept("IDENTIFIER").value
            if source_name == "internal_ip":
                source = [str(network) for network in LAB_INTERNAL_NETWORKS]
            elif source_name == "external_ip":
                source = _external_lab_networks()
            else:
                raise ParseError("Unsupported source condition '{}'".format(source_name), self._previous().position)

        if not self._check("EOF"):
            token = self._current()
            raise ParseError("Unexpected token {!r}".format(token.value), token.position)

        event_type, field, event_operator, event_value = EVENT_MAP[event]
        conditions = []
        if field is not None:
            conditions.append(AstCondition(field, event_operator, event_value))
        if source is not None:
            conditions.append(AstCondition("SourceIp", "cidr", source))
        if not conditions:
            raise ParseError("Event '{}' requires at least one supported condition".format(event), len(self.text))

        name = "Detect " + event.replace("_", " ")
        return DetectionRule(
            name=name,
            description="DSL-generated detection rule.",
            event_type=event_type,
            conditions=conditions,
            threshold=Threshold(
                count=threshold_value, window_seconds=window_seconds, operator=operator
            ),
        )

    @staticmethod
    def _time_to_seconds(amount: int, unit: str) -> int:
        if unit == "ms":
            if amount % 1000:
                raise ParseError("Time windows must be whole seconds")
            return amount // 1000
        return amount * {"s": 1, "m": 60, "h": 3600, "d": 86400}[unit]

    def _accept(self, kind: str, value: object = None) -> Token:
        token = self._current()
        if token.kind != kind or (value is not None and token.value != value):
            expected = value if value is not None else kind
            raise ParseError("Expected {!r}, found {!r}".format(expected, token.value), token.position)
        return self._advance()

    def _check(self, kind: str, value: object = None) -> bool:
        token = self._current()
        return token.kind == kind and (value is None or token.value == value)

    def _advance(self) -> Token:
        token = self._current()
        if not self._check("EOF"):
            self.position += 1
        return token

    def _previous(self) -> Token:
        return self.tokens[max(0, self.position - 1)]

    def _current(self) -> Token:
        return self.tokens[self.position]


def parse_rule(text: str) -> DetectionRule:
    try:
        return Parser(text).parse()
    except LexerError:
        raise
