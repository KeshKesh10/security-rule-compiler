import pytest

from backend.ast_nodes import DetectionRule
from backend.lexer import LexerError, lex
from backend.parser import ParseError, parse_rule


def test_lexer_recognizes_example():
    tokens = lex("alert on ssh_failed_login count > 5 within 60s from external_ip")
    kinds = [token.kind for token in tokens]
    assert kinds[:7] == ["KEYWORD", "KEYWORD", "IDENTIFIER", "KEYWORD", "OP", "NUMBER", "KEYWORD"]
    assert tokens[7].kind == "TIME"
    assert tokens[7].value == (60, "s")


def test_lexer_rejects_unexpected_character():
    with pytest.raises(LexerError, match="Unexpected character"):
        lex("alert on ssh_failed_login $ count")


@pytest.mark.parametrize(
    "text",
    [
        "alert on ssh_failed_login count > 5 within 60s",
        "alert on ssh_failed_login count >= 10 within 5m",
        "alert on network_connection count < 3 within 2h",
    ],
)
def test_parser_accepts_valid_inputs(text):
    rule = parse_rule(text)
    assert isinstance(rule, DetectionRule)
    assert rule.event_type
    assert rule.conditions
    assert rule.threshold.count > 0


def test_parser_creates_expected_ssh_ast():
    rule = parse_rule("alert on ssh_failed_login count > 5 within 60s")
    data = rule.to_dict()
    assert data["event_type"] == "authentication"
    assert data["threshold"] == {"count": 5, "window_seconds": 60, "operator": "gt"}
    assert {condition["field"] for condition in data["conditions"]} == {"Status"}


@pytest.mark.parametrize(
    ("comparison", "operator"),
    [(">", "gt"), (">=", "gte"), ("<", "lt"), ("<=", "lte"), ("=", "eq"), ("!=", "neq")],
)
def test_parser_preserves_count_comparison(comparison, operator):
    rule = parse_rule("alert on network_connection count {} 5 within 60s".format(comparison))
    assert rule.threshold.operator == operator


def test_parser_only_accepts_whole_second_millisecond_windows():
    assert parse_rule("alert on network_connection count >= 2 within 2000ms").threshold.window_seconds == 2
    with pytest.raises(ParseError, match="whole seconds"):
        parse_rule("alert on network_connection count >= 2 within 60ms")


@pytest.mark.parametrize("source", ["external_ip", "internal_ip"])
def test_parser_rejects_source_for_event_without_source_field(source):
    from backend.models import DetectionRule as BackendRule
    from backend.semantic import validate_rule

    ast = parse_rule("alert on process_creation count >= 2 within 60s from " + source)
    assert "unsupported_field" in {
        error.code for error in validate_rule(BackendRule.model_validate(ast.to_dict()))
    }


@pytest.mark.parametrize(
    "text",
    [
        "detect ssh_failed_login count > 5",
        "alert on unknown_event count > 5 within 60s",
        "alert on ssh_failed_login count 5 within 60s",
        "alert on ssh_failed_login count > five within 60s",
        "alert on ssh_failed_login count > 5 within 60s from nowhere",
    ],
)
def test_parser_rejects_invalid_syntax(text):
    with pytest.raises((ParseError, LexerError)):
        parse_rule(text)
