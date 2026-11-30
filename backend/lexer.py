import re
from dataclasses import dataclass
from typing import Iterator, List


@dataclass(frozen=True)
class Token:
    kind: str
    value: object
    position: int


KEYWORDS = {"alert", "on", "count", "within", "from"}
OPERATORS = {">", "<", ">=", "<=", "=", "==", "!=", "gt", "gte", "lt", "lte", "eq", "neq"}


class LexerError(ValueError):
    pass


def lex(text: str) -> List[Token]:
    tokens: List[Token] = []
    position = 0

    while position < len(text):
        if text[position].isspace():
            position += 1
            continue

        two = text[position:position + 2]
        if two in {">=", "<=", "!=", "=="}:
            tokens.append(Token("OP", two, position))
            position += 2
            continue
        if text[position] in "><=":
            tokens.append(Token("OP", text[position], position))
            position += 1
            continue

        time_match = re.match(r"(\d+)\s*(ms|s|m|h|d)\b", text[position:], re.IGNORECASE)
        if time_match:
            amount = int(time_match.group(1))
            unit = time_match.group(2).lower()
            tokens.append(Token("TIME", (amount, unit), position))
            position += time_match.end()
            continue

        number_match = re.match(r"\d+(?:\.\d+)?", text[position:])
        if number_match:
            raw = number_match.group(0)
            value = float(raw) if "." in raw else int(raw)
            tokens.append(Token("NUMBER", value, position))
            position += number_match.end()
            continue

        identifier_match = re.match(r"[A-Za-z_][A-Za-z0-9_.]*", text[position:])
        if identifier_match:
            raw = identifier_match.group(0)
            lower = raw.lower()
            kind = "KEYWORD" if lower in KEYWORDS else "IDENTIFIER"
            tokens.append(Token(kind, raw if kind == "IDENTIFIER" else lower, position))
            position += identifier_match.end()
            continue

        raise LexerError("Unexpected character {!r} at position {}".format(text[position], position))

    tokens.append(Token("EOF", None, position))
    return tokens
