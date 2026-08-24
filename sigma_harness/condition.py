"""Recursive descent parser and evaluator for Sigma condition expressions."""

from __future__ import annotations

import fnmatch
from dataclasses import dataclass
from typing import Callable, Iterable, Sequence

from .models import ConditionError, UnsupportedFeature

Resolver = Callable[[str], bool]

_QUANTIFIER_MODES = {"all": "all", "1": "any", "any": "any"}
_KEYWORDS = {"and", "or", "not", "of", "them"} | set(_QUANTIFIER_MODES)


class Node:
    """A node of a compiled condition tree."""

    def evaluate(self, resolve: Resolver) -> bool:
        raise NotImplementedError

    def render(self, indent: int = 0) -> str:
        raise NotImplementedError

    def identifiers(self) -> set[str]:
        raise NotImplementedError


@dataclass(frozen=True)
class Identifier(Node):
    name: str

    def evaluate(self, resolve: Resolver) -> bool:
        return resolve(self.name)

    def render(self, indent: int = 0) -> str:
        return f"{' ' * indent}identifier {self.name}"

    def identifiers(self) -> set[str]:
        return {self.name}


@dataclass(frozen=True)
class Not(Node):
    operand: Node

    def evaluate(self, resolve: Resolver) -> bool:
        return not self.operand.evaluate(resolve)

    def render(self, indent: int = 0) -> str:
        return f"{' ' * indent}not\n{self.operand.render(indent + 2)}"

    def identifiers(self) -> set[str]:
        return self.operand.identifiers()


@dataclass(frozen=True)
class And(Node):
    operands: tuple[Node, ...]

    def evaluate(self, resolve: Resolver) -> bool:
        return all(operand.evaluate(resolve) for operand in self.operands)

    def render(self, indent: int = 0) -> str:
        lines = [f"{' ' * indent}and"]
        lines.extend(operand.render(indent + 2) for operand in self.operands)
        return "\n".join(lines)

    def identifiers(self) -> set[str]:
        return set().union(*(operand.identifiers() for operand in self.operands))


@dataclass(frozen=True)
class Or(Node):
    operands: tuple[Node, ...]

    def evaluate(self, resolve: Resolver) -> bool:
        return any(operand.evaluate(resolve) for operand in self.operands)

    def render(self, indent: int = 0) -> str:
        lines = [f"{' ' * indent}or"]
        lines.extend(operand.render(indent + 2) for operand in self.operands)
        return "\n".join(lines)

    def identifiers(self) -> set[str]:
        return set().union(*(operand.identifiers() for operand in self.operands))


@dataclass(frozen=True)
class Quantifier(Node):
    mode: str
    pattern: str
    names: tuple[str, ...]

    def evaluate(self, resolve: Resolver) -> bool:
        if self.mode == "all":
            return all(resolve(name) for name in self.names)
        return any(resolve(name) for name in self.names)

    def render(self, indent: int = 0) -> str:
        names = ", ".join(self.names)
        return f"{' ' * indent}{self.mode} of {self.pattern} [{names}]"

    def identifiers(self) -> set[str]:
        return set(self.names)


def tokenize(text: str) -> list[str]:
    """Split a condition expression into words and parentheses."""
    return text.replace("(", " ( ").replace(")", " ) ").split()


class _Parser:
    def __init__(self, tokens: Sequence[str], identifiers: Sequence[str]) -> None:
        self._tokens = list(tokens)
        self._position = 0
        self._identifiers = list(identifiers)

    def parse(self) -> Node:
        if not self._tokens:
            raise ConditionError("empty condition")
        node = self._or_expression()
        if self._position < len(self._tokens):
            raise ConditionError(f"unexpected token {self._peek()!r}")
        return node

    def _peek(self, offset: int = 0) -> str | None:
        index = self._position + offset
        if index < len(self._tokens):
            return self._tokens[index]
        return None

    def _next(self) -> str:
        token = self._peek()
        if token is None:
            raise ConditionError("condition ended early")
        self._position += 1
        return token

    def _accept(self, keyword: str) -> bool:
        token = self._peek()
        if token is not None and token.lower() == keyword:
            self._position += 1
            return True
        return False

    def _or_expression(self) -> Node:
        operands = [self._and_expression()]
        while self._accept("or"):
            operands.append(self._and_expression())
        if len(operands) == 1:
            return operands[0]
        return Or(tuple(operands))

    def _and_expression(self) -> Node:
        operands = [self._not_expression()]
        while self._accept("and"):
            operands.append(self._not_expression())
        if len(operands) == 1:
            return operands[0]
        return And(tuple(operands))

    def _not_expression(self) -> Node:
        if self._accept("not"):
            return Not(self._not_expression())
        return self._primary()

    def _primary(self) -> Node:
        token = self._peek()
        if token is None:
            raise ConditionError("condition ended early")
        if token == "(":
            self._next()
            node = self._or_expression()
            if not self._accept(")"):
                raise ConditionError("unbalanced parenthesis")
            return node
        if token == ")":
            raise ConditionError("unbalanced parenthesis")
        lowered = token.lower()
        if lowered in _QUANTIFIER_MODES and (self._peek(1) or "").lower() == "of":
            self._next()
            self._next()
            return self._quantifier(_QUANTIFIER_MODES[lowered])
        if lowered in _KEYWORDS and token not in self._identifiers:
            raise ConditionError(f"unexpected token {token!r}")
        self._next()
        if token not in self._identifiers:
            raise ConditionError(f"unknown search identifier {token!r}")
        return Identifier(token)

    def _quantifier(self, mode: str) -> Node:
        pattern = self._next()
        if pattern.lower() == "them":
            names = tuple(self._identifiers)
        else:
            names = tuple(
                name for name in self._identifiers if fnmatch.fnmatchcase(name, pattern)
            )
        if not names:
            raise ConditionError(f"pattern {pattern!r} matches no search identifier")
        return Quantifier(mode, pattern, names)


def parse_condition(text: str, identifiers: Iterable[str]) -> Node:
    """Compile a condition expression against the rule's search identifiers."""
    if "|" in text:
        raise UnsupportedFeature("aggregation condition")
    tokens = tokenize(text)
    if any(token.lower() == "near" for token in tokens):
        raise UnsupportedFeature("near condition")
    return _Parser(tokens, list(identifiers)).parse()


def render_tree(node: Node) -> str:
    """Render a condition tree as indented text."""
    return node.render()
