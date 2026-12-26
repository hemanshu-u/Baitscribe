"""Hand-written shell-safe tokenizer and pipeline parser for SOC Detective.

Security rules:
- Zero imports of subprocess, os, shlex, re, pathlib, or eval/exec.
- Supports single/double quotes and up to max_pipes pipes cleanly.
- Rejects redirects, chaining (; && ||), substitutions (`...`, $(...), ${...}),
  variables ($VAR), unquoted wildcards/subshells/background/backslashes, newlines,
  and ASCII control characters.
"""

from __future__ import annotations

from dataclasses import dataclass

_FORBIDDEN_UNQUOTED_SINGLE = frozenset({">", "<", ";", "&", "(", ")", "*", "?", "[", "]", "~", "{", "}", "\\"})


class TerminalSyntaxError(ValueError):
    """User-facing syntax rejection error containing zero raw secret/payload dumps."""


@dataclass(frozen=True)
class ParsedPipeline:
    """Validated pipeline stages (each stage is a non-empty list of argument strings)."""

    stages: tuple[tuple[str, ...], ...]


def _has_forbidden_var_or_sub(command: str, idx: int) -> str | None:
    """Inspect '$' at command[idx] for $(, ${, or $VAR variable expansion syntax."""
    nxt = command[idx + 1] if idx + 1 < len(command) else ""
    if nxt == "(":
        return "Command substitution '$(...)' is not allowed."
    if nxt == "{":
        return "Variable substitution '${...}' is not allowed."
    if nxt and (nxt.isalnum() or nxt in ("_", "*", "@", "#", "?", "$", "!", "-")):
        return "Shell variables ('$VAR') are not allowed."
    return None


def parse_command_pipeline(
    raw_command: str,
    *,
    max_chars: int = 256,
    max_pipes: int = 3,
    max_args_per_stage: int = 16,
    max_total_args: int = 32,
) -> ParsedPipeline:
    """Tokenize and validate a simulated terminal command into pipeline stages."""
    if not isinstance(raw_command, str):
        raise TerminalSyntaxError("Command must be text.")
    if len(raw_command) > max_chars:
        raise TerminalSyntaxError(
            f"Command exceeds maximum length of {max_chars} characters."
        )

    for ch in raw_command:
        code = ord(ch)
        if ch in ("\n", "\r", "\x00"):
            raise TerminalSyntaxError("Newlines and null bytes are not allowed in commands.")
        if code < 32 or code == 127 or 128 <= code <= 159:
            raise TerminalSyntaxError("Control characters are not allowed in commands.")

    if not raw_command.strip():
        raise TerminalSyntaxError("Enter a command (type 'help' to list allowed commands).")

    stages: list[list[str]] = []
    current_stage: list[str] = []
    token_chars: list[str] = []
    has_token = False
    quote: str | None = None
    pipe_count = 0
    total_args = 0

    def _flush_token() -> None:
        nonlocal has_token, total_args
        if has_token:
            total_args += 1
            if total_args > max_total_args:
                raise TerminalSyntaxError(
                    f"Too many arguments across pipeline (max {max_total_args})."
                )
            if len(current_stage) >= max_args_per_stage:
                raise TerminalSyntaxError(
                    f"Too many arguments in one command (max {max_args_per_stage})."
                )
            current_stage.append("".join(token_chars))
            token_chars.clear()
            has_token = False

    n = len(raw_command)
    i = 0
    while i < n:
        ch = raw_command[i]

        # Inside quotes: treat every non-control character (including ; | $ ` ../ quotes)
        # strictly as literal text so SQLi / prompt-injection patterns can be searched cleanly.
        if quote is not None:
            if ch == quote:
                quote = None
            else:
                token_chars.append(ch)
            i += 1
            continue

        if ch == "`":
            raise TerminalSyntaxError("Backticks are not allowed.")

        if ch == "$":
            reason = _has_forbidden_var_or_sub(raw_command, i)
            if reason is not None:
                raise TerminalSyntaxError(reason)
            raise TerminalSyntaxError(
                "Unquoted '$' is not allowed (wrap literal search strings in quotes)."
            )

        # Outside quotes: enforce strict shell syntax restrictions.
        if ch in ("'", '"'):
            quote = ch
            has_token = True
            i += 1
            continue

        if ch == " ":
            _flush_token()
            i += 1
            continue

        if ch == "|":
            if i + 1 < n and raw_command[i + 1] == "|":
                raise TerminalSyntaxError("Chained operator '||' is not allowed.")
            _flush_token()
            if not current_stage:
                raise TerminalSyntaxError("Empty command before pipe '|'.")
            stages.append(current_stage)
            current_stage = []
            pipe_count += 1
            if pipe_count > max_pipes:
                raise TerminalSyntaxError(
                    f"Too many pipes (maximum {max_pipes} pipes allowed)."
                )
            i += 1
            continue

        if ch in _FORBIDDEN_UNQUOTED_SINGLE:
            if ch in (">", "<"):
                raise TerminalSyntaxError("Redirects ('>' and '<') are not allowed.")
            if ch == ";":
                raise TerminalSyntaxError("Semicolons (';') are not allowed.")
            if ch == "&":
                raise TerminalSyntaxError("Background jobs ('&') and chaining ('&&') are not allowed.")
            if ch in ("(", ")"):
                raise TerminalSyntaxError("Subshells ('(' and ')') are not allowed.")
            if ch in ("*", "?", "[", "]"):
                raise TerminalSyntaxError(
                    'Wildcards/globbing (*, ?, []) are not allowed. Use fixed text (or quotes for literal characters), e.g. grep "failed" auth.log.'
                )
            if ch == "\\":
                raise TerminalSyntaxError("Backslashes are not allowed.")
            raise TerminalSyntaxError("Unsupported shell expansion character.")

        has_token = True
        token_chars.append(ch)
        i += 1

    if quote is not None:
        raise TerminalSyntaxError("Unclosed quote in command.")

    _flush_token()
    if not current_stage:
        raise TerminalSyntaxError("Trailing pipe '|' with no command after it.")
    stages.append(current_stage)

    return ParsedPipeline(stages=tuple(tuple(s) for s in stages))
