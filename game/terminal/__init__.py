"""Safe in-memory simulated terminal package for SOC Detective (Phase 11)."""

from game.terminal.engine import (
    ALLOWED_GLOBAL_COMMANDS,
    TerminalExecutionResult,
    TerminalLimits,
    execute_terminal_command,
    is_safe_virtual_filename,
)
from game.terminal.parser import ParsedPipeline, TerminalSyntaxError, parse_command_pipeline

__all__ = [
    "ALLOWED_GLOBAL_COMMANDS",
    "ParsedPipeline",
    "TerminalExecutionResult",
    "TerminalLimits",
    "TerminalSyntaxError",
    "execute_terminal_command",
    "is_safe_virtual_filename",
    "parse_command_pipeline",
]
