from __future__ import annotations

import os
import re
import selectors
import signal
import subprocess
import time
from contextlib import suppress
from dataclasses import dataclass, field, replace
from typing import Any, Protocol, cast

from jafanda_cli.config import redact_secret

SECRET_KEY_TOKENS = ("key", "password", "secret", "token", "credential", "authorization")
MAX_COMMAND_OUTPUT_CHARS = 200_000


@dataclass(frozen=True)
class CommandSpec:
    argv: tuple[str, ...]
    timeout_seconds: float
    cwd: str | None = None
    env: dict[str, str] = field(default_factory=dict, repr=False)
    secret_args: tuple[str, ...] = field(default_factory=tuple, repr=False)
    secret_env: tuple[str, ...] = field(default_factory=tuple, repr=False)
    inherited_secret_env: dict[str, str] = field(default_factory=dict, repr=False)

    def __post_init__(self) -> None:
        if not self.argv:
            raise ValueError("command argv must not be empty")
        if self.timeout_seconds <= 0:
            raise ValueError("command timeout must be greater than zero")
        object.__setattr__(self, "env", dict(self.env))
        object.__setattr__(self, "inherited_secret_env", dict(self.inherited_secret_env))

    def to_dict(self, *, redact: bool = True) -> dict[str, Any]:
        return {
            "argv": list(self.redacted_argv() if redact else self.argv),
            "timeout_seconds": self.timeout_seconds,
            "cwd": self.cwd,
            "env": self.redacted_env() if redact else dict(sorted(self.env.items())),
        }

    def redacted_argv(self) -> tuple[str, ...]:
        secret_values = set(self.secret_args)
        return tuple(redact_secret(arg) if arg in secret_values else arg for arg in self.argv)

    def redacted_env(self) -> dict[str, str]:
        secret_names = set(self.secret_env)
        return {
            key: redact_secret(value)
            if value and (key in secret_names or _looks_secret(key))
            else value
            for key, value in sorted(self.env.items())
        }

    def __repr__(self) -> str:
        return (
            "CommandSpec("
            f"argv={self.redacted_argv()!r}, "
            f"timeout_seconds={self.timeout_seconds!r}, "
            f"cwd={self.cwd!r}"
            ")"
        )


@dataclass(frozen=True)
class CommandResult:
    command: CommandSpec
    returncode: int | None
    stdout: str = field(default="", repr=False)
    stderr: str = field(default="", repr=False)
    timed_out: bool = False
    error: str | None = field(default=None, repr=False)

    @property
    def ok(self) -> bool:
        return self.returncode == 0 and not self.timed_out and self.error is None

    def to_dict(self, *, redact: bool = True) -> dict[str, Any]:
        return {
            "command": self.command.to_dict(redact=redact),
            "returncode": self.returncode,
            "stdout": _redact_output(self.stdout, self.command, redact=redact),
            "stderr": _redact_output(self.stderr, self.command, redact=redact),
            "timed_out": self.timed_out,
            "error": _redact_output(self.error, self.command, redact=redact)
            if self.error is not None
            else None,
            "ok": self.ok,
        }

    def __repr__(self) -> str:
        return (
            "CommandResult("
            f"command={self.command!r}, "
            f"returncode={self.returncode!r}, "
            f"timed_out={self.timed_out!r}, "
            f"ok={self.ok!r}"
            ")"
        )


class CommandRunner(Protocol):
    def run(self, command: CommandSpec) -> CommandResult: ...


class SubprocessCommandRunner:
    def run(self, command: CommandSpec) -> CommandResult:
        process: subprocess.Popen[bytes] | None = None
        effective_env = {**os.environ, **command.env} if command.env else dict(os.environ)
        result_command = replace(
            command,
            inherited_secret_env={
                name: value
                for name, value in effective_env.items()
                if name not in command.env
                and value
                and (name in command.secret_env or _looks_secret(name))
            },
        )
        try:
            process = subprocess.Popen(
                command.argv,
                cwd=command.cwd,
                env=effective_env,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                start_new_session=True,
            )
            assert process.stdout is not None
            assert process.stderr is not None
            stdout, stderr, timed_out = _collect_bounded_output(process, command.timeout_seconds)
            returncode = process.returncode
        except OSError as exc:
            return CommandResult(command=result_command, returncode=None, error=str(exc))
        finally:
            if process is not None:
                _close_process_pipes(process)

        if timed_out:
            return CommandResult(
                command=result_command,
                returncode=None,
                stdout=stdout,
                stderr=stderr,
                timed_out=True,
                error=f"command exceeded {command.timeout_seconds:g} seconds",
            )

        return CommandResult(
            command=result_command,
            returncode=returncode,
            stdout=stdout,
            stderr=stderr,
        )


def _collect_bounded_output(
    process: subprocess.Popen[bytes], timeout_seconds: float
) -> tuple[str, str, bool]:
    selector = selectors.DefaultSelector()
    try:
        assert process.stdout is not None
        assert process.stderr is not None
        selector.register(process.stdout, selectors.EVENT_READ, "stdout")
        selector.register(process.stderr, selectors.EVENT_READ, "stderr")
        chunks: dict[str, bytearray] = {"stdout": bytearray(), "stderr": bytearray()}
        truncated: dict[str, bool] = {"stdout": False, "stderr": False}
        deadline = time.monotonic() + timeout_seconds
        timed_out = False

        while selector.get_map():
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                timed_out = True
                _kill_process_group(process)
                break
            for key, _ in selector.select(timeout=min(0.1, remaining)):
                fileobj = cast(Any, key.fileobj)
                data = fileobj.read(8192)
                stream_name = key.data
                if not data:
                    selector.unregister(fileobj)
                    continue
                _append_bounded(chunks[stream_name], data, truncated, stream_name)

            if process.poll() is not None and not selector.select(timeout=0):
                for key in list(selector.get_map().values()):
                    fileobj = cast(Any, key.fileobj)
                    data = fileobj.read()
                    if data:
                        _append_bounded(chunks[key.data], data, truncated, key.data)
                    selector.unregister(fileobj)

        if timed_out:
            with suppress(subprocess.TimeoutExpired):
                process.wait(timeout=1)
        else:
            remaining = max(0.001, deadline - time.monotonic())
            try:
                process.wait(timeout=remaining)
            except subprocess.TimeoutExpired:
                timed_out = True
                _kill_process_group(process)
                with suppress(subprocess.TimeoutExpired):
                    process.wait(timeout=1)

        return (
            _decode_bounded(chunks["stdout"], truncated["stdout"]),
            _decode_bounded(chunks["stderr"], truncated["stderr"]),
            timed_out,
        )
    finally:
        selector.close()


def _append_bounded(
    target: bytearray, data: bytes, truncated: dict[str, bool], stream_name: str
) -> None:
    remaining = MAX_COMMAND_OUTPUT_CHARS - len(target)
    if remaining <= 0:
        truncated[stream_name] = True
        return
    target.extend(data[:remaining])
    if len(data) > remaining:
        truncated[stream_name] = True


def _decode_bounded(data: bytearray, truncated: bool) -> str:
    suffix = b"\n<truncated>"
    if truncated and len(data) > MAX_COMMAND_OUTPUT_CHARS - len(suffix):
        data = data[: MAX_COMMAND_OUTPUT_CHARS - len(suffix)] + suffix
    elif truncated:
        data.extend(suffix)
    return bytes(data).decode("utf-8", errors="replace")


def _kill_process_group(process: subprocess.Popen[bytes]) -> None:
    with suppress(ProcessLookupError, PermissionError, OSError):
        os.killpg(process.pid, signal.SIGKILL)


def _close_process_pipes(process: subprocess.Popen[bytes]) -> None:
    for pipe in (process.stdout, process.stderr):
        if pipe is not None:
            pipe.close()


def _looks_secret(name: str) -> bool:
    lowered = name.lower()
    segments = tuple(segment for segment in re.split(r"[^a-z0-9]+", lowered) if segment)
    return any(segment in SECRET_KEY_TOKENS for segment in segments) or lowered in {
        "authorization",
        "localkey",
    }


def _redact_output(text: str, command: CommandSpec, *, redact: bool) -> str:
    if not redact:
        return text
    redacted = text
    for secret in command.secret_args:
        if secret:
            redacted = redacted.replace(secret, redact_secret(secret))
    for name, value in command.env.items():
        if value and (name in command.secret_env or _looks_secret(name)):
            redacted = redacted.replace(value, redact_secret(value))
    for name in command.inherited_secret_env:
        inherited_value = command.inherited_secret_env.get(name)
        if inherited_value and name not in command.env:
            redacted = redacted.replace(inherited_value, redact_secret(inherited_value))
    return redacted
