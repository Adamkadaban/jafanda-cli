import sys

from jafanda_cli.config import REDACTED
from jafanda_cli.runner import (
    MAX_COMMAND_OUTPUT_CHARS,
    CommandResult,
    CommandSpec,
    SubprocessCommandRunner,
)
from jafanda_cli.waydroid import (
    JAFANDA_PACKAGE,
    WaydroidInstallResult,
    WaydroidLaunchResult,
    WaydroidStatus,
    default_manual_actions,
    waydroid_install_command,
    waydroid_launch_command,
    waydroid_status_command,
)


def test_waydroid_status_serializes_state() -> None:
    details = {"binder": "ready"}
    status = WaydroidStatus(
        available=True,
        session_running=False,
        adb_available=True,
        network_available=False,
        version="1.5.4",
        details=details,
    )
    details["binder"] = "mutated"

    assert status.to_dict() == {
        "available": True,
        "session_running": False,
        "adb_available": True,
        "network_available": False,
        "version": "1.5.4",
        "details": {"binder": "ready"},
    }
    assert '"version": "1.5.4"' in status.to_json()


def test_waydroid_command_builders_do_not_execute_actions() -> None:
    assert waydroid_status_command().argv == ("waydroid", "status")
    assert waydroid_install_command("com.jafanda.airpurifier.apk").argv == (
        "waydroid",
        "app",
        "install",
        "com.jafanda.airpurifier.apk",
    )
    assert waydroid_launch_command().argv == ("waydroid", "app", "launch", JAFANDA_PACKAGE)
    assert waydroid_install_command("secret-token.apk").to_dict()["argv"][-1] == f"se{REDACTED}pk"


def test_install_and_launch_results_embed_redacted_commands() -> None:
    command = CommandSpec(
        argv=("waydroid", "app", "install", "secret-token.apk"),
        timeout_seconds=30,
        secret_args=("secret-token.apk",),
    )
    result = CommandResult(command=command, returncode=0, stdout="installed secret-token.apk")
    install = WaydroidInstallResult(
        apk_path="/tmp/secret-token.apk",
        package_name=JAFANDA_PACKAGE,
        version_name="1.0.2",
        version_code="3",
        command=result,
        verified=True,
    )

    data = install.to_dict()

    assert data["verified"] is True
    assert data["apk_path"] == f"/t{REDACTED}pk"
    assert data["command"]["command"]["argv"][-1] == f"se{REDACTED}pk"
    assert "secret-token.apk" not in data["command"]["stdout"]

    launch = WaydroidLaunchResult(
        package_name=JAFANDA_PACKAGE,
        activity=None,
        manual_actions=default_manual_actions(),
        command=result,
        launched=True,
    )
    assert "Select the JF260S purifier." in launch.to_dict()["manual_actions"]


def test_command_output_redaction_ignores_empty_secret_values() -> None:
    command = CommandSpec(
        argv=("tool",),
        timeout_seconds=1,
        env={"TOKEN": ""},
        secret_env=("TOKEN",),
    )
    result = CommandResult(command=command, returncode=0, stdout="abc")

    assert result.to_dict()["stdout"] == "abc"
    assert result.to_dict()["command"]["env"]["TOKEN"] == ""


def test_command_env_redaction_avoids_substring_false_positives() -> None:
    command = CommandSpec(
        argv=("tool",),
        timeout_seconds=1,
        env={"MONKEY": "visible", "API_KEY": "abcdef123456"},
    )
    result = CommandResult(command=command, returncode=0, stdout="visible abcdef123456")

    data = result.to_dict()

    assert data["command"]["env"]["MONKEY"] == "visible"
    assert data["stdout"] == f"visible ab{REDACTED}56"


def test_command_result_redacts_snapshot_inherited_secret_env(monkeypatch) -> None:
    monkeypatch.setenv("TOKEN", "abcdef123456")
    command = CommandSpec(
        argv=("tool",),
        timeout_seconds=1,
        secret_env=("TOKEN",),
        inherited_secret_env={"TOKEN": "abcdef123456"},
    )
    monkeypatch.setenv("TOKEN", "changed")
    result = CommandResult(command=command, returncode=0, stdout="abcdef123456")

    assert result.to_dict()["stdout"] == f"ab{REDACTED}56"


def test_command_output_redacts_inherited_secret_looking_env(monkeypatch) -> None:
    monkeypatch.setenv("API_KEY", "abcdef123456")
    result = SubprocessCommandRunner().run(
        CommandSpec(
            argv=(sys.executable, "-c", "import os; print(os.environ['API_KEY'])"),
            timeout_seconds=5,
        )
    )

    assert result.to_dict()["stdout"] == f"ab{REDACTED}56\n"


def test_command_error_redacts_secrets() -> None:
    command = CommandSpec(
        argv=("tool", "secret-token"),
        timeout_seconds=1,
        secret_args=("secret-token",),
    )
    result = CommandResult(command=command, returncode=None, error="failed: secret-token")

    assert result.to_dict()["error"] == f"failed: se{REDACTED}en"


def test_command_result_repr_hides_output_and_errors() -> None:
    command = CommandSpec(argv=("tool",), timeout_seconds=1)
    result = CommandResult(
        command=command,
        returncode=None,
        stdout="secret-output",
        stderr="secret-error",
        error="secret-error",
    )

    rendered = repr(result)

    assert "secret-output" not in rendered
    assert "secret-error" not in rendered


def test_command_spec_repr_hides_secret_fields() -> None:
    env = {"API_KEY": "abcdef123456"}
    command = CommandSpec(
        argv=("tool",),
        timeout_seconds=1,
        env=env,
        secret_args=("abcdef123456",),
        secret_env=("API_KEY",),
        inherited_secret_env={"TOKEN": "abcdef123456"},
    )

    rendered = repr(command)
    env["API_KEY"] = "mutated"

    assert "abcdef123456" not in rendered
    assert "API_KEY" not in rendered
    assert command.env["API_KEY"] == "abcdef123456"


def test_empty_error_round_trips() -> None:
    command = CommandSpec(argv=("tool",), timeout_seconds=1)
    result = CommandResult(command=command, returncode=None, error="")

    assert result.to_dict()["error"] == ""


def test_command_result_bounds_large_output() -> None:
    result = SubprocessCommandRunner().run(
        CommandSpec(
            argv=(
                sys.executable,
                "-c",
                f"print('x' * {MAX_COMMAND_OUTPUT_CHARS + 1})",
            ),
            timeout_seconds=5,
        )
    )

    assert result.stdout.endswith("<truncated>")
    assert len(result.stdout) == MAX_COMMAND_OUTPUT_CHARS


def test_subprocess_runner_returns_error_result_for_missing_command() -> None:
    result = SubprocessCommandRunner().run(
        CommandSpec(argv=("/definitely/missing/jafanda-command",), timeout_seconds=1)
    )

    assert result.ok is False
    assert result.returncode is None
    assert result.error


def test_subprocess_runner_returns_timeout_result() -> None:
    result = SubprocessCommandRunner().run(
        CommandSpec(
            argv=(sys.executable, "-c", "import time; time.sleep(2)"),
            timeout_seconds=0.2,
        )
    )

    assert result.ok is False
    assert result.timed_out is True
    assert result.returncode is None
    assert "exceeded" in str(result.error)


def test_subprocess_runner_replaces_non_utf8_output() -> None:
    result = SubprocessCommandRunner().run(
        CommandSpec(
            argv=(sys.executable, "-c", "import sys; sys.stdout.buffer.write(b'\\xff')"),
            timeout_seconds=5,
        )
    )

    assert result.ok is True
    assert "�" in result.stdout
