import json
import subprocess
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]


def _load(relative: str) -> dict:
    return json.loads((ROOT / relative).read_text())


def test_plugin_manifest():
    plugin = _load("plugin/.claude-plugin/plugin.json")
    assert plugin["name"] == "install-check"
    assert plugin["version"] == "0.1.0"


def test_hook_checks_bash_commands_before_they_run():
    entries = _load("plugin/hooks/hooks.json")["hooks"]["PreToolUse"]
    assert len(entries) == 1
    assert entries[0]["matcher"] == "Bash"
    [hook] = entries[0]["hooks"]
    assert hook["type"] == "command"
    assert hook["timeout"] == 300
    assert "doubleagent hook" in hook["command"]
    assert "PYTHONHASHSEED=0" in hook["command"]


def test_marketplace_lists_the_plugin():
    marketplace = _load(".claude-plugin/marketplace.json")
    assert marketplace["name"] == "doubleagent"
    [entry] = marketplace["plugins"]
    assert entry["name"] == "install-check"
    assert entry["source"] == "./plugin"


def _run_hook_command(tmp_path, monkeypatch, fake_script: str):
    """Run the hook's command string with a fake `doubleagent` first on PATH."""
    [hook] = _load("plugin/hooks/hooks.json")["hooks"]["PreToolUse"][0]["hooks"]
    fake = tmp_path / "doubleagent"
    fake.write_text(f"#!/bin/sh\n{fake_script}\n")
    fake.chmod(0o755)
    monkeypatch.setenv("PATH", f"{tmp_path}:/usr/bin:/bin")
    return subprocess.run(
        ["sh", "-c", hook["command"]], capture_output=True, text=True, check=False
    )


def test_a_hook_that_cannot_run_leaves_a_note_instead_of_blocking(
    tmp_path, monkeypatch
):
    done = _run_hook_command(tmp_path, monkeypatch, "exit 2")
    assert done.returncode == 0
    assert "systemMessage" in json.loads(done.stdout)


def test_a_working_hook_output_is_passed_through_unchanged(tmp_path, monkeypatch):
    decision = '{"systemMessage": "looks safe"}'
    done = _run_hook_command(tmp_path, monkeypatch, f"echo '{decision}'")
    assert done.returncode == 0
    assert done.stdout.strip() == decision
