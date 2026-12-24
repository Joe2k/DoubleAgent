import json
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
