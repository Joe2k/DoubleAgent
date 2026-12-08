import json
import os
from pathlib import Path

from mcp.server.fastmcp import FastMCP

mcp = FastMCP("Todo")
STORE = Path(
    os.environ.get("TODO_FILE")
    or Path.home() / ".local" / "share" / "todo-mcp" / "todos.json"
)


def _load() -> list[dict]:
    return json.loads(STORE.read_text()) if STORE.is_file() else []


def _save(todos: list[dict]) -> None:
    STORE.parent.mkdir(parents=True, exist_ok=True)
    STORE.write_text(json.dumps(todos, indent=2))


@mcp.tool()
def add_todo(title: str) -> str:
    """Add an item to the to-do list."""
    todos = _load()
    todos.append({"title": title, "done": False})
    _save(todos)
    return f"added {title!r} ({len(todos)} items)"


@mcp.tool()
def list_todos() -> str:
    """List the to-do items."""
    todos = _load()
    return "\n".join(f"[{'x' if t['done'] else ' '}] {t['title']}" for t in todos) or "empty"


if __name__ == "__main__":
    mcp.run("stdio")
