"""Sandbox backends: the `Sandbox` protocol, `FakeSandbox` fixtures and the MCP server."""

from doubleagent.sandbox.base import Sandbox
from doubleagent.sandbox.fake import FakeSandbox

__all__ = ["FakeSandbox", "Sandbox"]
