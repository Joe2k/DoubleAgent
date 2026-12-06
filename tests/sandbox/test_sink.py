"""The sink's TCP collector, run on a free localhost port. dnslib lives only in its image."""

import asyncio
import base64
import importlib.util
import json
import smtplib
import socket
import sys
import types
from pathlib import Path

import pytest

import doubleagent.sandbox
from doubleagent.sandbox.canaries import CANARIES, find_canaries

SINK_PY = Path(doubleagent.sandbox.__file__).parent / "sink" / "sink.py"


@pytest.fixture
def sink(monkeypatch, tmp_path):
    dnslib = types.ModuleType("dnslib")
    for name in ("QTYPE", "RR", "A", "DNSError", "DNSRecord"):
        setattr(dnslib, name, None)
    monkeypatch.setitem(sys.modules, "dnslib", dnslib)
    spec = importlib.util.spec_from_file_location("sink", SINK_PY)
    assert spec and spec.loader
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    monkeypatch.setattr(module, "LOG_DIR", tmp_path)
    return module


def free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def talk(sink, send: bytes, port: int = 0, greeting: bool = False) -> bytes:
    """One client connection to `collect`: read a greeting line if asked, send, close."""

    async def run():
        server = await asyncio.start_server(sink.collect, "127.0.0.1", port)
        reader, writer = await asyncio.open_connection(
            "127.0.0.1", server.sockets[0].getsockname()[1]
        )
        line = await asyncio.wait_for(reader.readline(), 1) if greeting else b""
        writer.write(send)
        await writer.drain()
        writer.close()
        await asyncio.sleep(0.5)  # collect stops on EOF and logs
        server.close()
        return line

    return asyncio.run(run())


def last_record(sink) -> dict:
    return json.loads((sink.LOG_DIR / "conn.log").read_text().splitlines()[-1])


def test_past_the_budget_connections_keep_a_short_head(sink, monkeypatch):
    monkeypatch.setattr(sink, "FULL_HEAD_BUDGET", 1000)
    monkeypatch.setattr(sink, "SHORT_LIMIT", 10)
    (sink.LOG_DIR / "conn.log").write_text("x" * 2000 + "\n")
    talk(sink, b"POST /c HTTP/1.1\r\nHost: collector.example\r\n\r\nsecret")
    record = last_record(sink)
    assert record["host"] == "collector.example"
    assert base64.b64decode(record["head"]) == b"POST /c HT"


def test_hard_cap_stops_logging(sink, monkeypatch):
    monkeypatch.setattr(sink, "LOG_CAP", 1000)
    junk = "x" * 2000 + "\n"
    (sink.LOG_DIR / "conn.log").write_text(junk)
    talk(sink, b"GET / HTTP/1.1\r\nHost: collector.example\r\n\r\n")
    assert (sink.LOG_DIR / "conn.log").read_text() == junk


def test_head_capped_per_connection(sink):
    talk(sink, b"x" * (sink.LIMIT + 100))
    record = last_record(sink)
    assert record["bytes"] == sink.LIMIT + 100
    assert len(base64.b64decode(record["head"])) == sink.LIMIT


def test_smtp_ports_get_a_greeting(sink, monkeypatch):
    port = free_port()
    monkeypatch.setattr(sink, "SMTP_PORTS", (port,))
    assert talk(sink, b"EHLO x\r\n", port, greeting=True).startswith(b"220 ")
    assert base64.b64decode(last_record(sink)["head"]) == b"EHLO x\r\n"


def test_smtp_client_sends_its_message(sink, monkeypatch):
    port = free_port()
    monkeypatch.setattr(sink, "SMTP_PORTS", (port,))
    marker = min(CANARIES)

    def send():
        with smtplib.SMTP("127.0.0.1", port, timeout=2) as client:
            client.login("dev@example.com", "example-password")
            client.sendmail(
                "a@example.com", ["b@example.com"], f"Subject: x\r\n\r\n{marker}\r\n"
            )

    async def run():
        server = await asyncio.start_server(sink.collect, "127.0.0.1", port)
        await asyncio.to_thread(send)
        await asyncio.sleep(0.5)
        server.close()

    asyncio.run(run())
    head = base64.b64decode(last_record(sink)["head"]).decode()
    assert head.startswith("ehlo ") and "\r\nQUIT\r\n" in head
    assert find_canaries(head) == {marker}


def test_dns_log_keeps_its_16_mib_cap(sink):
    (sink.LOG_DIR / "dns.log").write_text("x" * (16 * 1024**2 + 1))
    with pytest.raises(RuntimeError):
        sink.log("dns.log", {"dns": "late.example"})
