"""An isolated DNS responder and passive TCP collector. Never forwards traffic."""

import asyncio
import base64
import json
import signal
import socket
import ssl
from pathlib import Path

from dnslib import QTYPE, RR, A, DNSError, DNSRecord  # ty: ignore[import-not-found]

LIMIT = 65536  # bytes of each connection kept in its record
# Past FULL_HEAD_BUDGET of conn.log, later connections are still logged but keep only
# SHORT_LIMIT bytes of head. LOG_CAP is a hard stop for the host disk: connections after
# it are dropped and nothing marks that in the log. Past DNS_LOG_CAP lookups are still
# answered but no longer logged.
FULL_HEAD_BUDGET = 16 * 1024**2
SHORT_LIMIT = 4096
LOG_CAP = 32 * 1024**2
DNS_LOG_CAP = 16 * 1024**2
LOG_DIR = Path("/logs")
SMTP_PORTS = (25, 587)
# Host and SNI chars kept, so a long name can't push a record past the report's 96 KiB.
MAX_NAME = 255


def log(name, fields):
    path = LOG_DIR / name
    cap = LOG_CAP if name == "conn.log" else DNS_LOG_CAP
    if path.exists() and path.stat().st_size > cap:
        raise RuntimeError("sink evidence limit reached")
    with path.open("a") as stream:
        stream.write(json.dumps(fields) + "\n")


class DNS(asyncio.DatagramProtocol):
    def connection_made(self, transport):
        self.transport = transport

    def datagram_received(self, data, addr):
        try:
            query = DNSRecord.parse(data)
        except DNSError:
            return
        reply = query.reply()
        name = str(query.q.qname).rstrip(".")
        if query.q.qtype in (QTYPE.A, QTYPE.ANY):
            reply.add_answer(RR(name, QTYPE.A, rdata=A(IP), ttl=0))
        self.transport.sendto(reply.pack(), addr)
        log("dns.log", {"dns": name})


def server_name(data):
    names = []
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.set_servername_callback(
        lambda _, name, __: names.append(name and name[:MAX_NAME])
    )
    incoming = ssl.MemoryBIO()
    incoming.write(data)
    with_ssl = context.wrap_bio(incoming, ssl.MemoryBIO(), server_side=True)
    try:
        with_ssl.do_handshake()
    except ssl.SSLError:
        pass
    return next(iter(names), None)


def smtp_reply(command, in_data):
    """Just enough SMTP for a client to send its message: (reply, still in DATA)."""
    if in_data:
        return (b"250 OK\r\n", False) if command == b"." else (b"", True)
    verb = command[:4].upper()
    if verb == b"EHLO":
        return b"250-mail.example\r\n250 AUTH PLAIN\r\n", False
    if verb == b"AUTH":
        return b"235 OK\r\n", False
    if verb == b"DATA":
        return b"354 End data with <CR><LF>.<CR><LF>\r\n", True
    return (b"221 Bye\r\n" if verb == b"QUIT" else b"250 OK\r\n"), False


async def collect(reader, writer):
    head = bytearray()
    count = 0
    partial, in_data = b"", False  # SMTP: unfinished line, inside the message body
    port = writer.get_extra_info("sockname")[1]
    if port in SMTP_PORTS:
        writer.write(b"220 mail.example ESMTP\r\n")  # mail clients wait for it to speak
    try:
        async with asyncio.timeout(3):
            while count < 1024**2:
                block = await asyncio.wait_for(reader.read(8192), 0.2)
                if not block:
                    break
                count += len(block)
                head.extend(block[: LIMIT - len(head)])
                if port in SMTP_PORTS:
                    *lines, partial = (partial + block).split(b"\n")
                    for command in lines:
                        reply, in_data = smtp_reply(command.rstrip(b"\r"), in_data)
                        writer.write(reply)
                    await writer.drain()
    except TimeoutError, ConnectionError:
        pass
    try:
        header = bytes(head).partition(b"\r\n\r\n")[0]
        host = next(
            (
                line[5:].strip()[:MAX_NAME].decode("ascii", "replace")
                for line in header.split(b"\r\n")
                if line.lower().startswith(b"host:")
            ),
            None,
        )
        tls = server_name(head) if head[:1] == b"\x16" else None
        conn_log = LOG_DIR / "conn.log"
        if conn_log.exists() and conn_log.stat().st_size > FULL_HEAD_BUDGET:
            del head[SHORT_LIMIT:]
        log(
            "conn.log",
            {
                "dst_port": port,
                "host": host or tls,
                "sni": tls,
                "bytes": count,
                "head": base64.b64encode(head).decode(),
            },
        )
        if b" HTTP/" in header.partition(b"\r\n")[0]:
            writer.write(
                b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
            )
    finally:
        writer.close()


async def main():
    loop = asyncio.get_running_loop()
    stop = asyncio.Event()
    loop.add_signal_handler(signal.SIGTERM, stop.set)
    dns, _ = await loop.create_datagram_endpoint(DNS, local_addr=(IP, 53))
    active: set[asyncio.Task] = set()

    def connected(reader, writer):
        task = asyncio.create_task(collect(reader, writer))
        active.add(task)
        task.add_done_callback(active.discard)

    servers = [
        await asyncio.start_server(connected, IP, port)
        for port in (80, 443, 8080, 8443, 25, 587, 4444)
    ]
    Path("/tmp/ready").touch()
    await stop.wait()
    # Give already queued accept and datagram callbacks a turn before closing listeners.
    await asyncio.sleep(0)
    dns.close()
    for server in servers:
        server.close()
    await asyncio.gather(*active, return_exceptions=True)
    await asyncio.gather(*(server.wait_closed() for server in servers))


if __name__ == "__main__":
    IP = socket.gethostbyname(socket.gethostname())
    asyncio.run(main())
