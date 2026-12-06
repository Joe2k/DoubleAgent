"""An isolated DNS responder and passive TCP collector. Never forwards traffic."""

import asyncio
import base64
import json
import signal
import socket
import ssl
from pathlib import Path

from dnslib import QTYPE, RR, A, DNSError, DNSRecord  # ty: ignore[import-not-found]

LIMIT = 65536
LOG_DIR = Path("/logs")


def log(name, fields):
    path = LOG_DIR / name
    if path.exists() and path.stat().st_size > 16 * 1024**2:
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
        log("dns.log", {"dns": name})
        self.transport.sendto(reply.pack(), addr)


def server_name(data):
    names = []
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.set_servername_callback(lambda _, name, __: names.append(name))
    incoming = ssl.MemoryBIO()
    incoming.write(data)
    with_ssl = context.wrap_bio(incoming, ssl.MemoryBIO(), server_side=True)
    try:
        with_ssl.do_handshake()
    except ssl.SSLError:
        pass
    return next(iter(names), None)


async def collect(reader, writer):
    head = bytearray()
    count = 0
    try:
        async with asyncio.timeout(3):
            while count < 1024**2:
                block = await asyncio.wait_for(reader.read(8192), 0.2)
                if not block:
                    break
                count += len(block)
                head.extend(block[: LIMIT - len(head)])
    except TimeoutError, ConnectionError:
        pass
    try:
        header = bytes(head).partition(b"\r\n\r\n")[0]
        host = next(
            (
                line[5:].strip().decode("ascii", "replace")
                for line in header.split(b"\r\n")
                if line.lower().startswith(b"host:")
            ),
            None,
        )
        tls = server_name(head) if head[:1] == b"\x16" else None
        port = writer.get_extra_info("sockname")[1]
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
