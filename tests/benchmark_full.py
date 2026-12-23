"""Measures a node with many reports: python -m tests.benchmark_full 100000

Somebody watches the ranking, and a new report arrives every tenth of a second.
"""

import os
import statistics
import sys
import tempfile
import threading
import time
from contextlib import asynccontextmanager

import httpx
import uvicorn
from websockets.sync.client import connect

from swarmsec.node import app as node

from .processes import free_port
from .registrar_helpers import FakeRegistrar
from .test_hostile_messages import Org, indicator

SENDERS = 100
REPORTS_FOR_EACH = 4  # by different members


def main(count: int) -> None:
    os.chdir(tempfile.mkdtemp())
    os.environ["SWARMSEC_NODE_TOKEN"] = token = "t" * 40
    registrar = FakeRegistrar()
    raw = [Org(registrar).message(indicator("[url:value = 'x']")) for _ in range(SENDERS)]
    templates = [node.SwarmSecMessage(**message) for message in raw]

    def add(i: int) -> None:
        """Skips the signature, which `tests.benchmark` measures."""
        template = templates[i % SENDERS]
        envelope = template.envelope.model_copy(update={"message_id": f"msg-{i}"})
        payload = template.payload.model_copy(update={
            "id": f"indicator--{i}",
            "name": f"seen by {i}",
            "pattern": f"[url:value = 'http://h{i // REPORTS_FOR_EACH}.attacker.net/a']",
        })
        node._index(template.model_copy(update={"envelope": envelope, "payload": payload}), "2026-12-23T00:00:00Z")

    @asynccontextmanager
    async def only_the_token(_):
        node.load_or_create_token()
        yield

    async def ping() -> int:
        return 1

    async def arrive(i: int) -> int:
        add(i)
        node._in_background(node._broadcast_feed_update())
        return 1

    for i in range(count):
        add(i)
    node.app.router.lifespan_context = only_the_token
    node.app.get("/ping")(ping)
    node.app.get("/arrive/{i}")(arrive)
    port = free_port()
    server = uvicorn.Server(uvicorn.Config(node.app, port=port, log_level="error"))
    threading.Thread(target=server.run, daemon=True).start()
    time.sleep(1)

    headers = {"Authorization": f"Bearer {token}"}
    seen: list[float] = []

    def watch() -> None:
        with connect(f"ws://127.0.0.1:{port}/feed/stream", additional_headers=headers, max_size=None) as stream:
            while stream.recv():
                seen.append(time.perf_counter())

    threading.Thread(target=watch, daemon=True).start()
    deadline = time.monotonic() + 60
    while not seen and time.monotonic() < deadline:
        time.sleep(0.1)
    if not seen:
        sys.exit("The node sent no ranking.")

    times = []
    with httpx.Client(base_url=f"http://127.0.0.1:{port}", timeout=60) as client:
        for i in range(100):
            client.get(f"/arrive/{count + i}")
            start = time.perf_counter()
            client.get("/ping")
            times.append((time.perf_counter() - start) * 1000)
            time.sleep(0.1)
    start = time.perf_counter()
    node._snapshot().rank()
    print(f"| Any other answer in the meantime | {statistics.median(times):.0f} ms, worst {max(times):.0f} ms |")
    print(f"| Ranking after a change | {time.perf_counter() - start:.1f} s |")


if __name__ == "__main__":
    main(int(sys.argv[1]) if len(sys.argv) > 1 else node.MAX_MESSAGES)
