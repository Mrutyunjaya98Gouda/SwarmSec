"""Measures the node and the registrar on this machine: python -m tests.benchmark

docs/BENCHMARKS.md has the results of one machine. Only compare numbers of the same machine.
"""

import os
import platform
import statistics
import tempfile
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

import httpx

from swarmsec.crypto.timeutil import utc_now_iso
from swarmsec.node.rate_limit import MAX_MESSAGES_PER_EPOCH
from swarmsec.node.store import NodeStore, StoredRegistrarLog
from swarmsec.registrar.allowlist import hash_secret
from swarmsec.registrar.verified_log import VerifiedLog

from .processes import Network, free_port
from .registrar_helpers import FakeRegistrar, new_public_key
from .test_hostile_messages import Org, indicator

SENDERS = 400


def machine() -> str:
    cpu = platform.processor() or platform.machine()
    info = Path("/proc/cpuinfo")
    if info.exists():
        cpu = next(line.split(":")[1].strip() for line in info.open() if line.startswith("model name"))
    return f"{cpu}, {os.cpu_count()} cores, {platform.system()}, Python {platform.python_version()}"


def show(what: str, value: str) -> None:
    print(f"| {what} | {value} |", flush=True)


def latencies(call, stop: threading.Event) -> list[float]:
    times = []
    while not stop.is_set():
        start = time.perf_counter()
        call()
        times.append((time.perf_counter() - start) * 1000)
        time.sleep(0.02)
    return times


def spread(times: list[float]) -> str:
    return f"{statistics.median(times):.0f} ms, worst {max(times):.0f} ms"


def measure_log() -> None:
    registrar = FakeRegistrar()
    for _ in range(5_000):
        registrar.issue()
    entries = registrar.log.load()
    start = time.perf_counter()
    VerifiedLog(registrar.keys).extended(entries)
    show("Check a registrar's log with 5,000 credentials (first contact)", f"{time.perf_counter() - start:.1f} s")


def measure_registrar(url: str) -> None:
    def register(i):
        httpx.post(f"{url}/register", json={
            "org_id": f"org-{i}", "pseudonym_public_key": new_public_key(), "enrolment_secret": "x",
        }).raise_for_status()

    start = time.perf_counter()
    with ThreadPoolExecutor(8) as pool:
        list(pool.map(register, range(200)))
    show("Registrations, 8 at a time", f"{200 / (time.perf_counter() - start):.0f} per second")


def measure_node(net: Network) -> None:
    registrar = FakeRegistrar()
    orgs = [Org(registrar) for _ in range(SENDERS)]
    messages = [
        org.message(indicator(f"[domain-name:value = 'host-{(n * SENDERS + i) % 700}.bench.net']", created=utc_now_iso()))
        for n in range(MAX_MESSAGES_PER_EPOCH) for i, org in enumerate(orgs)
    ]
    # The node reads the log of these organizations from its store. Its registrar is not needed.
    directory = net.root / "node"
    directory.mkdir()
    store = NodeStore(str(directory / "node.db"))
    StoredRegistrarLog(store).add(registrar.log.load())
    url = net.start("node", "swarmsec.node.app:app", free_port(), {
        "REGISTRAR_URL": "http://127.0.0.1:9", "SWARMSEC_NODE_STATE_DB": str(directory / "node.db"),
    })
    client = httpx.Client(base_url=url, headers=net.operator("node"), timeout=60,
                          limits=httpx.Limits(max_connections=40))
    health = lambda: client.get("/health")  # noqa: E731

    def send(message) -> int:
        return client.post("/gossip", json=message).status_code

    def under_load(work, workers: int):
        stop = threading.Event()
        with ThreadPoolExecutor(1) as watcher, ThreadPoolExecutor(workers) as pool:
            watched = watcher.submit(latencies, health, stop)
            start = time.perf_counter()
            codes = list(pool.map(send, work))
            seconds = time.perf_counter() - start
            stop.set()
            return codes, len(work) / seconds, watched.result()

    codes, rate, times = under_load(messages, 8)
    accepted = codes.count(200)
    show("Reports checked, stored and passed on, 8 at a time", f"{rate:.0f} per second ({accepted} of {len(messages)} accepted)")
    show("Health check in the meantime", spread(times))
    start = time.perf_counter()
    feed = client.get("/feed").json()
    show(f"Ranking of {feed['total_indicators']} indicators from {feed['total_messages']} reports",
         f"{(time.perf_counter() - start) * 1000:.0f} ms")
    start = time.perf_counter()
    client.get("/feed")
    show("The same again, without a new report", f"{(time.perf_counter() - start) * 1000:.0f} ms")

    # The node has not seen these reports. It answers for known ones without a check.
    signature = messages[0]["signature"]
    flood = [
        {**orgs[0].message(indicator(f"[domain-name:value = 'flood-{i}.bench.net']")), "signature": signature}
        for i in range(4_000)
    ]
    codes, rate, times = under_load(flood, 32)
    show("Flood of reports with wrong signatures, 32 at a time",
         f"{rate:.0f} per second refused ({codes.count(200)} accepted)")
    show("Health check in the meantime", spread(times))
    memory = Path(f"/proc/{net.processes['node'].pid}/status")
    if memory.exists():
        kilobytes = next(int(line.split()[1]) for line in memory.open() if line.startswith("VmRSS"))
        show("Memory of the node afterwards", f"{kilobytes // 1024} MB")
    start = time.perf_counter()
    net.stop("node")
    net.start("node", "swarmsec.node.app:app", int(url.rsplit(":", 1)[1]), {
        "REGISTRAR_URL": "http://127.0.0.1:9", "SWARMSEC_NODE_STATE_DB": str(directory / "node.db"),
    })
    show("Restart with all reports, until healthy", f"{time.perf_counter() - start:.1f} s")


def main() -> None:
    print(f"{machine()}\n\n| Node and registrar | Result |\n|---|---|")
    measure_log()
    with tempfile.TemporaryDirectory() as root:
        # In a real community every organization has a secret of its own.
        enrolled = ",".join(f"org-{i}:{hash_secret('x')}" for i in range(200))
        net = Network(Path(root), SWARMSEC_ORG_SECRETS=enrolled)
        try:
            measure_registrar(net.registrar)
            measure_node(net)
        finally:
            for name in net.processes:
                net.stop(name)


if __name__ == "__main__":
    main()
