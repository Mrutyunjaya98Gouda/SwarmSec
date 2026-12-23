"""Starts a registrar and nodes in processes of their own."""

import base64
import json
import os
import socket
import subprocess
import sys
import time
from pathlib import Path

import httpx

from swarmsec.crypto.keys import generate_keypair, load_private_key, save_keypair, serialize_public_key

from .registrar_helpers import read_as

SRC = Path(__file__).resolve().parents[1] / "src"


def free_port():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def wait_until(check, seconds=15):
    end = time.monotonic() + seconds
    while time.monotonic() < end:
        try:
            if value := check():
                return value
        except httpx.HTTPError:
            pass
        time.sleep(0.1)
    raise AssertionError("timed out")


class Network:
    def __init__(self, root, **settings):
        self.root = root
        self.processes = {}
        self.registrar = self.start("registrar", "swarmsec.registrar.app:app", free_port(), {
            "SWARMSEC_REGISTRAR_KEY_DIR": str(root / "registrar"),
            "SWARMSEC_ADMIN_TOKEN": "admin", **settings,
        })

    def start(self, name, app, port, env):
        directory = self.root / name
        directory.mkdir(exist_ok=True)
        with open(directory / "output.log", "ab") as output:
            self.processes[name] = self.run(app, port, directory, env, output)
        url = f"http://127.0.0.1:{port}"
        # Any answer will do: a node that does not trust the registrar runs, but isn't healthy.
        wait_until(lambda: httpx.get(f"{url}/health").json()["status"])
        return url

    @staticmethod
    def run(app, port, directory, env, output):
        clean = {k: v for k, v in os.environ.items() if not k.startswith(("SWARMSEC_", "TLS_"))}
        return subprocess.Popen(
            [sys.executable, "-m", "uvicorn", app, "--host", "127.0.0.1", "--port", str(port)],
            cwd=directory, env={**clean, "PYTHONPATH": str(SRC), "SWARMSEC_DEV_MODE": "1", **env},
            stdout=output, stderr=output,
        )

    def node(self, name, org, port, peers=(), pins="", **settings):
        directory = self.root / name
        directory.mkdir(exist_ok=True)
        key = directory / "node.key"
        if not key.exists():
            private, _ = generate_keypair()
            save_keypair(private, directory, private_name="node.key", public_name="node.pub")
            public = base64.b64encode(serialize_public_key(private.public_key())).decode()
            reply = httpx.post(f"{self.registrar}/register",
                               json={"org_id": org, "pseudonym_public_key": public})
            (directory / "credential.json").write_text(json.dumps(reply.json()["credential"]))
        return self.start(name, "swarmsec.node.app:app", port, {
            "REGISTRAR_URL": self.registrar, "PEERS": ",".join(peers),
            "SWARMSEC_REGISTRAR_FINGERPRINTS": pins,
            "SWARMSEC_NODE_KEY_FILE": str(key),
            "SWARMSEC_NODE_CREDENTIAL_FILE": str(directory / "credential.json"),
            **settings,
        })

    def read(self, url, name, ids=None):
        """What the node at this address gives to the node with this name."""
        directory = self.root / name
        credential = json.loads((directory / "credential.json").read_text())["credential_id"]
        return read_as(load_private_key(directory / "node.key"), credential, url, ids=ids)

    def operator(self, name):
        token = (self.root / name / "swarmsec_node.token").read_text()
        return {"Authorization": f"Bearer {token}"}

    def stop(self, name):
        self.processes[name].terminate()
        self.processes[name].wait(10)
