"""Private record of which organization holds which credential.

This never leaves the registrar. It is what limits an organization to one
active credential, so it must survive restarts.
"""

import json
import os
import tempfile
from datetime import timedelta

from swarmsec.crypto.timeutil import parse_iso8601, utc_now_iso

MAX_ISSUED_PER_DAY = 5


class OrgStore:
    def __init__(self, path: str | None):
        self._path = path
        self._orgs: dict[str, list[dict[str, str]]] = {}
        if path and os.path.exists(path):
            with open(path, encoding="utf-8") as f:
                self._orgs = json.load(f)

    @property
    def is_empty(self) -> bool:
        return not self._orgs

    @property
    def count(self) -> int:
        return len(self._orgs)

    def current(self, org_id: str) -> str | None:
        """Return the credential issued last to this organization."""
        issued = self._orgs.get(org_id)
        return issued[-1]["credential_id"] if issued else None

    def may_issue(self, org_id: str) -> bool:
        since = parse_iso8601(utc_now_iso()) - timedelta(days=1)
        recent = [c for c in self._orgs.get(org_id, []) if parse_iso8601(c["issued_at"]) > since]
        return len(recent) < MAX_ISSUED_PER_DAY

    def record(self, org_id: str, credential_id: str, public_key: str, issued_at: str) -> None:
        self._orgs.setdefault(org_id, []).append(
            {
                "credential_id": credential_id,
                "pseudonym_public_key": public_key,
                "issued_at": issued_at,
            }
        )
        self._save()

    def _save(self) -> None:
        if not self._path:
            return
        directory = os.path.dirname(self._path) or "."
        # mkstemp creates the file for the owner only. The rename is atomic.
        fd, temporary = tempfile.mkstemp(dir=directory, prefix=".orgs-")
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as f:
                json.dump(self._orgs, f, indent=2)
                f.flush()
                os.fsync(f.fileno())
            os.replace(temporary, self._path)
        except BaseException:
            os.unlink(temporary)
            raise
