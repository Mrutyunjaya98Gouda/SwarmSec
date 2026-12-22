"""Every test gets its own directory, demo organizations and a known operator token."""

import pytest

OPERATOR = {"Authorization": "Bearer test-operator-token"}


@pytest.fixture(autouse=True)
def isolated_environment(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    monkeypatch.setenv("SWARMSEC_DEV_MODE", "1")
    monkeypatch.setenv("SWARMSEC_NODE_TOKEN", "test-operator-token")
    monkeypatch.setenv("SWARMSEC_ADMIN_TOKEN", "test-admin-token")
    for name in ("SWARMSEC_ORGS_FILE", "SWARMSEC_ORG_SECRETS", "TLS_CA_PATH", "TLS_CERT_PATH",
                 "TLS_KEY_PATH", "SWARMSEC_REGISTRAR_FINGERPRINTS", "SWARMSEC_REGISTRAR_KEY_DIR"):
        monkeypatch.delenv(name, raising=False)
