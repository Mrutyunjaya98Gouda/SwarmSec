import { spawn, type ChildProcess } from "node:child_process";
import fs from "node:fs";
import net from "node:net";
import os from "node:os";
import path from "node:path";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import type { JoinerCredentialVerifier } from "@shared/registrar";
import { IdentityKeyStore } from "../main/keyStore";
import { LanSignalingClient } from "../main/lanClient";
import { RegistrarClient } from "../main/registrarClient";
import { LanSignalingServer } from "../main/signalingServer";

const repoRoot = path.resolve(__dirname, "..", "..");
const venvPython = path.join(repoRoot, ".venv", "bin", "python");

function getFreePort(): Promise<number> {
  return new Promise((resolve, reject) => {
    const srv = net.createServer();
    srv.listen(0, "127.0.0.1", () => {
      const addr = srv.address();
      const port = typeof addr === "object" && addr ? addr.port : 0;
      srv.close(() => resolve(port));
    });
    srv.once("error", reject);
  });
}

async function waitForHealth(url: string, timeoutMs = 15_000): Promise<void> {
  const start = Date.now();
  while (Date.now() - start < timeoutMs) {
    try {
      const res = await fetch(`${url}/health`);
      if (res.ok) return;
    } catch {
      // retry
    }
    await new Promise((r) => setTimeout(r, 100));
  }
  throw new Error(`Timed out waiting for Python Registrar at ${url}/health`);
}

describe.skipIf(!fs.existsSync(venvPython))(
  "Real Python FastAPI Registrar <-> Electron Desktop Integration",
  () => {
    let regProc: ChildProcess | null = null;
    let registrarUrl = "";
    let tempRoot = "";
    const adminToken = "integration-test-admin-secret";

    beforeAll(async () => {
      tempRoot = fs.mkdtempSync(path.join(os.tmpdir(), "swarmsec-py-reg-"));
      const port = await getFreePort();
      registrarUrl = `http://127.0.0.1:${port}`;

      regProc = spawn(
        venvPython,
        ["-m", "uvicorn", "swarmsec.registrar.app:app", "--host", "127.0.0.1", "--port", String(port)],
        {
          cwd: repoRoot,
          env: {
            ...process.env,
            SWARMSEC_REGISTRAR_KEY_DIR: path.join(tempRoot, "reg-data"),
            SWARMSEC_ADMIN_TOKEN: adminToken,
            SWARMSEC_DEV_MODE: "1",
            PYTHONPATH: path.join(repoRoot, "src"),
          },
          stdio: "pipe",
        }
      );

      await waitForHealth(registrarUrl);
    }, 20_000);

    afterAll(async () => {
      if (regProc && !regProc.killed) {
        regProc.kill("SIGTERM");
        await new Promise((r) => setTimeout(r, 250));
        if (!regProc.killed) regProc.kill("SIGKILL");
      }
      if (tempRoot) {
        fs.rmSync(tempRoot, { recursive: true, force: true });
      }
    });

    it("registers orgs against real Python Registrar, enforces 2-of-3 admission, and blocks revoked credentials", async () => {
      const regClient = new RegistrarClient();
      const hostKs = new IdentityKeyStore(path.join(tempRoot, "host-ks"), {
        allowInsecurePlaintext: true,
      });
      const peerBKs = new IdentityKeyStore(path.join(tempRoot, "peer-b-ks"), {
        allowInsecurePlaintext: true,
      });
      const unregKs = new IdentityKeyStore(path.join(tempRoot, "unreg-ks"), {
        allowInsecurePlaintext: true,
      });

      // 1. Disallowed org rejected with 403
      await expect(
        regClient.registerOrganization({
          registrarUrl,
          orgId: "evil-corp",
          localSpkiPublicKeyB64: unregKs.getSummary().publicKeyB64,
        })
      ).rejects.toThrow(/403/);

      // 2. Register Host (org-a) and Peer B (org-b) -> checks the signed log
      const hostRec = await regClient.registerOrganization({
        registrarUrl,
        orgId: "org-a",
        localSpkiPublicKeyB64: hostKs.getSummary().publicKeyB64,
      });
      expect(hostRec.resolvedStatus).toBe("active");
      expect(hostRec.logEntry.index).toBe(1);

      const peerBRec = await regClient.registerOrganization({
        registrarUrl,
        orgId: "org-b",
        localSpkiPublicKeyB64: peerBKs.getSummary().publicKeyB64,
      });
      expect(peerBRec.logEntry.index).toBe(2);

      // 3. Spin up strict Host LanSignalingServer enforcing Registrar 2-of-3 verification
      const strictVerifier: JoinerCredentialVerifier = async (cred, peerSpkiPubB64) => {
        if (!cred) {
          return {
            ok: false,
            status: "unregistered",
            errorCode: "MISSING_CREDENTIAL",
            errorMessage: "Credential required",
          };
        }
        const check = await regClient.verifyPeerCredential(cred, peerSpkiPubB64, registrarUrl);
        if (check.status === "verified") return { ok: true, status: "verified" };
        return {
          ok: false,
          status: check.status,
          errorCode: check.status === "revoked" ? "REVOKED_CREDENTIAL" : "INVALID_CREDENTIAL",
          errorMessage: check.reason,
        };
      };

      const server = new LanSignalingServer({
        onSignalingMessage: () => {},
        verifyJoinerCredential: strictVerifier,
      });

      const hostInfo = await server.start({
        port: 0,
        inviteTtlMinutes: 15,
        hostPeerId: hostKs.getSummary().peerId,
        hostPublicKeyB64: hostKs.getSummary().publicKeyB64,
        bindHost: "127.0.0.1",
        hostRegistrarCredential: hostRec.credential,
        hostRegistrarStatus: "verified",
      });

      const peerBClient = new LanSignalingClient(peerBKs, {
        onSignalingMessage: () => {},
        onStateChange: () => {},
        getLocalRegistrarCredential: () => peerBRec.credential,
      });
      const unregClient = new LanSignalingClient(unregKs, {
        onSignalingMessage: () => {},
        onStateChange: () => {},
      });

      try {
        // Registered Peer B is admitted with verified registrar status
        const joined = await peerBClient.connect(`127.0.0.1:${hostInfo.port}`, hostInfo.inviteCode);
        const joinedB = joined.peers.find((p) => p.peerId === peerBKs.getSummary().peerId);
        expect(joinedB?.registrarStatus).toBe("verified");
        expect(joinedB?.registrarCredential?.credential_id).toBe(peerBRec.credential.credential_id);

        // Unregistered peer is rejected strictly
        await expect(
          unregClient.connect(`127.0.0.1:${hostInfo.port}`, hostInfo.inviteCode)
        ).rejects.toThrow(/MISSING_CREDENTIAL/);

        await peerBClient.disconnect();

        // 4. Revoke Peer B on Python Registrar (401 without admin token, 200 with token)
        const unauthRevoke = await fetch(
          `${registrarUrl}/credential/${peerBRec.credential.credential_id}/revoke`,
          { method: "POST" }
        );
        expect(unauthRevoke.status).toBe(401);

        const authRevoke = await fetch(
          `${registrarUrl}/credential/${peerBRec.credential.credential_id}/revoke`,
          {
            method: "POST",
            headers: { Authorization: `Bearer ${adminToken}` },
          }
        );
        expect(authRevoke.status).toBe(200);

        // Refresh & message check reflect revocation
        const refreshed = await regClient.refreshLocalRecord(peerBRec, peerBKs.getSummary().publicKeyB64);
        expect(refreshed.resolvedStatus).toBe("revoked");

        const msgCheck = regClient.knownStatus(
          peerBRec.credential.credential_id,
          peerBKs.getSummary().publicKeyB64,
          registrarUrl
        );
        expect(msgCheck).toBe("revoked");

        // Another app reads the same log for the first time and knows it too.
        const newcomer = new RegistrarClient();
        const seen = [hostRec, peerBRec].map((rec) =>
          newcomer.checkCredential(
            rec.credential.credential_id,
            rec === hostRec ? hostKs.getSummary().publicKeyB64 : peerBKs.getSummary().publicKeyB64,
            registrarUrl
          )
        );
        expect(await Promise.all(seen)).toEqual(["verified", "revoked"]);

        // Host rejects revoked Peer B on next join attempt
        await expect(
          peerBClient.connect(`127.0.0.1:${hostInfo.port}`, hostInfo.inviteCode)
        ).rejects.toThrow(/REVOKED_CREDENTIAL/);
      } finally {
        await peerBClient.disconnect();
        await unregClient.disconnect();
        await server.stop();
      }
    });
  }
);
