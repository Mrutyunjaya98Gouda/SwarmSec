import crypto from "node:crypto";
import fs from "node:fs";
import net from "node:net";
import os from "node:os";
import path from "node:path";
import { afterEach, describe, expect, it, vi } from "vitest";
import { MAX_SESSION_PEERS } from "@shared/protocol";
import { IdentityKeyStore } from "../main/keyStore";
import { LanSignalingClient, normalizeHostWssUrl } from "../main/lanClient";
import { detectLanIpv4Addresses, LanSignalingServer } from "../main/signalingServer";
import { generateEphemeralTlsIdentity } from "../main/tlsCert";

describe("TLS pinning, LAN IP discovery, port conflicts, timeouts, and session capacity", () => {
  const tempDirs: string[] = [];
  const servers: LanSignalingServer[] = [];
  const clients: LanSignalingClient[] = [];
  const tcpServers: net.Server[] = [];
  const tcpSockets: net.Socket[] = [];

  const mkStore = () => {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), "swarmsec-tls-"));
    tempDirs.push(dir);
    return new IdentityKeyStore(dir, { allowInsecurePlaintext: true });
  };

  afterEach(async () => {
    vi.restoreAllMocks();
    for (const c of clients) await c.disconnect();
    clients.length = 0;
    for (const s of servers) await s.stop("cleanup");
    servers.length = 0;
    for (const sock of tcpSockets) {
      sock.destroy();
    }
    tcpSockets.length = 0;
    for (const t of tcpServers) {
      await new Promise<void>((r) => t.close(() => r()));
    }
    tcpServers.length = 0;
    for (const d of tempDirs) fs.rmSync(d, { recursive: true, force: true });
    tempDirs.length = 0;
  });

  it("generates valid Ed25519 X.509v3 TLS certificates and rejects plaintext ws:// URLs", () => {
    const tlsId = generateEphemeralTlsIdentity();
    const x509 = new crypto.X509Certificate(tlsId.certPem);
    expect(x509.subject).toContain("CN=swarmsec-lan-host");
    expect(tlsId.fingerprintHex).toHaveLength(64);
    expect(tlsId.fingerprintB64Url).toHaveLength(43);

    expect(normalizeHostWssUrl("192.168.1.42:9443")).toBe("wss://192.168.1.42:9443/");
    expect(normalizeHostWssUrl("wss://10.0.0.5:9444")).toBe("wss://10.0.0.5:9444/");
    expect(() => normalizeHostWssUrl("ws://192.168.1.42:9443")).toThrow(/Plaintext ws:\/\/ is disabled/);
  });

  it("blocks LAN MITM / wrong TLS pin with TLS_PIN_MISMATCH before sending auth_response", async () => {
    const hostKeys = mkStore();
    const joinerKeys = mkStore();

    const server = new LanSignalingServer({ onSignalingMessage: () => {} });
    servers.push(server);
    const info = await server.start({
      port: 0,
      inviteTtlMinutes: 30,
      hostPeerId: hostKeys.getSummary().peerId,
      hostPublicKeyB64: hostKeys.getSummary().publicKeyB64,
      bindHost: "127.0.0.1",
    });

    // Forge an invite token with a different certificate fingerprint (simulating attacker MITM cert mismatch)
    const wrongTls = generateEphemeralTlsIdentity();
    const secretPart = info.inviteCode.split(".")[0];
    const mismatchedInvite = `${secretPart}.${wrongTls.fingerprintB64Url}`;

    const states: string[] = [];
    const client = new LanSignalingClient(joinerKeys, {
      onSignalingMessage: () => {},
      onStateChange: (s) => states.push(s),
    });
    clients.push(client);

    await expect(client.connect(`127.0.0.1:${info.port}`, mismatchedInvite)).rejects.toThrow(
      /TLS_PIN_MISMATCH/
    );
    expect(states).toContain("error");
    // Host must remain unaware of joiner because auth_response was never sent over unpinned TLS
    expect(server.getPeers()).toHaveLength(1);
  });

  it("discovers non-internal LAN IPv4 interfaces and falls back to 127.0.0.1 when offline", () => {
    vi.spyOn(os, "networkInterfaces").mockReturnValue({
      lo: [
        {
          address: "127.0.0.1",
          netmask: "255.0.0.0",
          family: "IPv4",
          mac: "00:00:00:00:00:00",
          internal: true,
          cidr: "127.0.0.1/8",
        },
      ],
      wlan0: [
        {
          address: "192.168.1.88",
          netmask: "255.255.255.0",
          family: "IPv4",
          mac: "aa:bb:cc:dd:ee:ff",
          internal: false,
          cidr: "192.168.1.88/24",
        },
      ],
    });
    expect(detectLanIpv4Addresses()).toEqual(["192.168.1.88"]);

    vi.spyOn(os, "networkInterfaces").mockReturnValue({
      lo: [
        {
          address: "127.0.0.1",
          netmask: "255.0.0.0",
          family: "IPv4",
          mac: "00:00:00:00:00:00",
          internal: true,
          cidr: "127.0.0.1/8",
        },
      ],
    });
    expect(detectLanIpv4Addresses()).toEqual(["127.0.0.1"]);
  });

  it("reports clear EADDRINUSE error on port conflict and times out against firewall blackhole", async () => {
    const hostKeys = mkStore();
    const s1 = new LanSignalingServer({ onSignalingMessage: () => {} });
    servers.push(s1);
    const info = await s1.start({
      port: 0,
      inviteTtlMinutes: 30,
      hostPeerId: hostKeys.getSummary().peerId,
      hostPublicKeyB64: hostKeys.getSummary().publicKeyB64,
      bindHost: "127.0.0.1",
    });

    const s2 = new LanSignalingServer({ onSignalingMessage: () => {} });
    servers.push(s2);
    await expect(
      s2.start({
        port: info.port,
        inviteTtlMinutes: 30,
        hostPeerId: hostKeys.getSummary().peerId,
        hostPublicKeyB64: hostKeys.getSummary().publicKeyB64,
        bindHost: "127.0.0.1",
      })
    ).rejects.toThrow(/already in use/);

    // Simulate a TCP firewall blackhole that accepts TCP SYN without replying to TLS ClientHello
    const blackhole = net.createServer((socket) => {
      tcpSockets.push(socket);
      socket.on("error", () => {});
    });
    tcpServers.push(blackhole);
    await new Promise<void>((resolve) => blackhole.listen(0, "127.0.0.1", resolve));
    const blackholePort = (blackhole.address() as net.AddressInfo).port;

    const clientKeys = mkStore();
    const states: string[] = [];
    const client = new LanSignalingClient(clientKeys, {
      onSignalingMessage: () => {},
      onStateChange: (s) => states.push(s),
    });
    clients.push(client);

    await expect(
      client.connect(`127.0.0.1:${blackholePort}`, info.inviteCode, { connectTimeoutMs: 250 })
    ).rejects.toThrow(/timed out|closed before authentication/i);
    expect(states).toContain("error");
  });

  it("enforces MAX_SESSION_PEERS (32 total participants including host) with SESSION_FULL", async () => {
    const hostKeys = mkStore();
    const server = new LanSignalingServer({ onSignalingMessage: () => {} });
    servers.push(server);
    const info = await server.start({
      port: 0,
      inviteTtlMinutes: 30,
      hostPeerId: hostKeys.getSummary().peerId,
      hostPublicKeyB64: hostKeys.getSummary().publicKeyB64,
      bindHost: "127.0.0.1",
    });

    // Connect MAX_SESSION_PEERS - 1 joiners (so total INCLUDING host === 32)
    await Promise.all(
      Array.from({ length: MAX_SESSION_PEERS - 1 }, async () => {
        const ks = mkStore();
        const c = new LanSignalingClient(ks, {
          onSignalingMessage: () => {},
          onStateChange: () => {},
        });
        clients.push(c);
        await c.connect(`127.0.0.1:${info.port}`, info.inviteCode);
      })
    );
    expect(server.getPeers()).toHaveLength(MAX_SESSION_PEERS);

    // The 33rd participant (32nd joiner) must be rejected with SESSION_FULL
    const extraKeys = mkStore();
    const extraClient = new LanSignalingClient(extraKeys, {
      onSignalingMessage: () => {},
      onStateChange: () => {},
    });
    clients.push(extraClient);
    await expect(
      extraClient.connect(`127.0.0.1:${info.port}`, info.inviteCode)
    ).rejects.toThrow(/SESSION_FULL/);
  }, 15_000);
});
