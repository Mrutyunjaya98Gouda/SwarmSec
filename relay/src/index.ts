/**
 * Standalone SwarmSec Host-Blind Relay entrypoint.
 *
 * Environment variables:
 * - PORT (default: 8443)
 * - BIND_HOST (default: 0.0.0.0)
 * - TLS_CERT_PATH + TLS_KEY_PATH (optional; omit when TLS is terminated by Fly.io / Render / Railway)
 * - TRUST_PROXY=1 (only behind a reverse proxy / PaaS TLS edge: clients can forge the header otherwise)
 * - CLIENT_IP_HEADER (default: x-forwarded-for; on Fly.io use fly-client-ip)
 * - MAX_ROOMS (default: 500)
 * - MAX_PEERS_PER_ROOM (default: 32)
 */

import fs from "node:fs";
import { SwarmSecRelayServer } from "./server";

async function main(): Promise<void> {
  const port = Number(process.env.PORT ?? 8443);
  const bindHost = process.env.BIND_HOST ?? "127.0.0.1";
  const trustProxy = process.env.TRUST_PROXY === "1" || process.env.TRUST_PROXY === "true";
  const maxRooms = Number(process.env.MAX_ROOMS ?? 500);
  const maxPeersPerRoom = Number(process.env.MAX_PEERS_PER_ROOM ?? 32);

  let tls: { key: Buffer; cert: Buffer } | undefined;
  if (process.env.TLS_CERT_PATH && process.env.TLS_KEY_PATH) {
    tls = {
      cert: fs.readFileSync(process.env.TLS_CERT_PATH),
      key: fs.readFileSync(process.env.TLS_KEY_PATH),
    };
  }

  const relay = new SwarmSecRelayServer({
    tls,
    trustProxy,
    clientIpHeader: process.env.CLIENT_IP_HEADER,
    maxRooms,
    maxPeersPerRoom,
  });

  const info = await relay.start(port, bindHost);
  console.log(
    JSON.stringify({
      ts: new Date().toISOString(),
      level: "info",
      msg: "SwarmSec Host-Blind Relay listening",
      port: info.port,
      tlsDirect: Boolean(tls),
      trustProxy,
      maxRooms,
      maxPeersPerRoom,
    })
  );

  const shutdown = async (signal: string) => {
    console.log(JSON.stringify({ ts: new Date().toISOString(), level: "info", msg: `Received ${signal}, shutting down` }));
    await relay.stop();
    process.exit(0);
  };

  process.on("SIGINT", () => void shutdown("SIGINT"));
  process.on("SIGTERM", () => void shutdown("SIGTERM"));
}

main().catch((err) => {
  console.error("Failed to start SwarmSec Relay:", err);
  process.exit(1);
});
