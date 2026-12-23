import type { AppSettings } from "./events";
import { DEFAULT_TRUST_THRESHOLDS } from "./trust";

/** Out of the box the app talks to no server outside the local network. */
export const DEFAULT_APP_SETTINGS: AppSettings = {
  defaultPort: 9443,
  inviteTtlMinutes: 30,
  retentionDays: 30,
  thresholds: { ...DEFAULT_TRUST_THRESHOLDS },
  defaultTransport: "lan",
  internetRelayUrl: "",
  enableStun: false,
  iceServers: [
    { urls: "stun:stun.cloudflare.com:3478" },
    { urls: "stun:stun.l.google.com:19302" },
  ],
  registrarUrl: "",
  requireRegistrarCredential: false,
  ownAddresses: [],
};
