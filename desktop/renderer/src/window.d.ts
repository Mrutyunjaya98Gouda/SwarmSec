import type { SwarmSecBridgeAPI } from "@shared/events";

declare global {
  interface Window {
    swarmsec?: SwarmSecBridgeAPI;
  }
}

export {};
