/**
 * Narrow, typed Electron Preload Bridge.
 *
 * Security invariants:
 * - contextIsolation: true
 * - sandbox: true
 * - nodeIntegration: false
 * - Exposes ONLY explicit, typed IPC methods via contextBridge.
 */

import { contextBridge, ipcRenderer } from "electron";
import type { ConnectionState, SwarmSecBridgeAPI } from "../shared/events";
import type { PeerRole, SignalingMessage } from "../shared/protocol";

const api: SwarmSecBridgeAPI = {
  getKeystoreStatus: () => ipcRenderer.invoke("swarmsec:get-keystore-status"),
  getIdentity: () => ipcRenderer.invoke("swarmsec:get-identity"),
  rotateIdentity: () => ipcRenderer.invoke("swarmsec:rotate-identity"),
  getSettings: () => ipcRenderer.invoke("swarmsec:get-settings"),
  updateSettings: (patch) => ipcRenderer.invoke("swarmsec:update-settings", patch),
  getDatabaseStatus: () => ipcRenderer.invoke("swarmsec:get-db-status"),
  listStoredMessages: () => ipcRenderer.invoke("swarmsec:list-messages"),
  wipeLocalData: (options) => ipcRenderer.invoke("swarmsec:wipe-data", options),

  startHost: (options) => ipcRenderer.invoke("swarmsec:start-host", options),
  rotateInvite: (options) => ipcRenderer.invoke("swarmsec:rotate-invite", options),
  revokeInvite: () => ipcRenderer.invoke("swarmsec:revoke-invite"),
  stopHost: () => ipcRenderer.invoke("swarmsec:stop-host"),
  joinSession: (params) => ipcRenderer.invoke("swarmsec:join-session", params),
  leaveSession: () => ipcRenderer.invoke("swarmsec:leave-session"),
  reconnectSession: () => ipcRenderer.invoke("swarmsec:reconnect-session"),

  sendSignaling: (message) => ipcRenderer.invoke("swarmsec:send-signaling", message),
  onSignalingMessage: (listener) => {
    const handler = (_evt: Electron.IpcRendererEvent, msg: SignalingMessage) => listener(msg);
    ipcRenderer.on("swarmsec:signaling", handler);
    return () => ipcRenderer.removeListener("swarmsec:signaling", handler);
  },
  onSessionState: (listener) => {
    const handler = (
      _evt: Electron.IpcRendererEvent,
      payload: { state: ConnectionState; detail?: string; role?: PeerRole }
    ) => listener(payload);
    ipcRenderer.on("swarmsec:session-state", handler);
    return () => ipcRenderer.removeListener("swarmsec:session-state", handler);
  },

  createSignedReport: (input) => ipcRenderer.invoke("swarmsec:create-report", input),
  createSignedSighting: (input) => ipcRenderer.invoke("swarmsec:create-sighting", input),
  createSignedOpinion: (input) => ipcRenderer.invoke("swarmsec:create-opinion", input),
  verifyAndStoreMessage: (message, transportMode) =>
    ipcRenderer.invoke("swarmsec:verify-and-store", { message, transportMode }),
  onStoreChanged: (listener) => {
    const handler = () => listener();
    ipcRenderer.on("swarmsec:store-changed", handler);
    return () => ipcRenderer.removeListener("swarmsec:store-changed", handler);
  },

  getRegistrarStatus: () => ipcRenderer.invoke("swarmsec:get-registrar-status"),
  registerWithRegistrar: (params) => ipcRenderer.invoke("swarmsec:register-with-registrar", params),
  refreshRegistrarStatus: () => ipcRenderer.invoke("swarmsec:refresh-registrar-status"),
  clearRegistrarCredential: () => ipcRenderer.invoke("swarmsec:clear-registrar-credential"),
};

contextBridge.exposeInMainWorld("swarmsec", api);
