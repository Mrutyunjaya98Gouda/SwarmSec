import { shortPeerId } from "@shared/identity";
import { DEFAULT_APP_SETTINGS } from "@shared/settings";
import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import { AlertTriangle, KeyRound, ShieldOff } from "lucide-react";
import type {
  AppSettings,
  ConnectionTransport,
  DatabaseStatus,
  HostSessionInfo,
  JoinSessionParams,
  StartHostParams,
  StoredThreatRecord,
  TransportAdapter,
} from "@shared/events";
import type { KeystoreStatus, LocalIdentitySummary } from "@shared/identity";
import type { LocalRegistrarRecord } from "@shared/registrar";
import type {
  CreateOpinionInput,
  CreateReportInput,
  CreateSightingInput,
} from "@shared/reports";
import { Header, type ActiveTab } from "./components/layout/Header";
import { NetworkConsole } from "./components/NetworkConsole";
import { PrivacySettingsView } from "./components/PrivacySettingsView";
import { StartJoinView } from "./components/StartJoinView";
import { ThreatIntelConsole } from "./components/ThreatIntelConsole";
import { Card } from "./components/ui/primitives";
import {
  applyTransportEvent,
  computeTopologyMode,
  INITIAL_MESH_STATE,
  type MeshState,
} from "./lib/meshState";
import { OfflineSimulationAdapter } from "./lib/simulationAdapter";
import { HybridLanTransportAdapter } from "./lib/transportAdapter";

export default function App() {
  const [activeTab, setActiveTab] = useState<ActiveTab>("start");
  const [keystoreStatus, setKeystoreStatus] = useState<KeystoreStatus | null>(null);
  const [identity, setIdentity] = useState<LocalIdentitySummary | null>(null);
  const [settings, setSettings] = useState<AppSettings>(DEFAULT_APP_SETTINGS);
  const [dbStatus, setDbStatus] = useState<DatabaseStatus | null>(null);
  const [registrarRecord, setRegistrarRecord] = useState<LocalRegistrarRecord | null>(null);
  const [hostInfo, setHostInfo] = useState<HostSessionInfo | null>(null);
  const [storedMessages, setStoredMessages] = useState<StoredThreatRecord[]>([]);
  const [meshState, setMeshState] = useState<MeshState>(INITIAL_MESH_STATE);
  const [bannerToast, setBannerToast] = useState<string | null>(null);

  const adapterRef = useRef<TransportAdapter | null>(null);
  const toastTimerRef = useRef<ReturnType<typeof setTimeout> | null>(null);
  const settingsRef = useRef<AppSettings>(DEFAULT_APP_SETTINGS);
  const activeTransportRef = useRef<ConnectionTransport>("lan");

  const getActiveIceServers = useCallback((): RTCIceServer[] => {
    if (activeTransportRef.current !== "internet") return [];
    const cfg = settingsRef.current;
    if (!cfg.enableStun) return [];
    return cfg.iceServers.map((s) => ({
      urls: s.urls,
      ...(s.username ? { username: s.username } : {}),
      ...(s.credential ? { credential: s.credential } : {}),
    }));
  }, []);

  const showToast = useCallback((text: string) => {
    setBannerToast(text);
    if (toastTimerRef.current) clearTimeout(toastTimerRef.current);
    toastTimerRef.current = setTimeout(() => setBannerToast(null), 4000);
  }, []);

  const refreshStore = useCallback(async () => {
    const bridge = window.swarmsec;
    if (!bridge) return;
    const [msgs, status] = await Promise.all([
      bridge.listStoredMessages(),
      bridge.getDatabaseStatus(),
    ]);
    setStoredMessages(msgs);
    setDbStatus(status);
  }, []);

  // Messages from the history of a peer arrive by the hundred.
  const refreshTimerRef = useRef<ReturnType<typeof setTimeout> | null>(null);
  const refreshStoreSoon = useCallback(() => {
    refreshTimerRef.current ??= setTimeout(() => {
      refreshTimerRef.current = null;
      void refreshStore();
    }, 150);
  }, [refreshStore]);

  useEffect(() => window.swarmsec?.onStoreChanged?.(refreshStoreSoon), [refreshStoreSoon]);

  const attachAdapter = useCallback(
    (adapter: TransportAdapter, localPeerId: string) => {
      void adapterRef.current?.disconnect();
      adapterRef.current = adapter;

      setMeshState((prev) => ({
        ...INITIAL_MESH_STATE,
        sessionMode: adapter.mode,
        localPeerId,
        events: prev.events,
      }));

      adapter.onEvent((evt) => {
        setMeshState((prev) => applyTransportEvent(prev, evt));

        if (evt.type === "peer_connected" && evt.peer.peerId !== localPeerId) {
          showToast(`Peer joined: ${shortPeerId(evt.peer.peerId)}`);
        } else if (evt.type === "peer_disconnected") {
          showToast(`Peer departed: ${shortPeerId(evt.peerId)} (${evt.reason})`);
        } else if (evt.type === "threat_message_received") {
          const bridge = window.swarmsec;
          if (bridge) {
            void bridge.verifyAndStoreMessage(evt.message, evt.mode).then(refreshStoreSoon);
          }
        }
      });
    },
    [refreshStoreSoon, showToast]
  );

  // Initial load from Electron Preload Bridge
  useEffect(() => {
    const bridge = window.swarmsec;
    if (!bridge) return;

    let cancelled = false;
    void (async () => {
      const ks = await bridge.getKeystoreStatus();
      if (cancelled) return;
      setKeystoreStatus(ks);
      if (!ks.available) {
        return;
      }

      const [id, cfg, status, msgs, regStatus] = await Promise.all([
        bridge.getIdentity(),
        bridge.getSettings(),
        bridge.getDatabaseStatus(),
        bridge.listStoredMessages(),
        bridge.getRegistrarStatus?.() ?? Promise.resolve(null),
      ]);
      if (cancelled) return;
      setIdentity(id);
      const mergedCfg: AppSettings = {
        ...DEFAULT_APP_SETTINGS,
        ...cfg,
        thresholds: { ...DEFAULT_APP_SETTINGS.thresholds, ...cfg.thresholds },
        iceServers: Array.isArray(cfg.iceServers) ? cfg.iceServers : DEFAULT_APP_SETTINGS.iceServers,
      };
      settingsRef.current = mergedCfg;
      setSettings(mergedCfg);
      setDbStatus(status);
      setStoredMessages(msgs);
      setRegistrarRecord(regStatus);

      const realAdapter = new HybridLanTransportAdapter(bridge, id.peerId, {
        getIceServers: getActiveIceServers,
      });
      attachAdapter(realAdapter, id.peerId);
    })();

    return () => {
      cancelled = true;
      void adapterRef.current?.disconnect();
    };
  }, [attachAdapter, getActiveIceServers]);

  const ensureRealAdapter = useCallback(() => {
    const bridge = window.swarmsec;
    if (!bridge || !identity) return;
    if (!adapterRef.current || adapterRef.current.mode !== "real") {
      const realAdapter = new HybridLanTransportAdapter(bridge, identity.peerId, {
        getIceServers: getActiveIceServers,
      });
      attachAdapter(realAdapter, identity.peerId);
    }
  }, [attachAdapter, getActiveIceServers, identity]);

  const handleStartHost = async (params: StartHostParams) => {
    const bridge = window.swarmsec;
    if (!bridge) throw new Error("Electron preload bridge unavailable.");
    const chosenTransport: ConnectionTransport = params.transport ?? "lan";
    activeTransportRef.current = chosenTransport;
    ensureRealAdapter();
    const info = await bridge.startHost({ ...params, transport: chosenTransport });
    setHostInfo(info);
    showToast(
      info.transport === "internet"
        ? `Host-Blind E2EE Internet Host active via ${info.relayUrl ?? "relay"}`
        : `Encrypted WSS LAN Host started on port ${info.port}`
    );
  };

  const handleRotateInvite = async (inviteTtlMinutes: number) => {
    const bridge = window.swarmsec;
    if (!bridge) return;
    const updated = await bridge.rotateInvite({ inviteTtlMinutes });
    setHostInfo((prev) => (prev ? { ...prev, ...updated } : prev));
    showToast("Session invite rotated (active peers remain connected).");
  };

  const handleRevokeInvite = async () => {
    const bridge = window.swarmsec;
    if (!bridge) return;
    await bridge.revokeInvite();
    showToast("Session invite revoked — new joins blocked.");
  };

  const handleStopHost = async () => {
    const bridge = window.swarmsec;
    if (!bridge) return;
    await bridge.stopHost();
    setHostInfo(null);
    showToast("Host session stopped.");
  };

  const handleJoinSession = async (params: JoinSessionParams) => {
    const bridge = window.swarmsec;
    if (!bridge) throw new Error("Electron preload bridge unavailable.");
    const chosenTransport: ConnectionTransport = params.transport ?? "lan";
    activeTransportRef.current = chosenTransport;
    ensureRealAdapter();
    setHostInfo(null);
    await bridge.joinSession({ ...params, transport: chosenTransport });
    showToast(
      chosenTransport === "internet"
        ? "Authenticated via Host-Blind E2EE relay & joined network."
        : "Authenticated via pinned TLS 1.3 & joined LAN mesh."
    );
  };

  const handleLeaveSession = async () => {
    const bridge = window.swarmsec;
    if (!bridge) return;
    await bridge.leaveSession();
    showToast("Left LAN session.");
  };

  const handleReconnect = async () => {
    const bridge = window.swarmsec;
    if (!bridge) return;
    ensureRealAdapter();
    await bridge.reconnectSession();
    showToast("Reconnected to encrypted LAN session.");
  };

  const handleStartSimulation = () => {
    const peerId = identity?.peerId ?? "peer-00000000000000000000000000000000";
    const pubKey = identity?.publicKeyB64 ?? "SIMULATION_LOCAL_KEY_PLACEHOLDER_000000000000";
    const sim = new OfflineSimulationAdapter(peerId, pubKey);
    attachAdapter(sim, peerId);
    sim.start();
    showToast("Offline Simulation Mode active — synthetic peers only.");
  };

  const handleStopSimulation = async () => {
    await adapterRef.current?.disconnect();
    ensureRealAdapter();
    setMeshState((prev) => ({
      ...INITIAL_MESH_STATE,
      sessionMode: "real",
      localPeerId: identity?.peerId ?? null,
      events: prev.events,
    }));
  };

  const handlePublishReport = async (input: CreateReportInput) => {
    const bridge = window.swarmsec;
    if (!bridge) throw new Error("Electron preload bridge unavailable.");
    const signed = await bridge.createSignedReport(input);
    await refreshStore();
    const delivery = (await adapterRef.current?.sendThreatMessage(signed)) ?? {
      sentDirect: 0,
      sentRelayed: 0,
    };
    showToast(`Signed & published STIX 2.1 Indicator (${input.indicatorType.toUpperCase()}).`);
    return delivery;
  };

  const handlePublishSighting = async (input: CreateSightingInput) => {
    const bridge = window.swarmsec;
    if (!bridge) return;
    const signed = await bridge.createSignedSighting(input);
    await refreshStore();
    await adapterRef.current?.sendThreatMessage(signed);
    showToast("Signed & broadcast STIX 2.1 Sighting corroboration.");
  };

  const handlePublishOpinion = async (input: CreateOpinionInput) => {
    const bridge = window.swarmsec;
    if (!bridge) return;
    const signed = await bridge.createSignedOpinion(input);
    await refreshStore();
    await adapterRef.current?.sendThreatMessage(signed);
    showToast(`Signed & sent STIX 2.1 Opinion ("${input.verdict}").`);
  };

  const handleUpdateSettings = async (patch: Partial<AppSettings>) => {
    const bridge = window.swarmsec;
    if (!bridge) return;
    const next = await bridge.updateSettings(patch);
    settingsRef.current = next;
    setSettings(next);
  };

  const handleRotateIdentity = async () => {
    const bridge = window.swarmsec;
    if (!bridge) return;
    const nextId = await bridge.rotateIdentity();
    setIdentity(nextId);
    if (bridge.getRegistrarStatus) {
      setRegistrarRecord(await bridge.getRegistrarStatus());
    }
  };

  const handleRegisterWithRegistrar = async (params: {
    registrarUrl: string;
    orgId: string;
    enrolmentSecret?: string;
    expectedFingerprints?: string[];
  }) => {
    const bridge = window.swarmsec;
    if (!bridge) return;
    const rec = await bridge.registerWithRegistrar(params);
    setRegistrarRecord(rec);
    const updatedCfg = await bridge.getSettings();
    settingsRef.current = updatedCfg;
    setSettings(updatedCfg);
    showToast("Registered. Your credential is in the registrar's log.");
  };

  const handleRefreshRegistrarStatus = async () => {
    const bridge = window.swarmsec;
    if (!bridge) return;
    const rec = await bridge.refreshRegistrarStatus();
    setRegistrarRecord(rec);
  };

  const handleClearRegistrarCredential = async () => {
    const bridge = window.swarmsec;
    if (!bridge) return;
    await bridge.clearRegistrarCredential();
    setRegistrarRecord(null);
  };

  const handleWipeLocalData = async (rotateKeys: boolean) => {
    const bridge = window.swarmsec;
    if (!bridge) return;
    const status = await bridge.wipeLocalData({ rotateKeys });
    setHostInfo(null);
    setRegistrarRecord(null);
    setDbStatus(status);
    setStoredMessages([]);
    if (rotateKeys) {
      const nextId = await bridge.getIdentity();
      setIdentity(nextId);
    }
    setMeshState({
      ...INITIAL_MESH_STATE,
      localPeerId: identity?.peerId ?? null,
    });
  };

  const peerList = useMemo(() => Object.values(meshState.peers), [meshState.peers]);
  const linkList = useMemo(() => Object.values(meshState.links), [meshState.links]);
  const topologyMode = useMemo(() => computeTopologyMode(meshState.links), [meshState.links]);

  if (keystoreStatus && !keystoreStatus.available) {
    return (
      <div className="flex min-h-screen items-center justify-center bg-background p-6 text-foreground">
        <Card className="max-w-xl space-y-4 border-destructive/50 bg-destructive/5 p-6">
          <div className="flex items-center gap-3">
            <div className="rounded-lg border border-destructive/40 bg-destructive/15 p-2.5">
              <ShieldOff className="h-6 w-6 text-destructive" />
            </div>
            <div>
              <h1 className="font-mono text-lg font-bold text-destructive">
                Keystore Encryption Unavailable (Fail-Closed)
              </h1>
              <p className="font-mono text-xs text-muted-foreground">
                SwarmSec refused to store an unencrypted Ed25519 private key on disk.
              </p>
            </div>
          </div>

          <p className="font-mono text-xs leading-relaxed text-foreground/90">
            {keystoreStatus.error}
          </p>

          <div className="space-y-2 rounded-md border border-border/70 bg-background/80 p-3.5 font-mono text-xs">
            <div className="flex items-center gap-1.5 font-semibold text-foreground">
              <KeyRound className="h-3.5 w-3.5 text-primary-light" />
              How to proceed
            </div>
            <ul className="list-disc space-y-1.5 pl-4 text-muted-foreground">
              <li>
                <strong className="text-foreground">Recommended:</strong> Unlock or install your
                OS keychain provider (Linux GNOME Keyring / KWallet, macOS Keychain, or Windows
                DPAPI) and restart SwarmSec.
              </li>
              <li>
                <strong className="text-warning">Non-sensitive LAN testing only:</strong> Restart
                with <code className="text-foreground">swarmsec --insecure-test-keystore</code> to
                opt in explicitly to unencrypted test key storage.
              </li>
            </ul>
          </div>
        </Card>
      </div>
    );
  }

  return (
    <div className="min-h-screen bg-background text-foreground">
      <Header
        activeTab={activeTab}
        onSelectTab={setActiveTab}
        connectionState={meshState.connectionState}
        sessionMode={meshState.sessionMode}
        topologyMode={topologyMode}
        peerCount={peerList.length}
        localPeerId={identity?.peerId ?? null}
        registrarRecord={registrarRecord}
        onOpenRegistrar={() => setActiveTab("privacy")}
      />

      {identity?.storageMode === "insecure-test-plaintext" && (
        <div
          role="alert"
          className="border-b border-destructive/50 bg-destructive/15 px-5 py-2 font-mono text-xs text-destructive"
        >
          <div className="mx-auto flex max-w-[1440px] items-center gap-2">
            <AlertTriangle className="h-4 w-4 shrink-0" />
            <span>
              <strong>UNPROTECTED TEST KEYSTORE (--insecure-test-keystore):</strong> Ed25519
              private key is stored on disk without OS keychain encryption. Use non-sensitive test
              data only.
            </span>
          </div>
        </div>
      )}

      {bannerToast && (
        <div
          role="status"
          aria-live="polite"
          className="fixed bottom-5 right-5 z-50 rounded-lg border border-primary/50 bg-card/95 px-4 py-2.5 font-mono text-xs text-foreground shadow-xl backdrop-blur-md"
        >
          {bannerToast}
        </div>
      )}

      <main>
        {activeTab === "start" && (
          <StartJoinView
            connectionState={meshState.connectionState}
            connectionDetail={meshState.connectionDetail}
            sessionMode={meshState.sessionMode}
            hostInfo={hostInfo}
            defaultPort={settings.defaultPort}
            defaultInviteTtlMinutes={settings.inviteTtlMinutes}
            defaultTransport={settings.defaultTransport}
            defaultRelayUrl={settings.internetRelayUrl}
            registrarRecord={registrarRecord}
            requireRegistrarCredential={settings.requireRegistrarCredential}
            onStartHost={handleStartHost}
            onRotateInvite={handleRotateInvite}
            onRevokeInvite={handleRevokeInvite}
            onStopHost={handleStopHost}
            onJoinSession={handleJoinSession}
            onReconnect={handleReconnect}
            onStartSimulation={handleStartSimulation}
            onStopSimulation={handleStopSimulation}
            onOpenConsole={() => setActiveTab("console")}
            onOpenSettings={() => setActiveTab("privacy")}
          />
        )}

        {activeTab === "console" && (
          <NetworkConsole
            sessionMode={meshState.sessionMode}
            connectionState={meshState.connectionState}
            connectionDetail={meshState.connectionDetail}
            topologyMode={topologyMode}
            hostInfo={hostInfo}
            localPeerId={identity?.peerId ?? null}
            peers={peerList}
            links={linkList}
            recentlyJoined={meshState.recentlyJoined}
            events={meshState.events}
            storedMessages={storedMessages}
            onLeaveSession={handleLeaveSession}
            onStopHost={handleStopHost}
            onReconnect={handleReconnect}
            onStopSimulation={handleStopSimulation}
          />
        )}

        {activeTab === "intel" && (
          <ThreatIntelConsole
            storedMessages={storedMessages}
            thresholds={settings.thresholds}
            ownAddresses={settings.ownAddresses}
            localPeerId={identity?.peerId ?? null}
            isConnected={
              meshState.connectionState === "hosting" || meshState.connectionState === "connected"
            }
            onPublishReport={handlePublishReport}
            onPublishSighting={handlePublishSighting}
            onPublishOpinion={handlePublishOpinion}
          />
        )}

        {activeTab === "privacy" && (
          <PrivacySettingsView
            identity={identity}
            settings={settings}
            dbStatus={dbStatus}
            registrarRecord={registrarRecord}
            onUpdateSettings={handleUpdateSettings}
            onRotateIdentity={handleRotateIdentity}
            onWipeLocalData={handleWipeLocalData}
            onRegisterWithRegistrar={handleRegisterWithRegistrar}
            onRefreshRegistrarStatus={handleRefreshRegistrarStatus}
            onClearRegistrarCredential={handleClearRegistrarCredential}
          />
        )}
      </main>
    </div>
  );
}
