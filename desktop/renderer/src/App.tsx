import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import type {
  AppSettings,
  DatabaseStatus,
  HostSessionInfo,
  StoredThreatRecord,
  TransportAdapter,
} from "@shared/events";
import type { LocalIdentitySummary } from "@shared/identity";
import type { CreateOpinionInput, CreateReportInput } from "@shared/reports";
import { DEFAULT_TRUST_THRESHOLDS } from "@shared/trust";
import { Header, type ActiveTab } from "./components/layout/Header";
import { NetworkConsole } from "./components/NetworkConsole";
import { PrivacySettingsView } from "./components/PrivacySettingsView";
import { StartJoinView } from "./components/StartJoinView";
import { ThreatIntelConsole } from "./components/ThreatIntelConsole";
import {
  applyTransportEvent,
  computeTopologyMode,
  INITIAL_MESH_STATE,
  type MeshState,
} from "./lib/meshState";
import { OfflineSimulationAdapter } from "./lib/simulationAdapter";
import { HybridLanTransportAdapter } from "./lib/transportAdapter";

const FALLBACK_SETTINGS: AppSettings = {
  defaultPort: 9443,
  inviteTtlMinutes: 30,
  retentionDays: 30,
  thresholds: { ...DEFAULT_TRUST_THRESHOLDS },
};

export default function App() {
  const [activeTab, setActiveTab] = useState<ActiveTab>("start");
  const [identity, setIdentity] = useState<LocalIdentitySummary | null>(null);
  const [settings, setSettings] = useState<AppSettings>(FALLBACK_SETTINGS);
  const [dbStatus, setDbStatus] = useState<DatabaseStatus | null>(null);
  const [hostInfo, setHostInfo] = useState<HostSessionInfo | null>(null);
  const [storedMessages, setStoredMessages] = useState<StoredThreatRecord[]>([]);
  const [meshState, setMeshState] = useState<MeshState>(INITIAL_MESH_STATE);
  const [bannerToast, setBannerToast] = useState<string | null>(null);

  const adapterRef = useRef<TransportAdapter | null>(null);
  const toastTimerRef = useRef<ReturnType<typeof setTimeout> | null>(null);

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
          showToast(`Peer joined: ${evt.peer.peerId}`);
        } else if (evt.type === "peer_disconnected") {
          showToast(`Peer departed: ${evt.peerId} (${evt.reason})`);
        } else if (evt.type === "threat_message_received") {
          const bridge = window.swarmsec;
          if (bridge) {
            void bridge.verifyAndStoreMessage(evt.message, evt.mode).then(() => {
              void refreshStore();
            });
          }
        }
      });
    },
    [refreshStore, showToast]
  );

  // Initial load from Electron Preload Bridge
  useEffect(() => {
    const bridge = window.swarmsec;
    if (!bridge) return;

    let cancelled = false;
    void (async () => {
      const [id, cfg, status, msgs] = await Promise.all([
        bridge.getIdentity(),
        bridge.getSettings(),
        bridge.getDatabaseStatus(),
        bridge.listStoredMessages(),
      ]);
      if (cancelled) return;
      setIdentity(id);
      setSettings(cfg);
      setDbStatus(status);
      setStoredMessages(msgs);

      const realAdapter = new HybridLanTransportAdapter(bridge, id.peerId);
      attachAdapter(realAdapter, id.peerId);
    })();

    return () => {
      cancelled = true;
      void adapterRef.current?.disconnect();
    };
  }, [attachAdapter]);

  const ensureRealAdapter = useCallback(() => {
    const bridge = window.swarmsec;
    if (!bridge || !identity) return;
    if (!adapterRef.current || adapterRef.current.mode !== "real") {
      const realAdapter = new HybridLanTransportAdapter(bridge, identity.peerId);
      attachAdapter(realAdapter, identity.peerId);
    }
  }, [attachAdapter, identity]);

  const handleStartHost = async (port: number, inviteTtlMinutes: number) => {
    const bridge = window.swarmsec;
    if (!bridge) throw new Error("Electron preload bridge unavailable.");
    ensureRealAdapter();
    const info = await bridge.startHost({ port, inviteTtlMinutes });
    setHostInfo(info);
    showToast(`LAN Host started on port ${info.port}`);
  };

  const handleRotateInvite = async (inviteTtlMinutes: number) => {
    const bridge = window.swarmsec;
    if (!bridge) return;
    const updated = await bridge.rotateInvite({ inviteTtlMinutes });
    setHostInfo((prev) => (prev ? { ...prev, ...updated } : prev));
    showToast("Session invite rotated.");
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

  const handleJoinSession = async (hostAddress: string, inviteCode: string) => {
    const bridge = window.swarmsec;
    if (!bridge) throw new Error("Electron preload bridge unavailable.");
    ensureRealAdapter();
    setHostInfo(null);
    await bridge.joinSession({ hostAddress, inviteCode });
    showToast("Authenticated & connected to LAN session.");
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
    showToast("Reconnected to LAN session.");
  };

  const handleStartSimulation = () => {
    const peerId = identity?.peerId ?? "peer-000000000000";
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
    showToast(`Signed & published ${input.indicatorType.toUpperCase()} indicator.`);
    return delivery;
  };

  const handlePublishOpinion = async (input: CreateOpinionInput) => {
    const bridge = window.swarmsec;
    if (!bridge) return;
    const signed = await bridge.createSignedOpinion(input);
    await refreshStore();
    await adapterRef.current?.sendThreatMessage(signed);
    showToast(`Signed & sent "${input.verdict}" corroboration opinion.`);
  };

  const handleUpdateSettings = async (patch: Partial<AppSettings>) => {
    const bridge = window.swarmsec;
    if (!bridge) return;
    const next = await bridge.updateSettings(patch);
    setSettings(next);
  };

  const handleRotateIdentity = async () => {
    const bridge = window.swarmsec;
    if (!bridge) return;
    const nextId = await bridge.rotateIdentity();
    setIdentity(nextId);
  };

  const handleWipeLocalData = async (rotateKeys: boolean) => {
    const bridge = window.swarmsec;
    if (!bridge) return;
    const status = await bridge.wipeLocalData({ rotateKeys });
    setHostInfo(null);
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
      />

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
            onStartHost={handleStartHost}
            onRotateInvite={handleRotateInvite}
            onRevokeInvite={handleRevokeInvite}
            onStopHost={handleStopHost}
            onJoinSession={handleJoinSession}
            onReconnect={handleReconnect}
            onStartSimulation={handleStartSimulation}
            onStopSimulation={handleStopSimulation}
            onOpenConsole={() => setActiveTab("console")}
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
            localPeerId={identity?.peerId ?? null}
            isConnected={
              meshState.connectionState === "hosting" || meshState.connectionState === "connected"
            }
            onPublishReport={handlePublishReport}
            onPublishOpinion={handlePublishOpinion}
          />
        )}

        {activeTab === "privacy" && (
          <PrivacySettingsView
            identity={identity}
            settings={settings}
            dbStatus={dbStatus}
            onUpdateSettings={handleUpdateSettings}
            onRotateIdentity={handleRotateIdentity}
            onWipeLocalData={handleWipeLocalData}
          />
        )}
      </main>
    </div>
  );
}
