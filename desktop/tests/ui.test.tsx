// @vitest-environment jsdom
import { render, screen, fireEvent, waitFor } from "@testing-library/react";
import { describe, expect, it, vi, afterEach } from "vitest";
import App from "@renderer/App";
import { PeerDetailDrawer } from "@renderer/components/PeerDetailDrawer";
import { StartJoinView } from "@renderer/components/StartJoinView";
import { ThreatIntelConsole } from "@renderer/components/ThreatIntelConsole";
import { DEFAULT_TRUST_THRESHOLDS } from "@shared/trust";

describe("SwarmSec Desktop UI components", () => {
  afterEach(() => {
    delete (window as { swarmsec?: unknown }).swarmsec;
  });

  it("renders Host/Join controls with host-inclusive peer caps and separated Offline Simulation mode", () => {
    const onStartHost = vi.fn().mockResolvedValue(undefined);
    const onJoinSession = vi.fn().mockResolvedValue(undefined);

    render(
      <StartJoinView
        connectionState="idle"
        connectionDetail="Not connected"
        sessionMode="real"
        hostInfo={null}
        defaultPort={9443}
        defaultInviteTtlMinutes={30}
        onStartHost={onStartHost}
        onRotateInvite={vi.fn().mockResolvedValue(undefined)}
        onRevokeInvite={vi.fn().mockResolvedValue(undefined)}
        onStopHost={vi.fn().mockResolvedValue(undefined)}
        onJoinSession={onJoinSession}
        onReconnect={vi.fn().mockResolvedValue(undefined)}
        onStartSimulation={vi.fn()}
        onStopSimulation={vi.fn().mockResolvedValue(undefined)}
        onOpenConsole={vi.fn()}
      />
    );

    expect(screen.getByText("Host a Network")).toBeInTheDocument();
    expect(screen.getByText("Join a Network")).toBeInTheDocument();
    expect(screen.getByText(/8 total participants including the host/i)).toBeInTheDocument();
    expect(screen.getByText(/Offline Simulation Mode/i)).toBeInTheDocument();

    fireEvent.click(screen.getByRole("button", { name: /Authenticate & Join LAN Mesh/i }));
    expect(screen.getByText(/Enter the host LAN address/i)).toBeInTheDocument();
    expect(onJoinSession).not.toHaveBeenCalled();
  });

  it("displays pseudonymous peer details without personal names or IP addresses", () => {
    render(
      <PeerDetailDrawer
        peer={{
          peerId: "peer-abcdef123456",
          publicKeyB64: "A".repeat(44),
          role: "peer",
          joinedAt: new Date().toISOString(),
          lastSeenAt: new Date().toISOString(),
        }}
        localPeerId="peer-000000000000"
        links={[
          {
            id: "direct:peer-000000000000<->peer-abcdef123456",
            sourcePeerId: "peer-000000000000",
            targetPeerId: "peer-abcdef123456",
            mode: "direct",
            establishedAt: new Date().toISOString(),
          },
        ]}
        storedMessages={[]}
        onClose={vi.fn()}
      />
    );

    expect(screen.getByText("peer-abcdef123456")).toBeInTheDocument();
    expect(screen.getByText(/1 Direct/i)).toBeInTheDocument();
    expect(screen.getByText(/Ed25519 Verified/i)).toBeInTheDocument();
  });

  it("displays mandatory ADVISORY ONLY banner and validates indicator input in ThreatIntelConsole", () => {
    const onPublish = vi.fn().mockResolvedValue({ sentDirect: 0, sentRelayed: 0 });
    render(
      <ThreatIntelConsole
        storedMessages={[]}
        thresholds={DEFAULT_TRUST_THRESHOLDS}
        localPeerId="peer-000000000000"
        isConnected={false}
        onPublishReport={onPublish}
        onPublishSighting={vi.fn().mockResolvedValue(undefined)}
        onPublishOpinion={vi.fn().mockResolvedValue(undefined)}
      />
    );

    expect(screen.getByText(/ADVISORY ONLY:/i)).toBeInTheDocument();
    const input = screen.getByLabelText(/Indicator Value/i);
    fireEvent.change(input, { target: { value: "not-an-ip" } });
    fireEvent.click(screen.getByRole("button", { name: /Sign & Broadcast Report/i }));
    expect(screen.getByText(/Invalid IPv4 address/i)).toBeInTheDocument();
    expect(onPublish).not.toHaveBeenCalled();
  });

  it("renders fail-closed Keystore Lock screen when safeStorage is unavailable", async () => {
    (window as { swarmsec?: unknown }).swarmsec = {
      getKeystoreStatus: vi.fn().mockResolvedValue({
        available: false,
        storageMode: null,
        error: "OS keychain unavailable on Linux headless",
      }),
    };

    render(<App />);
    await waitFor(() => {
      expect(screen.getByText(/Keystore Encryption Unavailable \(Fail-Closed\)/i)).toBeInTheDocument();
    });
    expect(screen.getByText(/--insecure-test-keystore/i)).toBeInTheDocument();
  });

  it("renders persistent UNPROTECTED TEST KEYSTORE warning banner when insecure opt-in is active", async () => {
    (window as { swarmsec?: unknown }).swarmsec = {
      getKeystoreStatus: vi.fn().mockResolvedValue({
        available: true,
        storageMode: "insecure-test-plaintext",
      }),
      getIdentity: vi.fn().mockResolvedValue({
        peerId: "peer-111122223333",
        publicKeyB64: "A".repeat(44),
        fingerprint: "AA:BB:CC:DD",
        createdAt: new Date().toISOString(),
        storageMode: "insecure-test-plaintext",
      }),
      getSettings: vi.fn().mockResolvedValue({
        defaultPort: 9443,
        inviteTtlMinutes: 30,
        retentionDays: 30,
        thresholds: DEFAULT_TRUST_THRESHOLDS,
      }),
      getDatabaseStatus: vi.fn().mockResolvedValue({
        dbPath: "/tmp/swarmsec.sqlite",
        schemaVersion: 2,
        reportCount: 0,
        sightingCount: 0,
        opinionCount: 0,
        recoveredFromCorruption: false,
      }),
      listStoredMessages: vi.fn().mockResolvedValue([]),
      onSignalingMessage: vi.fn().mockReturnValue(() => {}),
      onSessionState: vi.fn().mockReturnValue(() => {}),
    };

    render(<App />);
    await waitFor(() => {
      expect(screen.getByText(/UNPROTECTED TEST KEYSTORE/i)).toBeInTheDocument();
    });
    expect(screen.getByText(/LAN WSS TLS 1\.3/i)).toBeInTheDocument();
  });
});
