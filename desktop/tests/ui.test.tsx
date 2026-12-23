// @vitest-environment jsdom
import { render, screen, fireEvent, waitFor } from "@testing-library/react";
import { describe, expect, it, vi, afterEach } from "vitest";
import App from "@renderer/App";
import { Header } from "@renderer/components/layout/Header";
import { PeerDetailDrawer } from "@renderer/components/PeerDetailDrawer";
import { PrivacySettingsView } from "@renderer/components/PrivacySettingsView";
import { RegistrarCard } from "@renderer/components/RegistrarCard";
import { StartJoinView } from "@renderer/components/StartJoinView";
import { ThreatIntelConsole } from "@renderer/components/ThreatIntelConsole";
import { formatInternetInviteToken, hexDigestToBase64Url } from "@shared/protocol";
import type { StoredThreatRecord } from "@shared/events";
import type { LocalRegistrarRecord } from "@shared/registrar";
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
          peerId: "peer-abcdef12345600000000000000000000",
          publicKeyB64: "A".repeat(44),
          role: "peer",
          joinedAt: new Date().toISOString(),
          lastSeenAt: new Date().toISOString(),
        }}
        localPeerId="peer-00000000000000000000000000000000"
        links={[
          {
            id: "direct:peer-00000000000000000000000000000000<->peer-abcdef12345600000000000000000000",
            sourcePeerId: "peer-00000000000000000000000000000000",
            targetPeerId: "peer-abcdef12345600000000000000000000",
            mode: "direct",
            establishedAt: new Date().toISOString(),
          },
        ]}
        storedMessages={[]}
        onClose={vi.fn()}
      />
    );

    expect(screen.getByText("peer-abcdef12345600000000000000000000")).toBeInTheDocument();
    expect(screen.getByText(/1 Direct/i)).toBeInTheDocument();
    expect(screen.getByText(/Ed25519 Verified/i)).toBeInTheDocument();
  });

  it("displays mandatory ADVISORY ONLY banner and validates indicator input in ThreatIntelConsole", () => {
    const onPublish = vi.fn().mockResolvedValue({ sentDirect: 0, sentRelayed: 0 });
    render(
      <ThreatIntelConsole
        storedMessages={[]}
        thresholds={DEFAULT_TRUST_THRESHOLDS}
        ownAddresses={[]}
        localPeerId="peer-00000000000000000000000000000000"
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

  it("warns about what must not be blocked, and copies one CEF event", async () => {
    const payload = {
      type: "indicator",
      id: "indicator--1",
      pattern: "[url:value = 'http://8.8.8.8/?a=1\\\\ cs1=x']",
      created: "2026-12-01T00:00:00Z",
      valid_until: "2099-01-01T00:00:00Z",
      indicator_types: ["phishing"],
      labels: ["severity:low"],
      description: "<b>Seen</b> in a mail",
      external_references: [{ source_name: "x", url: "https://feed.example/1" }],
    };
    const envelope = { message_id: "m", credential_id: "peer-1", timestamp: "2026-12-01T00:00:00Z" };
    const writeText = vi.fn().mockResolvedValue(undefined);
    Object.assign(navigator, { clipboard: { writeText } });
    render(
      <ThreatIntelConsole
        storedMessages={[
          { message: { envelope, payload, signature: "" }, counts: true, receivedAt: "2026-12-01T00:00:00Z", transportMode: "local" },
        ] as unknown as StoredThreatRecord[]}
        thresholds={DEFAULT_TRUST_THRESHOLDS}
        ownAddresses={["shop.acme.net"]}
        localPeerId={null}
        isConnected={false}
        onPublishReport={vi.fn()}
        onPublishSighting={vi.fn()}
        onPublishOpinion={vi.fn()}
      />
    );
    expect(screen.getByText("DO NOT BLOCK: Google Public DNS")).toBeInTheDocument();
    fireEvent.click(screen.getByRole("button", { name: /Why/ }));
    const reports = screen.getByRole("list", { name: "Reports" });
    expect(reports).toHaveTextContent(/phishing · severity:low.*<b>Seen<\/b> in a mail.*https:\/\/feed\.example\/1/);
    expect(reports.querySelector("a, b")).toBeNull();
    fireEvent.click(screen.getByRole("button", { name: /Copy CEF/ }));
    await waitFor(() => expect(writeText).toHaveBeenCalled());
    expect(writeText.mock.calls[0][0].split("|")[7]).toMatch(
      /^pattern=\[url:value \\= 'http:\/\/8\.8\.8\.8\/\?a\\=1\\\\\\\\ cs1\\=x'\] sources=/
    );

    expect(screen.queryByRole("status")).toBeNull();
    fireEvent.change(screen.getByLabelText(/Indicator Type/), { target: { value: "domain" } });
    fireEvent.change(screen.getByLabelText(/Indicator Value/), { target: { value: "www.shop.acme.net" } });
    expect(screen.getByRole("status")).toHaveTextContent(/one of your own addresses/);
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
        peerId: "peer-11112222333300000000000000000000",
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

  it("auto-detects pasted Internet invite tokens, displays target relay host for review, and submits Internet join", async () => {
    const onJoinSession = vi.fn().mockResolvedValue(undefined);
    const onOpenConsole = vi.fn();

    render(
      <StartJoinView
        connectionState="idle"
        connectionDetail="Not connected"
        sessionMode="real"
        hostInfo={null}
        defaultPort={9443}
        defaultInviteTtlMinutes={30}
        defaultTransport="lan"
        defaultRelayUrl=""
        onStartHost={vi.fn().mockResolvedValue(undefined)}
        onRotateInvite={vi.fn().mockResolvedValue(undefined)}
        onRevokeInvite={vi.fn().mockResolvedValue(undefined)}
        onStopHost={vi.fn().mockResolvedValue(undefined)}
        onJoinSession={onJoinSession}
        onReconnect={vi.fn().mockResolvedValue(undefined)}
        onStartSimulation={vi.fn()}
        onStopSimulation={vi.fn().mockResolvedValue(undefined)}
        onOpenConsole={onOpenConsole}
      />
    );

    const token = formatInternetInviteToken({
      secret: "SWARM-ABCD-EF23-GH45-JK67",
      roomId: "room-0123456789abcdef0123456789abcdef",
      hostKeyPinB64Url: hexDigestToBase64Url("1".repeat(64)),
      relayUrl: "wss://relay.swarmsec.example",
    });

    const inviteInput = screen.getByLabelText(/Pinned Invite Token/i);
    fireEvent.change(inviteInput, { target: { value: token } });

    // Auto-switched to Internet mode and rendered relay verification preview
    expect(screen.getByText(/Parsed Internet Invite/i)).toBeInTheDocument();
    expect(screen.getByText("wss://relay.swarmsec.example")).toBeInTheDocument();

    fireEvent.click(screen.getByRole("button", { name: /Authenticate & Join Internet Mesh/i }));
    await waitFor(() => {
      expect(onJoinSession).toHaveBeenCalledWith({
        transport: "internet",
        relayUrl: "wss://relay.swarmsec.example",
        inviteCode: token,
      });
    });
    expect(onOpenConsole).toHaveBeenCalled();
  });

  it("persists Internet relay URL and STUN toggle in PrivacySettingsView", async () => {
    const onUpdateSettings = vi.fn().mockResolvedValue(undefined);

    render(
      <PrivacySettingsView
        identity={null}
        settings={{
          defaultPort: 9443,
          inviteTtlMinutes: 30,
          retentionDays: 30,
          thresholds: DEFAULT_TRUST_THRESHOLDS,
          defaultTransport: "internet",
          internetRelayUrl: "",
          enableStun: true,
          iceServers: [{ urls: "stun:stun.cloudflare.com:3478" }],
          registrarUrl: "",
          requireRegistrarCredential: false,
          ownAddresses: [],
        }}
        dbStatus={null}
        onUpdateSettings={onUpdateSettings}
        onRotateIdentity={vi.fn().mockResolvedValue(undefined)}
        onWipeLocalData={vi.fn().mockResolvedValue(undefined)}
      />
    );

    const relayInput = screen.getByLabelText(/Default Internet Relay URL/i);
    fireEvent.change(relayInput, { target: { value: "wss://relay.swarmsec.example" } });
    fireEvent.click(screen.getByRole("checkbox")); // turn STUN OFF
    fireEvent.click(screen.getByRole("button", { name: /Save Internet & NAT Settings/i }));

    await waitFor(() => {
      expect(onUpdateSettings).toHaveBeenCalledWith({
        defaultTransport: "internet",
        internetRelayUrl: "wss://relay.swarmsec.example",
        enableStun: false,
        iceServers: [{ urls: "stun:stun.cloudflare.com:3478" }],
      });
    });
  });

  it("renders RegistrarCard registration flow, 2-of-3 verified status, and log position", async () => {
    const onRegister = vi.fn().mockResolvedValue(undefined);
    const sampleRecord: LocalRegistrarRecord = {
      registrarUrl: "http://127.0.0.1:8000",
      credential: {
        credential_id: "cred-99887766",
        pseudonym_public_key: "A".repeat(43) + "=",
        status: "active",
        issued_at: new Date().toISOString(),
        expires_at: new Date(Date.now() + 86_400_000).toISOString(),
        registrar_signatures: ["S".repeat(88), "T".repeat(88)],
      },
      logEntry: {
        index: 4,
        payload_canonical: "e30=",
        prev_hash: "0".repeat(64),
        entry_hash: "a".repeat(64),
      },
      registrarPubkeysRawB64: ["A".repeat(44), "B".repeat(44), "C".repeat(44)],
      resolvedStatus: "active",
      keyMatchesLocalIdentity: true,
      lastCheckedAt: new Date().toISOString(),
    };

    const { rerender } = render(
      <RegistrarCard
        registrarUrl=""
        requireRegistrarCredential={false}
        registrarRecord={null}
        onRegisterWithRegistrar={onRegister}
        onRefreshRegistrarStatus={vi.fn().mockResolvedValue(undefined)}
        onClearRegistrarCredential={vi.fn().mockResolvedValue(undefined)}
        onToggleRequireCredential={vi.fn().mockResolvedValue(undefined)}
      />
    );

    expect(screen.getByText("UNREGISTERED")).toBeInTheDocument();
    fireEvent.change(screen.getByLabelText(/Registrar Server URL/i), {
      target: { value: "http://127.0.0.1:8000" },
    });
    fireEvent.change(screen.getByLabelText(/Organization ID/i), {
      target: { value: "org-b" },
    });
    fireEvent.click(screen.getByRole("button", { name: /Register & Verify Pseudonym/i }));

    await waitFor(() => {
      expect(onRegister).toHaveBeenCalledWith({
        registrarUrl: "http://127.0.0.1:8000",
        orgId: "org-b",
      });
    });

    rerender(
      <RegistrarCard
        registrarUrl="http://127.0.0.1:8000"
        requireRegistrarCredential={true}
        registrarRecord={sampleRecord}
        onRegisterWithRegistrar={onRegister}
        onRefreshRegistrarStatus={vi.fn().mockResolvedValue(undefined)}
        onClearRegistrarCredential={vi.fn().mockResolvedValue(undefined)}
        onToggleRequireCredential={vi.fn().mockResolvedValue(undefined)}
      />
    );

    expect(screen.getByText("ORG VERIFIED (2-of-3)")).toBeInTheDocument();
    expect(screen.getByText(/Log entry #4/)).toBeInTheDocument();
    expect(screen.getByText("cred-99887766")).toBeInTheDocument();
  });

  it("displays clickable UNREGISTERED and ORG VERIFIED (2-of-3) status badges in Header", () => {
    const onOpenRegistrar = vi.fn();
    const { rerender } = render(
      <Header
        activeTab="start"
        onSelectTab={vi.fn()}
        connectionState="idle"
        sessionMode="real"
        topologyMode="none"
        peerCount={0}
        localPeerId="peer-00000000000000000000000000000000"
        registrarRecord={null}
        onOpenRegistrar={onOpenRegistrar}
      />
    );

    const unregisteredPill = screen.getByText("UNREGISTERED");
    fireEvent.click(unregisteredPill);
    expect(onOpenRegistrar).toHaveBeenCalledTimes(1);

    rerender(
      <Header
        activeTab="start"
        onSelectTab={vi.fn()}
        connectionState="idle"
        sessionMode="real"
        topologyMode="none"
        peerCount={0}
        localPeerId="peer-00000000000000000000000000000000"
        registrarRecord={{
          registrarUrl: "http://127.0.0.1:8000",
          credential: {
            credential_id: "cred-1",
            pseudonym_public_key: "A".repeat(43) + "=",
            status: "active",
            issued_at: new Date().toISOString(),
            expires_at: new Date(Date.now() + 86_400_000).toISOString(),
            registrar_signatures: ["S".repeat(88), "T".repeat(88)],
          },
          logEntry: {
            index: 0,
            payload_canonical: "e30=",
            prev_hash: "0".repeat(64),
            entry_hash: "a".repeat(64),
          },
          registrarPubkeysRawB64: ["A".repeat(44), "B".repeat(44), "C".repeat(44)],
          resolvedStatus: "active",
          keyMatchesLocalIdentity: true,
          lastCheckedAt: new Date().toISOString(),
        }}
        onOpenRegistrar={onOpenRegistrar}
      />
    );

    expect(screen.getByText("ORG VERIFIED (2-of-3)")).toBeInTheDocument();
  });
});
