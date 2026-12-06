# SwarmSec Jury Demonstration Runbook

This guide outlines the exact step-by-step process to execute the SwarmSec live demonstration for your Sprint 7 jury evaluation.

## 1. Environment Preparation (Before the Jury Arrives)

1. **Open a terminal** and navigate to the project root.
2. **Start the Master Orchestrator:**
   ```bash
   ./run_everything.sh
   ```
   *(Leave this terminal visible to the side so the jury can observe real-time mTLS gossip and verification logs.)*

## 2. Launching the Dashboard

1. Open Chrome or Firefox and navigate to **http://localhost:5173**.
   *(Vite proxies `/api`, `/docs`, and `/openapi.json` to `https://localhost:8001` with local TLS handled automatically — no manual browser cert warning is required for the dashboard itself.)*
2. Log in with an allowlisted organization ID such as **`org-a`**.
3. Point out the **🟢 LIVE** WebSocket status and **🟢 Gossip Active** indicator.

## 3. Running the Automated Live Simulation

Open a **new terminal window** and run:

```bash
source .venv/bin/activate
python scripts/run_demo.py
```

### Scenario 1: Legitimate Threat & Independent Corroboration
**What happens:**
`org-a` publishes a high-entropy STIX 2.1 SHA-256 indicator (`[file:hashes.'SHA-256' = '4b22...']`), which initially displays as `UNCONFIRMED — single source, awaiting corroboration`. Moments later, `org-b` and `org-c` independently corroborate it across peer nodes.

**What to tell the jury:**
> *"Watch the dashboard. Org A submitted a signed STIX 2.1 indicator — immediately verified via Ed25519 and 2-of-3 registrar signatures. It starts as `UNCONFIRMED`, never buried as distrusted. As Org B and Org C corroborate it independently, the deterministic local corroboration score rises cleanly."*

### Scenario 2: Dense-Cluster Attack (Credentialed Collusion Resistance)
**What happens:**
Four vetted pseudonyms (`colluder-1` through `colluder-4`) publish indicators (`[ipv4-addr:value = '198.51.100.7']` and peers) and densely cross-endorse each other in a tight clique.

**What to tell the jury:**
> *"These four pseudonyms passed registration, so nothing prevents them from posting. Watch the red **`FEEDBACK DOWNWEIGHTED`** badge trigger automatically. Because every endorser's feedback graph forms a tightly clustered mutual clique, SwarmSec's correlated-evidence down-weighting drops their feedback weight to `0.0` — neutralizing the coordinated boost locally without any blockchain or central arbitration."*

### Topology Visualization Climax
Click **"View P2P Topology"** (or the **Peer Network** tab):
- Show the live D3 force-directed / radial / clustered graph.
- Highlight the dashed crimson edges on the colluding cluster vs. clean green corroboration paths.
- Click any indicator or peer node to open the inspection slide-over panel and click **Focus Node**.

## 4. Architectural Q&A Reminders
- **Why no blockchain?** Global consensus adds latency and capital-based Sybil failure modes. Local, fixed-parameter corroboration scoring is instant, auditable, and autonomous.
- **How are identities vetted without blind signatures?** A single central registrar verifies orgs against an allowlist and issues 2-of-3 Ed25519 credentials recorded in an RFC 8785 hash-chained Merkle transparency log; peers verify everything locally.
- **What about patient/staggered adversaries?** Be honest: reference the Sprint 6 evaluation results (`python -m swarmsec.evaluation.report` — SwarmSec **33% FAR** vs. Quorum **67%** and PlainReputation **67%**) and explain the documented staggered multi-reporter limitation in `NOTES.md`.
- **Advisory only:** SwarmSec outputs ranked, annotated intelligence for human analysts or SOAR triage — it never auto-blocks firewalls or EDRs.
