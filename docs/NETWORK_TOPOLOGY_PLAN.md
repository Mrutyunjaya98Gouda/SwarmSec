# SwarmSec P2P Network Topology & CTI Endorsement Graph Plan

## 1. Overview & Objective
Implement an interactive, high-performance D3-powered **P2P Network Topology & Threat Endorsement Graph** for SwarmSec. This visualization replaces the static peer card grid with an organic, force-directed graph illustrating cryptographic peer organizations, gossiped STIX 2.1 threat indicators, endorsement flows, and correlated-evidence downweighting clusters.

---

## 2. P2P CTI Graph Domain Model

```mermaid
graph TD
    subgraph SwarmSec Topology
        LocalNode["Local Node (auth.org_id)"]
        Peer1["Peer Org: Corp Alpha (Score: 92)"]
        Peer2["Peer Org: Beta Sec (Score: 84)"]
        Collusive1["Suspect Peer 1"]
        Collusive2["Suspect Peer 2"]
        
        Ind1["Indicator: 198.51.100.23 (Score: 3.8 - Verified)"]
        Ind2["Indicator: malicious.xyz (Score: 0.4 - Downweighted)"]

        LocalNode --- Peer1
        LocalNode --- Peer2
        Peer1 -->|Gossip Sighting| Ind1
        Peer2 -->|Gossip Sighting| Ind1
        Peer1 <-->|Cross-Endorsement| Peer2

        Collusive1 -->|Correlated Sighting| Ind2
        Collusive2 -->|Correlated Sighting| Ind2
        Collusive1 <==>|Mutual Clustering Downweighted| Collusive2
    end
```

### Node Schema (`TopologyNode`)
- **`local-node`**: The current observing organization (`auth.org_id`). Highlighted with a bright cyan glow (`#3b82f6` / `#06b6d4`), central gravity anchor, size 36px.
- **`peer`**: Cryptographically verified peer organizations participating in gossip. Sized 22px. Colored by peer reputation score (`#22c55e` $\ge 80$, `#3b82f6` 50–79, `#ef4444` $\le 20$).
- **`indicator`**: Gossiped STIX 2.1 threat pattern. Sized proportionally to `local_corroboration_score` (16px to 32px).
  - High Corroboration ($\ge 3.0$): Emerald Green (`#22c55e`), verified shield badge.
  - Medium Corroboration ($1.0 - 2.9$): Amber/Warning (`#f59e0b`).
  - Unconfirmed ($< 1.0$): Muted Slate (`#64748b`).
  - Downweighted / Correlated Cluster: Red (`#dc2626`), hazard pulse.

### Link Schema (`TopologyLink`)
- **`sighting`**: Connects a reporting Peer Org $\rightarrow$ Threat Indicator. Line width scales with report volume.
- **`endorsement`**: Bidirectional link between Peer Orgs that cross-endorse each other's reports.
- **`correlated-downweighted`**: Dashed crimson link representing detected mutual clustering or downweighted evidence.
- **`particle-flow`**: Dynamic animated particle pulses along links representing live gossip messages in transit.

---

## 3. Visual & Interactive Capabilities

### A. Three Layout Modes
1. **Force-Directed Physics**: Dynamic D3 physics simulation with many-body charge repulsion, link tension, and collision avoidance.
2. **Concentric Radial Orbit**:
   - Inner core: Local Node.
   - Middle ring: Cryptographically verified Peer Organizations.
   - Outer perimeter: Gossiped STIX Indicators distributed by category/severity.
3. **Clustered / Community**: Functional clustering grouping nodes into Verified Threats, Independent Peers, and Downweighted Clusters.

### B. Interactive Controls & Toolbar
- **Layout Switcher**: Dropdown for Force, Radial, and Clustered views.
- **Color Scheme Switcher**: Corroboration Score, Entity Type, Collusion/Downweighting Status.
- **Physics Controls**: Play / Pause simulation, Drag-and-drop nodes with elastic re-stabilization.
- **Zoom & Camera**: Zoom In (`+`), Zoom Out (`-`), Reset View, Fullscreen toggle.
- **Particle Pulse Toggle**: Enable/disable live animated traffic particles along edges.
- **Filter & Search**: Quick text search to highlight matching peer IDs or indicator patterns.
- **Export Functionality**: Export topology diagram as high-resolution SVG or PNG.

### C. Node Inspection Panel
Clicking any node opens a slide-over panel displaying:
- Complete STIX pattern or Peer Org ID.
- Local corroboration score with status badge.
- Independent sources count and raw reports breakdown.
- Collusion defense status (`STANDBY` vs. `DOWNWEIGHTED`).
- Report timeline history.
- **"Focus Node"** action button: Smoothly animates camera zoom and centers on the selected node.

---

## 4. Implementation Steps

1. **Dependency Installation**:
   - Add `d3` and `@types/d3` to `dashboard/package.json`.
2. **Component Creation**:
   - Create `dashboard/src/components/NetworkTopologyGraph.tsx` implementing the complete D3 canvas/SVG force simulation and UI controls.
3. **Dashboard Integration**:
   - In `dashboard/src/App.tsx`, introduce a view toggle in the **Peer Network** (`nodes`) tab between **"Topology Graph View"** and **"Peer Cards View"**.
   - Wire the "View P2P Topology" quick button on the main dashboard to immediately launch the graph view.
4. **Validation & Quality Assurance**:
   - Run `npm run build` and `npm run lint` in `dashboard/` to ensure 0 TypeScript or lint errors.
   - Execute `.venv/bin/pytest -v` to ensure all 117 SwarmSec core tests pass.
