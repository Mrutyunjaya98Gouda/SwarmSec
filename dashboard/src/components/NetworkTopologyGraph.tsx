import { useEffect, useMemo, useRef, useState } from "react";
import * as d3 from "d3";
import {
  ZoomIn,
  ZoomOut,
  RotateCcw,
  Maximize2,
  Minimize2,
  Play,
  Pause,
  Sparkles,
  Download,
  Search,
  X,
  Crosshair,
  Shield,
  AlertTriangle,
  Server,
  Radio,
  Image as ImageIcon,
} from "lucide-react";

export interface TopologyFeedItem {
  pattern: string;
  local_corroboration_score: number;
  status: string;
  independent_sources: number;
  flags: string[];
  downweighted: boolean;
  reports_count: number;
  feedback_count: number;
  first_seen: string | number;
  last_seen: string | number;
  sources: string[];
  indicator_ids?: string[];
  identities: string[];
  timeline: { time: string | number; type: string; peer: string; score: number }[];
}

export interface PeerStat {
  reports: number;
  high_trust_contributions: number;
  flagged_contributions: number;
  reputation_score: number;
}

export interface TopologyApiData {
  peers: Record<string, PeerStat>;
  indicators: TopologyFeedItem[];
  sighting_edges: {
    source: string;
    target: string;
    pattern: string;
    count: number;
    downweighted: boolean;
  }[];
  endorsement_edges: {
    source: string;
    target: string;
    count: number;
    weight: number;
    downweighted: boolean;
  }[];
  configured_peers: string[];
}

type LayoutMode = "force" | "radial" | "clustered";
type ColorScheme = "corroboration" | "entity" | "downweighting";

interface GraphNode extends d3.SimulationNodeDatum {
  id: string;
  label: string;
  kind: "local-node" | "peer" | "indicator";
  radius: number;
  score: number;
  downweighted: boolean;
  status?: string;
  reportsCount?: number;
  feedbackCount?: number;
  independentSources?: number;
  flags?: string[];
  timeline?: { time: string | number; type: string; peer: string; score: number }[];
  peerStats?: PeerStat;
}

interface GraphLink extends d3.SimulationLinkDatum<GraphNode> {
  id: string;
  kind: "gossip-mesh" | "sighting" | "endorsement" | "correlated-downweighted";
  weight: number;
  count: number;
}

interface NetworkTopologyGraphProps {
  topology: TopologyApiData | null;
  indicators: TopologyFeedItem[];
  peerAnalytics: Record<string, PeerStat>;
  localOrgId: string;
  localCredentialId: string;
}

function formatTs(ts: string | number): string {
  if (!ts) return "Unknown";
  const d = typeof ts === "number" ? new Date(ts * 1000) : new Date(ts);
  if (Number.isNaN(d.getTime())) return String(ts);
  return d.toLocaleTimeString(undefined, {
    hour: "2-digit",
    minute: "2-digit",
    second: "2-digit",
  });
}

function shortLabel(text: string, max = 18): string {
  if (text.length <= max) return text;
  return `${text.slice(0, max - 1)}…`;
}

export default function NetworkTopologyGraph({
  topology,
  indicators,
  peerAnalytics,
  localOrgId,
  localCredentialId,
}: NetworkTopologyGraphProps) {
  const containerRef = useRef<HTMLDivElement>(null);
  const svgRef = useRef<SVGSVGElement>(null);
  const simulationRef = useRef<d3.Simulation<GraphNode, GraphLink> | null>(null);
  const zoomRef = useRef<d3.ZoomBehavior<SVGSVGElement, unknown> | null>(null);
  const nodesRef = useRef<GraphNode[]>([]);

  const [layoutMode, setLayoutMode] = useState<LayoutMode>("force");
  const [colorScheme, setColorScheme] = useState<ColorScheme>("corroboration");
  const [physicsRunning, setPhysicsRunning] = useState(true);
  const [particlesEnabled, setParticlesEnabled] = useState(true);
  const [searchQuery, setSearchQuery] = useState("");
  const [isFullscreen, setIsFullscreen] = useState(false);
  const [selectedNode, setSelectedNode] = useState<GraphNode | null>(null);
  const [dimensions, setDimensions] = useState({ width: 960, height: 580 });

  // Track responsive container width
  useEffect(() => {
    const el = containerRef.current;
    if (!el) return;
    const obs = new ResizeObserver((entries) => {
      for (const entry of entries) {
        const w = Math.max(480, Math.floor(entry.contentRect.width));
        const h = isFullscreen ? Math.max(600, window.innerHeight - 130) : 580;
        setDimensions({ width: w, height: h });
      }
    });
    obs.observe(el);
    return () => obs.disconnect();
  }, [isFullscreen]);

  // Build normalized graph nodes and links from API data
  const { nodes, links } = useMemo(() => {
    const nodeMap = new Map<string, GraphNode>();
    const linkList: GraphLink[] = [];

    const localId = `local::${localCredentialId || localOrgId}`;
    nodeMap.set(localId, {
      id: localId,
      label: `${localOrgId} (Local)`,
      kind: "local-node",
      radius: 22,
      score: 100,
      downweighted: false,
      status: "LOCAL OBSERVER NODE",
    });

    const peersSource = topology?.peers || peerAnalytics || {};
    const indsSource = topology?.indicators || indicators || [];

    // Ensure every identity referenced in indicators or endorsement edges is present
    const peerIds = new Set<string>(Object.keys(peersSource));
    indsSource.forEach((ind) => {
      (ind.identities || []).forEach((id) => peerIds.add(id));
    });
    (topology?.endorsement_edges || []).forEach((e) => {
      peerIds.add(e.source);
      peerIds.add(e.target);
    });

    const downweightedPeers = new Set<string>();
    (topology?.endorsement_edges || []).forEach((e) => {
      if (e.downweighted) {
        downweightedPeers.add(e.source);
        downweightedPeers.add(e.target);
      }
    });

    peerIds.forEach((peerId) => {
      const stats = peersSource[peerId] || {
        reports: 0,
        high_trust_contributions: 0,
        flagged_contributions: 0,
        reputation_score: 75,
      };
      const isFlaggedPeer =
        downweightedPeers.has(peerId) || stats.flagged_contributions > 0;
      nodeMap.set(peerId, {
        id: peerId,
        label: peerId === localCredentialId ? `${localOrgId}` : `${peerId.slice(0, 8)}…`,
        kind: "peer",
        radius: 14,
        score: stats.reputation_score,
        downweighted: isFlaggedPeer,
        status: isFlaggedPeer ? "CORRELATED CLUSTER MEMBER" : "VERIFIED PEER",
        peerStats: stats,
      });

      linkList.push({
        id: `mesh::${localId}->${peerId}`,
        source: localId,
        target: peerId,
        kind: "gossip-mesh",
        weight: 1,
        count: 1,
      });
    });

    indsSource.forEach((ind) => {
      const indNodeId = `ind::${ind.pattern}`;
      const scaledRadius = Math.min(22, Math.max(12, 12 + ind.local_corroboration_score * 2.5));
      nodeMap.set(indNodeId, {
        id: indNodeId,
        label: shortLabel(ind.pattern, 22),
        kind: "indicator",
        radius: scaledRadius,
        score: ind.local_corroboration_score,
        downweighted: ind.downweighted,
        status: ind.status,
        reportsCount: ind.reports_count,
        feedbackCount: ind.feedback_count,
        independentSources: ind.independent_sources,
        flags: ind.flags,
        timeline: ind.timeline,
      });
    });

    // Sighting edges (peer -> indicator)
    if (topology?.sighting_edges && topology.sighting_edges.length > 0) {
      topology.sighting_edges.forEach((se, idx) => {
        if (nodeMap.has(se.source) && nodeMap.has(se.target)) {
          linkList.push({
            id: `sight::${idx}::${se.source}->${se.target}`,
            source: se.source,
            target: se.target,
            kind: se.downweighted ? "correlated-downweighted" : "sighting",
            weight: 1,
            count: se.count,
          });
        }
      });
    } else {
      indsSource.forEach((ind) => {
        const indNodeId = `ind::${ind.pattern}`;
        (ind.identities || []).forEach((peerId) => {
          if (nodeMap.has(peerId) && nodeMap.has(indNodeId)) {
            linkList.push({
              id: `sight::${peerId}->${indNodeId}`,
              source: peerId,
              target: indNodeId,
              kind: ind.downweighted ? "correlated-downweighted" : "sighting",
              weight: 1,
              count: 1,
            });
          }
        });
      });
    }

    // Endorsement edges (peer -> peer)
    (topology?.endorsement_edges || []).forEach((ee, idx) => {
      if (nodeMap.has(ee.source) && nodeMap.has(ee.target)) {
        linkList.push({
          id: `end::${idx}::${ee.source}->${ee.target}`,
          source: ee.source,
          target: ee.target,
          kind: ee.downweighted ? "correlated-downweighted" : "endorsement",
          weight: ee.weight,
          count: ee.count,
        });
      }
    });

    return {
      nodes: Array.from(nodeMap.values()),
      links: linkList,
    };
  }, [topology, indicators, peerAnalytics, localOrgId, localCredentialId]);

  const getNodeColor = (n: GraphNode, scheme: ColorScheme): string => {
    if (scheme === "entity") {
      if (n.kind === "local-node") return "#06b6d4";
      if (n.kind === "peer") return "#3b82f6";
      return "#f59e0b";
    }
    if (scheme === "downweighting") {
      if (n.downweighted) return "#dc2626";
      if (n.kind === "local-node") return "#06b6d4";
      return "#22c55e";
    }
    // Default: corroboration score scheme
    if (n.kind === "local-node") return "#06b6d4";
    if (n.kind === "peer") {
      if (n.downweighted || n.score <= 20) return "#ef4444";
      if (n.score >= 80) return "#22c55e";
      return "#3b82f6";
    }
    if (n.downweighted) return "#dc2626";
    if (n.score >= 3.0) return "#22c55e";
    if (n.score >= 1.0) return "#f59e0b";
    return "#64748b";
  };

  // D3 simulation & rendering lifecycle
  useEffect(() => {
    const svgEl = svgRef.current;
    if (!svgEl) return;

    const { width, height } = dimensions;
    const cx = width / 2;
    const cy = height / 2;

    const simNodes: GraphNode[] = nodes.map((n) => ({ ...n }));
    const simLinks: GraphLink[] = links.map((l) => ({ ...l }));
    nodesRef.current = simNodes;

    // Seed deterministic starting coordinates for radial / clustered layouts
    const peers = simNodes.filter((n) => n.kind === "peer");
    const inds = simNodes.filter((n) => n.kind === "indicator");

    if (layoutMode === "radial") {
      simNodes.forEach((n) => {
        if (n.kind === "local-node") {
          n.fx = cx;
          n.fy = cy;
        } else if (n.kind === "peer") {
          const idx = peers.indexOf(n);
          const angle = (2 * Math.PI * idx) / Math.max(1, peers.length);
          const r = Math.min(width, height) * 0.24;
          n.x = cx + r * Math.cos(angle);
          n.y = cy + r * Math.sin(angle);
        } else {
          const idx = inds.indexOf(n);
          const angle = (2 * Math.PI * idx) / Math.max(1, inds.length) + 0.3;
          const r = Math.min(width, height) * 0.42;
          n.x = cx + r * Math.cos(angle);
          n.y = cy + r * Math.sin(angle);
        }
      });
    }

    const svg = d3.select(svgEl);
    svg.selectAll("*").remove();

    // SVG defs: glows + arrow markers
    const defs = svg.append("defs");

    const glow = defs.append("filter").attr("id", "node-glow");
    glow.append("feGaussianBlur").attr("stdDeviation", "3.5").attr("result", "coloredBlur");
    const feMerge = glow.append("feMerge");
    feMerge.append("feMergeNode").attr("in", "coloredBlur");
    feMerge.append("feMergeNode").attr("in", "SourceGraphic");

    const addMarker = (id: string, color: string) => {
      defs
        .append("marker")
        .attr("id", id)
        .attr("viewBox", "0 -5 10 10")
        .attr("refX", 22)
        .attr("refY", 0)
        .attr("markerWidth", 6)
        .attr("markerHeight", 6)
        .attr("orient", "auto")
        .append("path")
        .attr("d", "M0,-5L10,0L0,5")
        .attr("fill", color);
    };
    addMarker("arrow-sighting", "#64748b");
    addMarker("arrow-endorse", "#22c55e");
    addMarker("arrow-downweight", "#dc2626");

    const rootG = svg.append("g").attr("class", "topology-root");

    // Subtle radial rings in radial mode
    if (layoutMode === "radial") {
      const ringGroup = rootG.append("g").attr("opacity", 0.16);
      [0.24, 0.42].forEach((ratio) => {
        ringGroup
          .append("circle")
          .attr("cx", cx)
          .attr("cy", cy)
          .attr("r", Math.min(width, height) * ratio)
          .attr("fill", "none")
          .attr("stroke", "#94a3b8")
          .attr("stroke-dasharray", "4 4");
      });
    }

    // Subtle community zone labels in clustered mode
    if (layoutMode === "clustered") {
      const zoneGroup = rootG.append("g").attr("opacity", 0.35);
      const zones = [
        { x: width * 0.2, label: "VERIFIED THREATS", color: "#22c55e" },
        { x: width * 0.5, label: "INDEPENDENT PEERS", color: "#3b82f6" },
        { x: width * 0.8, label: "DOWNWEIGHTED CLUSTER", color: "#dc2626" },
      ];
      zones.forEach((z) => {
        zoneGroup
          .append("text")
          .attr("x", z.x)
          .attr("y", 32)
          .attr("text-anchor", "middle")
          .attr("fill", z.color)
          .attr("font-size", 11)
          .attr("font-family", "monospace")
          .attr("letter-spacing", "0.1em")
          .text(z.label);
      });
    }

    const zoomBehavior = d3
      .zoom<SVGSVGElement, unknown>()
      .scaleExtent([0.3, 4])
      .on("zoom", (event) => {
        rootG.attr("transform", event.transform);
      });
    svg.call(zoomBehavior);
    zoomRef.current = zoomBehavior;

    // Render links
    const linkG = rootG.append("g").attr("class", "links");
    const linkSel = linkG
      .selectAll<SVGLineElement, GraphLink>("line")
      .data(simLinks)
      .join("line")
      .attr("stroke", (d) => {
        if (d.kind === "correlated-downweighted") return "#dc2626";
        if (d.kind === "endorsement") return "#22c55e";
        if (d.kind === "sighting") return "#64748b";
        return "#334155";
      })
      .attr("stroke-opacity", (d) => (d.kind === "gossip-mesh" ? 0.35 : 0.75))
      .attr("stroke-width", (d) => {
        if (d.kind === "correlated-downweighted") return 2.4;
        if (d.kind === "endorsement") return 1.8;
        if (d.kind === "sighting") return Math.min(4, 1.4 + d.count * 0.6);
        return 1;
      })
      .attr("stroke-dasharray", (d) => {
        if (d.kind === "correlated-downweighted") return "6 4";
        if (d.kind === "gossip-mesh") return "2 4";
        return "none";
      })
      .attr("marker-end", (d) => {
        if (d.kind === "correlated-downweighted") return "url(#arrow-downweight)";
        if (d.kind === "endorsement") return "url(#arrow-endorse)";
        if (d.kind === "sighting") return "url(#arrow-sighting)";
        return null;
      });

    // Animated traffic particles along non-mesh edges
    const particleG = rootG.append("g").attr("class", "particles");
    const activeEdges = particlesEnabled
      ? simLinks.filter((l) => l.kind !== "gossip-mesh")
      : [];
    const particleSel = particleG
      .selectAll<SVGCircleElement, GraphLink>("circle")
      .data(activeEdges)
      .join("circle")
      .attr("r", 3)
      .attr("fill", (d) =>
        d.kind === "correlated-downweighted"
          ? "#f87171"
          : d.kind === "endorsement"
            ? "#4ade80"
            : "#38bdf8",
      )
      .attr("opacity", 0.9);

    // Render nodes
    const nodeG = rootG.append("g").attr("class", "nodes");
    const nodeSel = nodeG
      .selectAll<SVGGElement, GraphNode>("g")
      .data(simNodes)
      .join("g")
      .style("cursor", "pointer")
      .on("click", (_event, d) => {
        setSelectedNode(d);
      });

    // Outer hazard/focus ring for local node & downweighted nodes
    nodeSel
      .filter((d) => d.kind === "local-node" || d.downweighted)
      .append("circle")
      .attr("r", (d) => d.radius + 6)
      .attr("fill", "none")
      .attr("stroke", (d) => (d.kind === "local-node" ? "#06b6d4" : "#dc2626"))
      .attr("stroke-width", 1.5)
      .attr("stroke-opacity", 0.55)
      .attr("stroke-dasharray", (d) => (d.downweighted ? "4 3" : "none"));

    nodeSel
      .append("circle")
      .attr("r", (d) => d.radius)
      .attr("fill", (d) => getNodeColor(d, colorScheme))
      .attr("fill-opacity", 0.9)
      .attr("stroke", "#09090b")
      .attr("stroke-width", 2)
      .attr("filter", (d) => (d.kind === "local-node" || d.downweighted ? "url(#node-glow)" : null));

    // Entity icon glyph text inside circle
    nodeSel
      .append("text")
      .attr("text-anchor", "middle")
      .attr("dy", "0.35em")
      .attr("fill", "#ffffff")
      .attr("font-size", (d) => (d.kind === "local-node" ? 11 : 9))
      .attr("font-family", "monospace")
      .attr("font-weight", 700)
      .style("pointer-events", "none")
      .text((d) => {
        if (d.kind === "local-node") return "YOU";
        if (d.kind === "peer") return "ORG";
        return d.score.toFixed(1);
      });

    // Label below node
    nodeSel
      .append("text")
      .attr("text-anchor", "middle")
      .attr("y", (d) => d.radius + 14)
      .attr("fill", "#e2e8f0")
      .attr("font-size", 10)
      .attr("font-family", "monospace")
      .style("pointer-events", "none")
      .text((d) => d.label);

    // Build D3 force simulation
    const simulation = d3
      .forceSimulation<GraphNode>(simNodes)
      .force(
        "link",
        d3
          .forceLink<GraphNode, GraphLink>(simLinks)
          .id((d) => d.id)
          .distance((d) => {
            if (d.kind === "gossip-mesh") return 115;
            if (d.kind === "endorsement") return 90;
            if (d.kind === "correlated-downweighted") return 80;
            return 130;
          })
          .strength((d) => (layoutMode === "force" ? (d.kind === "gossip-mesh" ? 0.25 : 0.7) : 0.15)),
      )
      .force("charge", d3.forceManyBody().strength(layoutMode === "force" ? -320 : -140))
      .force("collide", d3.forceCollide<GraphNode>().radius((d) => d.radius + 22));

    if (layoutMode === "force") {
      simulation.force("center", d3.forceCenter(cx, cy));
    } else if (layoutMode === "radial") {
      simulation
        .force(
          "r",
          d3
            .forceRadial<GraphNode>(
              (d) =>
                d.kind === "local-node"
                  ? 0
                  : d.kind === "peer"
                    ? Math.min(width, height) * 0.24
                    : Math.min(width, height) * 0.42,
              cx,
              cy,
            )
            .strength(0.9),
        );
    } else if (layoutMode === "clustered") {
      simulation
        .force(
          "x",
          d3
            .forceX<GraphNode>((d) => {
              if (d.downweighted) return width * 0.8;
              if (d.kind === "indicator") return width * 0.2;
              return width * 0.5;
            })
            .strength(0.45),
        )
        .force("y", d3.forceY(cy).strength(0.25));
    }

    // Drag & drop with elastic re-stabilization
    const dragBehavior = d3
      .drag<SVGGElement, GraphNode>()
      .on("start", (event, d) => {
        if (!event.active) simulation.alphaTarget(0.3).restart();
        d.fx = d.x;
        d.fy = d.y;
      })
      .on("drag", (event, d) => {
        d.fx = event.x;
        d.fy = event.y;
      })
      .on("end", (event, d) => {
        if (!event.active) simulation.alphaTarget(0);
        if (layoutMode !== "radial" || d.kind !== "local-node") {
          d.fx = null;
          d.fy = null;
        }
      });

    nodeSel.call(dragBehavior);

    simulation.on("tick", () => {
      linkSel
        .attr("x1", (d) => (d.source as GraphNode).x ?? 0)
        .attr("y1", (d) => (d.source as GraphNode).y ?? 0)
        .attr("x2", (d) => (d.target as GraphNode).x ?? 0)
        .attr("y2", (d) => (d.target as GraphNode).y ?? 0);

      nodeSel.attr("transform", (d) => `translate(${d.x ?? 0},${d.y ?? 0})`);
    });

    if (!physicsRunning) {
      simulation.stop();
    }
    simulationRef.current = simulation;

    // Particle animation loop
    let animFrame = 0;
    const startTime = performance.now();
    const animateParticles = (now: number) => {
      if (particlesEnabled && activeEdges.length > 0) {
        const t = ((now - startTime) % 2400) / 2400;
        particleSel
          .attr("cx", (d, idx) => {
            const phase = (t + idx * 0.17) % 1;
            const s = d.source as GraphNode;
            const tgt = d.target as GraphNode;
            return (s.x ?? 0) + ((tgt.x ?? 0) - (s.x ?? 0)) * phase;
          })
          .attr("cy", (d, idx) => {
            const phase = (t + idx * 0.17) % 1;
            const s = d.source as GraphNode;
            const tgt = d.target as GraphNode;
            return (s.y ?? 0) + ((tgt.y ?? 0) - (s.y ?? 0)) * phase;
          });
        animFrame = requestAnimationFrame(animateParticles);
      }
    };
    if (particlesEnabled && activeEdges.length > 0) {
      animFrame = requestAnimationFrame(animateParticles);
    }

    return () => {
      cancelAnimationFrame(animFrame);
      simulation.stop();
    };
  }, [nodes, links, layoutMode, colorScheme, dimensions, particlesEnabled, physicsRunning]);

  // Apply search highlight dimming without restarting simulation
  useEffect(() => {
    const svgEl = svgRef.current;
    if (!svgEl) return;
    const q = searchQuery.trim().toLowerCase();
    const svg = d3.select(svgEl);
    svg.selectAll<SVGGElement, GraphNode>(".nodes g").attr("opacity", (d) => {
      if (!q) return 1;
      const matches =
        d.id.toLowerCase().includes(q) ||
        d.label.toLowerCase().includes(q) ||
        (d.status || "").toLowerCase().includes(q);
      return matches ? 1 : 0.18;
    });
  }, [searchQuery]);

  const handleZoom = (factor: number) => {
    if (!svgRef.current || !zoomRef.current) return;
    d3.select(svgRef.current).transition().duration(250).call(zoomRef.current.scaleBy, factor);
  };

  const handleResetZoom = () => {
    if (!svgRef.current || !zoomRef.current) return;
    d3.select(svgRef.current)
      .transition()
      .duration(300)
      .call(zoomRef.current.transform, d3.zoomIdentity);
  };

  const handleFocusNode = (target: GraphNode) => {
    if (!svgRef.current || !zoomRef.current) return;
    const liveNode = nodesRef.current.find((n) => n.id === target.id);
    if (!liveNode || liveNode.x === undefined || liveNode.y === undefined) return;
    const scale = 1.8;
    const tx = dimensions.width / 2 - liveNode.x * scale;
    const ty = dimensions.height / 2 - liveNode.y * scale;
    d3.select(svgRef.current)
      .transition()
      .duration(450)
      .call(zoomRef.current.transform, d3.zoomIdentity.translate(tx, ty).scale(scale));
  };

  const handleTogglePhysics = () => {
    setPhysicsRunning((prev) => {
      const next = !prev;
      if (simulationRef.current) {
        if (next) simulationRef.current.alphaTarget(0.1).restart();
        else simulationRef.current.stop();
      }
      return next;
    });
  };

  const handleExportSVG = () => {
    if (!svgRef.current) return;
    const serializer = new XMLSerializer();
    const source = serializer.serializeToString(svgRef.current);
    const blob = new Blob([source], { type: "image/svg+xml;charset=utf-8" });
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = "swarmsec-topology.svg";
    a.click();
    URL.revokeObjectURL(url);
  };

  const handleExportPNG = () => {
    if (!svgRef.current) return;
    const serializer = new XMLSerializer();
    const source = serializer.serializeToString(svgRef.current);
    const svgBlob = new Blob([source], { type: "image/svg+xml;charset=utf-8" });
    const url = URL.createObjectURL(svgBlob);
    const img = new Image();
    img.onload = () => {
      const canvas = document.createElement("canvas");
      canvas.width = dimensions.width * 2;
      canvas.height = dimensions.height * 2;
      const ctx = canvas.getContext("2d");
      if (ctx) {
        ctx.fillStyle = "#08080a";
        ctx.fillRect(0, 0, canvas.width, canvas.height);
        ctx.scale(2, 2);
        ctx.drawImage(img, 0, 0);
        const pngUrl = canvas.toDataURL("image/png");
        const a = document.createElement("a");
        a.href = pngUrl;
        a.download = "swarmsec-topology.png";
        a.click();
      }
      URL.revokeObjectURL(url);
    };
    img.src = url;
  };

  return (
    <div
      ref={containerRef}
      className={
        isFullscreen
          ? "fixed inset-0 z-[90] bg-background p-4 flex flex-col gap-3"
          : "relative border border-border/50 bg-card/50 backdrop-blur-sm rounded-xl overflow-hidden flex flex-col"
      }
    >
      {/* Toolbar */}
      <div className="flex flex-wrap items-center justify-between gap-3 p-3 border-b border-border/50 bg-background/60">
        <div className="flex flex-wrap items-center gap-2">
          <select
            value={layoutMode}
            onChange={(e) => setLayoutMode(e.target.value as LayoutMode)}
            className="bg-background border border-border/60 rounded-md px-2.5 py-1.5 text-xs font-mono focus:outline-none focus:border-primary"
            title="Graph Layout Mode"
          >
            <option value="force">Layout: Force-Directed</option>
            <option value="radial">Layout: Concentric Radial</option>
            <option value="clustered">Layout: Community Clustered</option>
          </select>

          <select
            value={colorScheme}
            onChange={(e) => setColorScheme(e.target.value as ColorScheme)}
            className="bg-background border border-border/60 rounded-md px-2.5 py-1.5 text-xs font-mono focus:outline-none focus:border-primary"
            title="Node Color Scheme"
          >
            <option value="corroboration">Color: Corroboration Score</option>
            <option value="entity">Color: Entity Type</option>
            <option value="downweighting">Color: Down-Weighting Status</option>
          </select>

          <div className="relative">
            <Search className="w-3.5 h-3.5 text-muted-foreground absolute left-2.5 top-1/2 -translate-y-1/2" />
            <input
              type="text"
              value={searchQuery}
              onChange={(e) => setSearchQuery(e.target.value)}
              placeholder="Highlight peer or IoC..."
              className="bg-background border border-border/60 rounded-md pl-8 pr-3 py-1.5 text-xs font-mono w-48 focus:outline-none focus:border-primary"
            />
          </div>
        </div>

        <div className="flex flex-wrap items-center gap-1.5">
          <button
            onClick={handleTogglePhysics}
            className="px-2.5 py-1.5 text-xs font-mono border border-border/60 rounded-md bg-background hover:bg-primary/10 flex items-center gap-1.5"
            title={physicsRunning ? "Pause physics" : "Resume physics"}
          >
            {physicsRunning ? <Pause className="w-3.5 h-3.5" /> : <Play className="w-3.5 h-3.5" />}
            <span>{physicsRunning ? "Pause" : "Play"}</span>
          </button>

          <button
            onClick={() => setParticlesEnabled((p) => !p)}
            className={`px-2.5 py-1.5 text-xs font-mono border rounded-md flex items-center gap-1.5 ${
              particlesEnabled
                ? "border-primary/60 bg-primary/15 text-primary"
                : "border-border/60 bg-background text-muted-foreground"
            }`}
            title="Toggle animated gossip particles"
          >
            <Sparkles className="w-3.5 h-3.5" />
            <span>Pulses</span>
          </button>

          <button
            onClick={() => handleZoom(1.25)}
            className="p-1.5 border border-border/60 rounded-md bg-background hover:bg-primary/10"
            title="Zoom In"
          >
            <ZoomIn className="w-3.5 h-3.5" />
          </button>
          <button
            onClick={() => handleZoom(0.8)}
            className="p-1.5 border border-border/60 rounded-md bg-background hover:bg-primary/10"
            title="Zoom Out"
          >
            <ZoomOut className="w-3.5 h-3.5" />
          </button>
          <button
            onClick={handleResetZoom}
            className="p-1.5 border border-border/60 rounded-md bg-background hover:bg-primary/10"
            title="Reset View"
          >
            <RotateCcw className="w-3.5 h-3.5" />
          </button>

          <button
            onClick={handleExportSVG}
            className="px-2 py-1.5 text-xs font-mono border border-border/60 rounded-md bg-background hover:bg-primary/10 flex items-center gap-1"
            title="Export Topology as SVG"
          >
            <Download className="w-3.5 h-3.5" />
            <span>SVG</span>
          </button>
          <button
            onClick={handleExportPNG}
            className="px-2 py-1.5 text-xs font-mono border border-border/60 rounded-md bg-background hover:bg-primary/10 flex items-center gap-1"
            title="Export Topology as PNG"
          >
            <ImageIcon className="w-3.5 h-3.5" />
            <span>PNG</span>
          </button>

          <button
            onClick={() => setIsFullscreen((f) => !f)}
            className="p-1.5 border border-border/60 rounded-md bg-background hover:bg-primary/10"
            title={isFullscreen ? "Exit Fullscreen" : "Fullscreen"}
          >
            {isFullscreen ? <Minimize2 className="w-3.5 h-3.5" /> : <Maximize2 className="w-3.5 h-3.5" />}
          </button>
        </div>
      </div>

      {/* Graph Canvas + Slide-Over Inspector */}
      <div className="relative flex-1 bg-black/30">
        <svg
          ref={svgRef}
          width={dimensions.width}
          height={dimensions.height}
          className="block w-full select-none"
        />

        {/* Legend Overlay */}
        <div className="absolute bottom-3 left-3 bg-background/85 backdrop-blur-md border border-border/50 rounded-lg px-3 py-2 text-[11px] font-mono flex flex-wrap items-center gap-x-4 gap-y-1 pointer-events-none">
          <span className="flex items-center gap-1.5">
            <span className="w-2.5 h-2.5 rounded-full bg-[#06b6d4]" /> Local Node
          </span>
          <span className="flex items-center gap-1.5">
            <span className="w-2.5 h-2.5 rounded-full bg-[#3b82f6]" /> Peer Org
          </span>
          <span className="flex items-center gap-1.5">
            <span className="w-2.5 h-2.5 rounded-full bg-[#22c55e]" /> High Corroboration
          </span>
          <span className="flex items-center gap-1.5">
            <span className="w-2.5 h-2.5 rounded-full bg-[#f59e0b]" /> Medium / Unconfirmed
          </span>
          <span className="flex items-center gap-1.5">
            <span className="w-2.5 h-2.5 rounded-full bg-[#dc2626]" /> Down-Weighted Cluster
          </span>
        </div>

        {/* Slide-Over Node Inspector */}
        {selectedNode && (
          <div className="absolute top-3 right-3 bottom-3 w-80 max-w-[90%] bg-card/95 backdrop-blur-xl border border-border/70 rounded-xl shadow-2xl p-4 flex flex-col gap-4 overflow-y-auto z-20">
            <div className="flex items-start justify-between gap-2 border-b border-border/50 pb-3">
              <div className="min-w-0">
                <div className="text-[10px] font-mono uppercase tracking-widest text-muted-foreground flex items-center gap-1.5">
                  {selectedNode.kind === "local-node" ? (
                    <Radio className="w-3 h-3 text-[#06b6d4]" />
                  ) : selectedNode.kind === "peer" ? (
                    <Server className="w-3 h-3 text-primary" />
                  ) : (
                    <Shield className="w-3 h-3 text-warning" />
                  )}
                  {selectedNode.kind.replace("-", " ")}
                </div>
                <div className="font-mono text-xs font-bold break-all mt-1">
                  {selectedNode.id.replace(/^ind::|^local::/, "")}
                </div>
              </div>
              <button
                onClick={() => setSelectedNode(null)}
                className="p-1 text-muted-foreground hover:text-foreground rounded"
              >
                <X className="w-4 h-4" />
              </button>
            </div>

            <div className="grid grid-cols-2 gap-2 text-xs font-mono">
              <div className="p-2.5 rounded-lg bg-background/60 border border-border/40">
                <div className="text-[10px] text-muted-foreground uppercase">
                  {selectedNode.kind === "indicator" ? "Corroboration" : "Peer Score"}
                </div>
                <div className="text-lg font-bold mt-0.5">{selectedNode.score.toFixed(2)}</div>
              </div>
              <div className="p-2.5 rounded-lg bg-background/60 border border-border/40">
                <div className="text-[10px] text-muted-foreground uppercase">Down-Weighting</div>
                <div
                  className={`text-xs font-bold mt-1.5 flex items-center gap-1 ${
                    selectedNode.downweighted ? "text-destructive" : "text-success"
                  }`}
                >
                  {selectedNode.downweighted && <AlertTriangle className="w-3.5 h-3.5" />}
                  {selectedNode.downweighted ? "DOWNWEIGHTED" : "STANDBY"}
                </div>
              </div>
            </div>

            {selectedNode.status && (
              <div className="text-xs font-mono p-2.5 rounded-lg bg-background/50 border border-border/40">
                <div className="text-[10px] text-muted-foreground uppercase mb-1">Status</div>
                <div>{selectedNode.status}</div>
              </div>
            )}

            {selectedNode.kind === "indicator" && (
              <div className="space-y-2 text-xs font-mono">
                <div className="flex justify-between">
                  <span className="text-muted-foreground">Independent Sources:</span>
                  <span>{selectedNode.independentSources ?? 0}</span>
                </div>
                <div className="flex justify-between">
                  <span className="text-muted-foreground">Raw Reports:</span>
                  <span>{selectedNode.reportsCount ?? 0}</span>
                </div>
                <div className="flex justify-between">
                  <span className="text-muted-foreground">Feedback Opinions:</span>
                  <span>{selectedNode.feedbackCount ?? 0}</span>
                </div>
                {selectedNode.flags && selectedNode.flags.length > 0 && (
                  <div className="pt-1 flex flex-wrap gap-1">
                    {selectedNode.flags.map((f) => (
                      <span
                        key={f}
                        className="text-[10px] px-1.5 py-0.5 rounded bg-destructive/20 text-destructive border border-destructive/30 uppercase"
                      >
                        {f.replace(/_/g, " ")}
                      </span>
                    ))}
                  </div>
                )}
                {selectedNode.timeline && selectedNode.timeline.length > 0 && (
                  <div className="pt-2 border-t border-border/40">
                    <div className="text-[10px] text-muted-foreground uppercase mb-1.5">
                      Report Timeline
                    </div>
                    <div className="space-y-1 max-h-36 overflow-y-auto">
                      {selectedNode.timeline.map((ev, idx) => (
                        <div
                          key={idx}
                          className="flex items-center justify-between text-[11px] bg-background/40 px-2 py-1 rounded"
                        >
                          <span className="uppercase text-muted-foreground">{ev.type}</span>
                          <span>{formatTs(ev.time)}</span>
                          <span className="font-bold text-primary">{ev.score.toFixed(2)}</span>
                        </div>
                      ))}
                    </div>
                  </div>
                )}
              </div>
            )}

            {selectedNode.kind === "peer" && selectedNode.peerStats && (
              <div className="space-y-2 text-xs font-mono">
                <div className="flex justify-between">
                  <span className="text-muted-foreground">Reports Published:</span>
                  <span>{selectedNode.peerStats.reports}</span>
                </div>
                <div className="flex justify-between">
                  <span className="text-muted-foreground">High-Corroboration:</span>
                  <span className="text-success">{selectedNode.peerStats.high_trust_contributions}</span>
                </div>
                <div className="flex justify-between">
                  <span className="text-muted-foreground">Flagged Contributions:</span>
                  <span className="text-destructive">{selectedNode.peerStats.flagged_contributions}</span>
                </div>
              </div>
            )}

            <button
              onClick={() => handleFocusNode(selectedNode)}
              className="mt-auto w-full cyber-button py-2 rounded-md text-xs font-mono font-semibold flex items-center justify-center gap-2"
            >
              <Crosshair className="w-3.5 h-3.5" />
              Focus Node
            </button>
          </div>
        )}
      </div>
    </div>
  );
}
