import { shortPeerId } from "@shared/identity";
import { useEffect, useRef, useState } from "react";
import * as d3 from "d3";
import { ZoomIn, ZoomOut, Maximize2, RotateCcw, Play, Pause } from "lucide-react";
import type { PeerLink } from "@shared/events";
import type { SessionPeer } from "@shared/protocol";
import { Button } from "@renderer/components/ui/primitives";

interface MeshNode extends d3.SimulationNodeDatum {
  id: string;
  role: "host" | "peer";
  isLocal: boolean;
  isRecentJoin: boolean;
  radius: number;
}

interface MeshEdge extends d3.SimulationLinkDatum<MeshNode> {
  id: string;
  mode: "direct" | "relayed";
}

interface MeshGraphProps {
  peers: SessionPeer[];
  links: PeerLink[];
  localPeerId: string | null;
  recentlyJoined: Record<string, number>;
  selectedPeerId: string | null;
  searchFilter: string;
  onSelectPeer: (peerId: string) => void;
}

export function MeshGraph({
  peers,
  links,
  localPeerId,
  recentlyJoined,
  selectedPeerId,
  searchFilter,
  onSelectPeer,
}: MeshGraphProps) {
  const containerRef = useRef<HTMLDivElement>(null);
  const svgRef = useRef<SVGSVGElement>(null);
  const zoomRef = useRef<d3.ZoomBehavior<SVGSVGElement, unknown> | null>(null);
  const simRef = useRef<d3.Simulation<MeshNode, MeshEdge> | null>(null);
  const nodesRef = useRef<MeshNode[]>([]);

  const [size, setSize] = useState({ width: 820, height: 480 });
  const [physicsOn, setPhysicsOn] = useState(true);

  useEffect(() => {
    const el = containerRef.current;
    if (!el) return;
    const obs = new ResizeObserver((entries) => {
      for (const entry of entries) {
        setSize({
          width: Math.max(420, Math.floor(entry.contentRect.width)),
          height: Math.max(420, Math.floor(entry.contentRect.height)),
        });
      }
    });
    obs.observe(el);
    return () => obs.disconnect();
  }, []);

  useEffect(() => {
    const svgEl = svgRef.current;
    if (!svgEl) return;

    const { width, height } = size;
    const now = Date.now();
    const prevPositions = new Map<string, { x?: number; y?: number }>();
    for (const prev of nodesRef.current) {
      prevPositions.set(prev.id, { x: prev.x, y: prev.y });
    }

    const simNodes: MeshNode[] = peers.map((p) => {
      const old = prevPositions.get(p.peerId);
      const joinedMs = recentlyJoined[p.peerId];
      return {
        id: p.peerId,
        role: p.role,
        isLocal: p.peerId === localPeerId,
        isRecentJoin: Boolean(joinedMs && now - joinedMs < 4000),
        radius: p.role === "host" ? 22 : p.peerId === localPeerId ? 19 : 16,
        x: old?.x ?? width / 2 + (Math.random() - 0.5) * 160,
        y: old?.y ?? height / 2 + (Math.random() - 0.5) * 140,
      };
    });

    const nodeIds = new Set(simNodes.map((n) => n.id));
    const simEdges: MeshEdge[] = links
      .filter((l) => nodeIds.has(l.sourcePeerId) && nodeIds.has(l.targetPeerId))
      .map((l) => ({
        id: l.id,
        source: l.sourcePeerId,
        target: l.targetPeerId,
        mode: l.mode,
      }));

    nodesRef.current = simNodes;

    const svg = d3.select(svgEl);
    svg.selectAll("*").remove();

    const rootG = svg.append("g").attr("class", "mesh-root");

    const zoom = d3
      .zoom<SVGSVGElement, unknown>()
      .scaleExtent([0.4, 3.2])
      .on("zoom", (evt) => {
        rootG.attr("transform", evt.transform);
      });
    svg.call(zoom);
    zoomRef.current = zoom;

    const linkGroup = rootG.append("g").attr("class", "links");
    const linkLines = linkGroup
      .selectAll<SVGLineElement, MeshEdge>("line")
      .data(simEdges, (d) => d.id)
      .join("line")
      .attr("stroke", (d) => (d.mode === "direct" ? "#10b981" : "#38bdf8"))
      .attr("stroke-width", (d) => (d.mode === "direct" ? 2.4 : 1.8))
      .attr("stroke-dasharray", (d) => (d.mode === "direct" ? "none" : "6 4"))
      .attr("stroke-opacity", 0.85);

    const linkLabels = linkGroup
      .selectAll<SVGTextElement, MeshEdge>("text")
      .data(simEdges, (d) => d.id)
      .join("text")
      .attr("text-anchor", "middle")
      .attr("font-family", "JetBrains Mono, monospace")
      .attr("font-size", 9)
      .attr("fill", (d) => (d.mode === "direct" ? "#34d399" : "#7dd3fc"))
      .text((d) => (d.mode === "direct" ? "DIRECT" : "RELAYED"));

    const nodeGroup = rootG.append("g").attr("class", "nodes");
    const nodeGs = nodeGroup
      .selectAll<SVGGElement, MeshNode>("g")
      .data(simNodes, (d) => d.id)
      .join("g")
      .style("cursor", "pointer")
      .attr("tabindex", 0)
      .attr("role", "button")
      .attr("aria-label", (d) => `${d.id} (${d.role}${d.isLocal ? ", local device" : ""})`)
      .on("click", (_evt, d) => onSelectPeer(d.id))
      .on("keydown", (evt: KeyboardEvent, d) => {
        if (evt.key === "Enter" || evt.key === " ") {
          evt.preventDefault();
          onSelectPeer(d.id);
        }
      });

    // Brief join pulse ring ONLY for newly authenticated peers
    nodeGs
      .filter((d) => d.isRecentJoin)
      .append("circle")
      .attr("class", "peer-join-ring")
      .attr("r", (d) => d.radius + 4)
      .attr("fill", "none")
      .attr("stroke", "#10b981");

    // Host / selected outer ring
    nodeGs
      .filter((d) => d.role === "host" || d.id === selectedPeerId)
      .append("circle")
      .attr("r", (d) => d.radius + 6)
      .attr("fill", "none")
      .attr("stroke", (d) => (d.id === selectedPeerId ? "#f8fafc" : "#8b1d30"))
      .attr("stroke-width", 2)
      .attr("stroke-dasharray", (d) => (d.id === selectedPeerId ? "3 2" : "none"));

    nodeGs
      .append("circle")
      .attr("r", (d) => d.radius)
      .attr("fill", (d) => {
        if (d.role === "host") return "#7f1427";
        if (d.isLocal) return "#0e7490";
        return "#1f2937";
      })
      .attr("stroke", (d) => {
        if (d.role === "host") return "#e11d48";
        if (d.isLocal) return "#22d3ee";
        return "#10b981";
      })
      .attr("stroke-width", 2.2);

    nodeGs
      .append("text")
      .attr("text-anchor", "middle")
      .attr("dy", "0.35em")
      .attr("fill", "#f8fafc")
      .attr("font-family", "JetBrains Mono, monospace")
      .attr("font-size", 9)
      .attr("font-weight", 700)
      .style("pointer-events", "none")
      .text((d) => (d.role === "host" ? "HOST" : d.isLocal ? "YOU" : "PEER"));

    nodeGs
      .append("text")
      .attr("text-anchor", "middle")
      .attr("y", (d) => d.radius + 15)
      .attr("fill", "#e5e7eb")
      .attr("font-family", "JetBrains Mono, monospace")
      .attr("font-size", 10)
      .style("pointer-events", "none")
      .text((d) => (d.isLocal ? `${shortPeerId(d.id)} (you)` : shortPeerId(d.id)));

    const simulation = d3
      .forceSimulation<MeshNode>(simNodes)
      .force(
        "link",
        d3
          .forceLink<MeshNode, MeshEdge>(simEdges)
          .id((d) => d.id)
          .distance(150)
      )
      .force("charge", d3.forceManyBody().strength(-360))
      .force("center", d3.forceCenter(width / 2, height / 2))
      .force("collide", d3.forceCollide<MeshNode>().radius((d) => d.radius + 32));

    const drag = d3
      .drag<SVGGElement, MeshNode>()
      .on("start", (evt, d) => {
        if (!evt.active) simulation.alphaTarget(0.25).restart();
        d.fx = d.x;
        d.fy = d.y;
      })
      .on("drag", (evt, d) => {
        d.fx = evt.x;
        d.fy = evt.y;
      })
      .on("end", (evt, d) => {
        if (!evt.active) simulation.alphaTarget(0);
        d.fx = null;
        d.fy = null;
      });

    nodeGs.call(drag);

    simulation.on("tick", () => {
      linkLines
        .attr("x1", (d) => (d.source as MeshNode).x ?? 0)
        .attr("y1", (d) => (d.source as MeshNode).y ?? 0)
        .attr("x2", (d) => (d.target as MeshNode).x ?? 0)
        .attr("y2", (d) => (d.target as MeshNode).y ?? 0);

      linkLabels
        .attr("x", (d) => (((d.source as MeshNode).x ?? 0) + ((d.target as MeshNode).x ?? 0)) / 2)
        .attr(
          "y",
          (d) => (((d.source as MeshNode).y ?? 0) + ((d.target as MeshNode).y ?? 0)) / 2 - 5
        );

      nodeGs.attr("transform", (d) => `translate(${d.x ?? 0},${d.y ?? 0})`);
    });

    if (!physicsOn) {
      simulation.stop();
    }
    simRef.current = simulation;

    return () => {
      simulation.stop();
    };
  }, [peers, links, localPeerId, recentlyJoined, selectedPeerId, size, physicsOn, onSelectPeer]);

  // Dim non-matching peers when search filter is active
  useEffect(() => {
    const svgEl = svgRef.current;
    if (!svgEl) return;
    const q = searchFilter.trim().toLowerCase();
    d3.select(svgEl)
      .selectAll<SVGGElement, MeshNode>(".nodes g")
      .attr("opacity", (d) => (!q || d.id.toLowerCase().includes(q) || d.role.includes(q) ? 1 : 0.22));
  }, [searchFilter]);

  const zoomBy = (factor: number) => {
    if (svgRef.current && zoomRef.current) {
      d3.select(svgRef.current).transition().duration(200).call(zoomRef.current.scaleBy, factor);
    }
  };

  const resetView = () => {
    if (svgRef.current && zoomRef.current) {
      d3.select(svgRef.current)
        .transition()
        .duration(250)
        .call(zoomRef.current.transform, d3.zoomIdentity);
    }
  };

  const fitToScreen = () => {
    if (!svgRef.current || !zoomRef.current || nodesRef.current.length === 0) return;
    const xs = nodesRef.current.map((n) => n.x ?? size.width / 2);
    const ys = nodesRef.current.map((n) => n.y ?? size.height / 2);
    const minX = Math.min(...xs) - 60;
    const maxX = Math.max(...xs) + 60;
    const minY = Math.min(...ys) - 60;
    const maxY = Math.max(...ys) + 60;
    const spanX = Math.max(120, maxX - minX);
    const spanY = Math.max(120, maxY - minY);
    const scale = Math.min(1.6, 0.85 * Math.min(size.width / spanX, size.height / spanY));
    const tx = size.width / 2 - ((minX + maxX) / 2) * scale;
    const ty = size.height / 2 - ((minY + maxY) / 2) * scale;
    d3.select(svgRef.current)
      .transition()
      .duration(300)
      .call(zoomRef.current.transform, d3.zoomIdentity.translate(tx, ty).scale(scale));
  };

  return (
    <div
      ref={containerRef}
      className="graph-container grid-pattern relative h-[480px] w-full overflow-hidden rounded-lg border border-border/80"
    >
      {/* Controls Overlay */}
      <div className="absolute right-3 top-3 z-10 flex items-center gap-1 rounded-md border border-border/70 bg-card/85 p-1 backdrop-blur-sm">
        <Button
          variant="ghost"
          size="icon"
          onClick={() => setPhysicsOn((p) => !p)}
          title={physicsOn ? "Pause layout physics" : "Resume layout physics"}
          aria-label={physicsOn ? "Pause layout physics" : "Resume layout physics"}
        >
          {physicsOn ? <Pause className="h-3.5 w-3.5" /> : <Play className="h-3.5 w-3.5" />}
        </Button>
        <Button variant="ghost" size="icon" onClick={() => zoomBy(1.25)} title="Zoom in" aria-label="Zoom in">
          <ZoomIn className="h-3.5 w-3.5" />
        </Button>
        <Button variant="ghost" size="icon" onClick={() => zoomBy(0.8)} title="Zoom out" aria-label="Zoom out">
          <ZoomOut className="h-3.5 w-3.5" />
        </Button>
        <Button variant="ghost" size="icon" onClick={fitToScreen} title="Fit to screen" aria-label="Fit to screen">
          <Maximize2 className="h-3.5 w-3.5" />
        </Button>
        <Button variant="ghost" size="icon" onClick={resetView} title="Reset view" aria-label="Reset view">
          <RotateCcw className="h-3.5 w-3.5" />
        </Button>
      </div>

      {peers.length === 0 ? (
        <div className="flex h-full flex-col items-center justify-center p-8 text-center">
          <p className="font-mono text-sm font-medium text-foreground">No Active Session Peers</p>
          <p className="mt-1.5 max-w-md text-xs text-muted-foreground">
            Host a LAN session or join an existing host to visualize real authenticated laptops and
            established connections here.
          </p>
        </div>
      ) : (
        <svg ref={svgRef} width={size.width} height={size.height} className="block h-full w-full" />
      )}

      {/* Honest Legend */}
      <div className="pointer-events-none absolute bottom-3 left-3 flex flex-wrap items-center gap-x-4 gap-y-1 rounded-md border border-border/70 bg-card/85 px-3 py-1.5 font-mono text-[11px] backdrop-blur-sm">
        <span className="flex items-center gap-1.5">
          <span className="h-2.5 w-2.5 rounded-full border border-[#e11d48] bg-[#7f1427]" />
          Host
        </span>
        <span className="flex items-center gap-1.5">
          <span className="h-2.5 w-2.5 rounded-full border border-[#22d3ee] bg-[#0e7490]" />
          Local Laptop
        </span>
        <span className="flex items-center gap-1.5">
          <span className="h-2.5 w-2.5 rounded-full border border-[#10b981] bg-[#1f2937]" />
          Verified Peer
        </span>
        <span className="flex items-center gap-1.5">
          <span className="h-0.5 w-4 bg-[#10b981]" />
          Direct WebRTC (DTLS)
        </span>
        <span className="flex items-center gap-1.5">
          <span className="h-0.5 w-4 border-t-2 border-dashed border-[#38bdf8]" />
          Relayed via Host WS
        </span>
      </div>
    </div>
  );
}
