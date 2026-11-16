import { graphLabel } from "./graph-labels";
import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import ForceGraph2D, {
  type ForceGraphMethods,
  type NodeObject,
} from "react-force-graph-2d";
import {
  Activity,
  ArrowDownRight,
  ArrowUpRight,
  Check,
  ChevronDown,
  ChevronRight,
  CircleHelp,
  Copy,
  Download,
  ExternalLink,
  FileCode2,
  Filter,
  Focus,
  GitBranch,
  GitPullRequest,
  Layers3,
  LoaderCircle,
  Menu,
  Network,
  PanelRight,
  Play,
  Radar,
  Search,
  Settings2,
  ShieldAlert,
  Sparkles,
  Upload,
  X,
  Zap,
} from "lucide-react";
import { CypherPreview, ExplainPlan } from "./QueryView";

type Values = Record<string, any>;
type Entity = { id: string; label: string; properties: Values };
type Edge = {
  source: string;
  target: string;
  type: string;
  properties: Values;
};
type Seed = {
  schema_version: number;
  metadata: Values;
  nodes: Entity[];
  edges: Edge[];
  warnings: string[];
};
type Catalog = {
  id: string;
  repository: string;
  revision: string;
  description: string;
  path: string;
  nodes: number;
  bytes: number;
  advisories: Values;
};
type Mode = "impact" | "ghost" | "cves" | "pr";
type Result = Values & {
  subgraph?: { nodes: Entity[]; edges: Edge[]; truncated?: boolean };
};
type VisualNode = Entity & {
  x?: number;
  y?: number;
  fx?: number;
  fy?: number;
  __hitbox?: [number, number];
  __dot?: boolean;
};
type VisualLink = Omit<Edge, "source" | "target"> & {
  source: string | NodeObject<VisualNode>;
  target: string | NodeObject<VisualNode>;
};
const COLORS: Record<string, string> = {
  File: "#38bdf8",
  Symbol: "#38bdf8",
  Service: "#f59e0b",
  EnvVar: "#f59e0b",
  Endpoint: "#10b981",
  Contract: "#10b981",
  Package: "#a6b2c8",
  Vulnerability: "#ef6666",
  Commit: "#e879f9",
  Author: "#e879f9",
};
const MODES = [
  { id: "impact", label: "Impact", icon: Network },
  { id: "ghost", label: "Ghost coupling", icon: GitBranch },
  { id: "cves", label: "Advisories", icon: ShieldAlert },
  { id: "pr", label: "Diff gate", icon: GitPullRequest },
] as const;
const LAYERS = [
  { label: "Code", color: "#38bdf8", types: ["File", "Symbol"] },
  { label: "Configuration", color: "#f59e0b", types: ["Service", "EnvVar"] },
  { label: "Boundaries", color: "#10b981", types: ["Endpoint", "Contract"] },
  { label: "Dependencies", color: "#a6b2c8", types: ["Package"] },
  { label: "Advisories", color: "#ef6666", types: ["Vulnerability"] },
];
const compact = (id: string) => (id.length > 34 ? `…${id.slice(-33)}` : id);
const display = (node?: Entity) =>
  String(
    node?.properties.name ||
      node?.properties.path ||
      node?.id.split(":").slice(1).join(":") ||
      "",
  );
const escape = (value: string) =>
  value.replace(
    /[&<>"']/g,
    (char) =>
      ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" })[
        char
      ]!,
  );
const millis = (value: unknown) =>
  Number.isFinite(Number(value)) ? Number(value).toFixed(2) : "—";

class StudioClient {
  worker!: Worker;
  sequence = 0;
  pending = new Map<
    number,
    {
      resolve: (value: Result) => void;
      reject: (error: Error) => void;
      timer: ReturnType<typeof setTimeout>;
    }
  >();
  seed: Seed | null = null;
  stopped = false;
  recovering = false;
  constructor(private notify: (message: string) => void) {
    this.start();
  }
  start() {
    this.worker = new Worker(new URL("./relate.worker.ts", import.meta.url), {
      type: "module",
    });
    this.worker.onmessage = (event) => {
      const message = event.data;
      const pending = this.pending.get(message.id);
      this.pending.delete(message.id);
      if (pending) clearTimeout(pending.timer);
      if (message.ok) pending?.resolve(message.result);
      else {
        pending?.reject(
          new Error(
            message.error || "The engine could not complete this request.",
          ),
        );
        if (message.needsWorkerRestart) void this.recover();
      }
    };
    this.worker.onerror = (event) => {
      for (const pending of this.pending.values()) {
        clearTimeout(pending.timer);
        pending.reject(
          new Error(event.message || "The analysis worker stopped."),
        );
      }
      this.pending.clear();
      void this.recover();
    };
  }
  async recover() {
    if (this.recovering || this.stopped) return;
    this.recovering = true;
    this.notify("The engine stopped. Rebuilding this browser session…");
    for (const pending of this.pending.values()) {
      clearTimeout(pending.timer);
      pending.reject(new Error("The engine restarted; retry the action."));
    }
    this.pending.clear();
    this.worker.terminate();
    this.start();
    try {
      if (this.seed) await this.request("load", { seed: this.seed });
      this.notify(
        "Engine recovered. Your dataset is restored; retry the last action.",
      );
    } catch {
      this.notify("Engine recovery failed. Reload the dataset to try again.");
    }
    this.recovering = false;
  }
  request(op: string, payload: Values = {}): Promise<Result> {
    if (this.stopped)
      return Promise.reject(new Error("The engine session is closed."));
    const id = ++this.sequence;
    return new Promise((resolve, reject) => {
      const timer = setTimeout(() => {
        this.pending.delete(id);
        reject(
          new Error("Analysis exceeded 20 seconds. The engine is restarting."),
        );
        void this.recover();
      }, 20000);
      this.pending.set(id, { resolve, reject, timer });
      this.worker.postMessage({ id, op, ...payload });
    });
  }
  async load(seed: Seed) {
    const result = await this.request("load", { seed });
    this.seed = seed;
    return result;
  }
  close() {
    this.stopped = true;
    this.worker.terminate();
    for (const p of this.pending.values()) {
      clearTimeout(p.timer);
      p.reject(new Error("Session closed"));
    }
    this.pending.clear();
  }
}

export default function App() {
  const [catalog, setCatalog] = useState<Catalog[]>([]);
  const [repoId, setRepoId] = useState("llm-graph-builder");
  const [seed, setSeed] = useState<Seed | null>(null);
  const [selected, setSelected] = useState("");
  const [mode, setMode] = useState<Mode>("impact");
  const [hops, setHops] = useState(3);
  const [direction, setDirection] = useState("downstream");
  const [result, setResult] = useState<Result | null>(null);
  const [loading, setLoading] = useState(true);
  const [analyzing, setAnalyzing] = useState(false);
  const [hydration, setHydration] = useState(0);
  const [error, setError] = useState("");
  const [notice, setNotice] = useState("");
  const [railOpen, setRailOpen] = useState(false);
  const [inspectorOpen, setInspectorOpen] = useState(false);
  const [searchOpen, setSearchOpen] = useState(false);
  const [queryText, setQueryText] = useState("");
  const [searchResults, setSearchResults] = useState<Values[]>([]);
  const [searching, setSearching] = useState(false);
  const [searchCursor, setSearchCursor] = useState(0);
  const [activeTab, setActiveTab] = useState<"evidence" | "cypher" | "plan">(
    "evidence",
  );
  const [customQuery, setCustomQuery] = useState(
    "MATCH (n:Entity) RETURN labels(n) AS type, count(n) AS count ORDER BY count DESC",
  );
  const [customResult, setCustomResult] = useState<Result | null>(null);
  const [layers, setLayers] = useState<string[]>(
    LAYERS.map((layer) => layer.label),
  );
  const [showOverview, setShowOverview] = useState(false);
  const [hovered, setHovered] = useState("");
  const [changed, setChanged] = useState<string[]>([]);
  const [diffFilter, setDiffFilter] = useState("");
  const [infoOpen, setInfoOpen] = useState(false);
  const [retry, setRetry] = useState(0);
  const [catalogAttempt, setCatalogAttempt] = useState(0);
  const [size, setSize] = useState({ width: 600, height: 600 });
  const [reducedMotion, setReducedMotion] = useState(false);
  const client = useRef<StudioClient | null>(null);
  const generation = useRef(0);
  const analysis = useRef(0);
  const searchWasOpen = useRef(false);
  const stage = useRef<HTMLDivElement>(null);
  const graph = useRef<ForceGraphMethods<VisualNode, VisualLink> | undefined>(
    undefined,
  );
  const upload = useRef<HTMLInputElement>(null);
  const searchInput = useRef<HTMLInputElement>(null);
  const searchDialog = useRef<HTMLDivElement>(null);
  const searchButton = useRef<HTMLButtonElement>(null);
  const nodes = useMemo(
    () => new Map(seed?.nodes.map((node) => [node.id, node]) || []),
    [seed],
  );
  const entity = nodes.get(selected);
  const currentRepo = catalog.find((item) => item.id === repoId);
  const scenarios: Values[] = seed?.metadata.scenarios || [];
  const visibleResult = customResult || result;

  useEffect(() => {
    client.current = new StudioClient(setNotice);
    return () => client.current?.close();
  }, []);
  const activateSeed = useCallback(
    async (data: Seed, id: string, requestedVersion?: number) => {
      const version = requestedVersion ?? ++generation.current;
      if (version !== generation.current) return;
      analysis.current++;
      setLoading(true);
      setError("");
      const loaded = await client.current!.load(data);
      if (version !== generation.current) return;
      const normalized = {
        ...data,
        metadata: loaded.metadata ?? {},
        warnings: loaded.warnings ?? [],
      } as Seed;
      setResult(null);
      setCustomResult(null);
      setChanged([]);
      setHydration(Number(loaded.hydration_ms ?? loaded.wall_elapsed_ms ?? 0));
      setSeed(normalized);
      setRepoId(id);
      setLoading(false);
      setShowOverview(false);
      const first = normalized.metadata.scenarios?.[0];
      setSelected(
        first?.target ||
          data.nodes.find((node) => node.label === "EnvVar")?.id ||
          data.nodes.find((node) => node.label === "File")?.id ||
          data.nodes[0]?.id ||
          "",
      );
      setMode(first?.mode || "impact");
    },
    [],
  );
  const loadRepo = useCallback(
    async (item: Catalog) => {
      const version = ++generation.current;
      analysis.current++;
      setLoading(true);
      setError("");
      try {
        const response = await fetch(new URL(item.path, document.baseURI));
        if (!response.ok)
          throw new Error(`Dataset request failed (${response.status}).`);
        const data = await response.json();
        if (version !== generation.current) return;
        await activateSeed(data, item.id, version);
      } catch (caught) {
        if (version !== generation.current) return;
        setLoading(false);
        setError(String(caught instanceof Error ? caught.message : caught));
      }
    },
    [activateSeed],
  );
  useEffect(() => {
    let cancelled = false;
    setLoading(true);
    setError("");
    fetch(new URL("seeds/catalog.json", document.baseURI))
      .then((response) => {
        if (!response.ok)
          throw new Error("The demo catalog could not be loaded.");
        return response.json();
      })
      .then((items: Catalog[]) => {
        if (!Array.isArray(items) || !items.length)
          throw new Error(
            "The demo catalog is empty or invalid. Retry loading it.",
          );
        if (!cancelled) {
          setCatalog(items);
          if (items[0]) void loadRepo(items[0]);
        }
      })
      .catch((caught) => {
        if (!cancelled) {
          setError(caught.message);
          setLoading(false);
        }
      });
    return () => {
      cancelled = true;
    };
  }, [loadRepo, catalogAttempt]);
  useEffect(() => {
    const observer = new ResizeObserver((entries) => {
      const rect = entries[0]?.contentRect;
      if (rect) setSize({ width: rect.width, height: rect.height });
    });
    if (stage.current) observer.observe(stage.current);
    return () => observer.disconnect();
  }, []);
  useEffect(() => {
    const preference = matchMedia("(prefers-reduced-motion: reduce)");
    setReducedMotion(preference.matches);
    const changed = () => setReducedMotion(preference.matches);
    preference.addEventListener("change", changed);
    return () => preference.removeEventListener("change", changed);
  }, []);
  useEffect(() => {
    function key(event: KeyboardEvent) {
      if ((event.metaKey || event.ctrlKey) && event.key === "k") {
        event.preventDefault();
        setSearchOpen((value) => !value);
      }
      if (event.key === "Escape") {
        setSearchOpen(false);
        setRailOpen(false);
        setInspectorOpen(false);
        setInfoOpen(false);
      }
    }
    window.addEventListener("keydown", key);
    return () => window.removeEventListener("keydown", key);
  }, []);
  useEffect(() => {
    if (searchOpen) setTimeout(() => searchInput.current?.focus(), 0);
    else if (searchWasOpen.current) searchButton.current?.focus();
    searchWasOpen.current = searchOpen;
  }, [searchOpen]);
  useEffect(() => {
    if (!notice) return;
    const timer = setTimeout(() => setNotice(""), 8000);
    return () => clearTimeout(timer);
  }, [notice]);
  useEffect(() => {
    if (!seed || loading || !selected || mode === "pr") return;
    let live = true;
    const version = ++analysis.current;
    setAnalyzing(true);
    setCustomResult(null);
    const op = mode === "ghost" ? "ghosts" : mode;
    client
      .current!.request(op, { entities: [selected], hops, direction })
      .then((value) => {
        if (live && version === analysis.current) {
          setResult(value);
          setAnalyzing(false);
        }
      })
      .catch((caught) => {
        if (live && version === analysis.current) {
          setError(caught.message);
          setAnalyzing(false);
        }
      });
    return () => {
      live = false;
    };
  }, [seed, loading, selected, mode, hops, direction, retry]);
  useEffect(() => {
    if (!searchOpen || !seed) return;
    let live = true;
    const timer = setTimeout(() => {
      if (!queryText.trim()) {
        setSearchResults([]);
        setSearching(false);
        return;
      }
      setSearching(true);
      client
        .current!.request("search", { query: queryText, limit: 15 })
        .then((value) => {
          if (live) {
            setSearchResults(value.matches || []);
            setSearchCursor(0);
            setSearching(false);
          }
        })
        .catch((caught) => {
          if (live) {
            setError(caught.message);
            setSearching(false);
          }
        });
    }, 170);
    return () => {
      live = false;
      clearTimeout(timer);
    };
  }, [queryText, searchOpen, seed]);
  const choose = (id: string, nextMode: Mode = "impact") => {
    setError("");
    setSelected(id);
    setMode(nextMode);
    setCustomResult(null);
    setShowOverview(false);
    setRailOpen(false);
  };
  const closeSearch = () => {
    setSearchOpen(false);
    searchButton.current?.focus();
  };
  const copy = async (text: string) => {
    try {
      await navigator.clipboard.writeText(text);
      setNotice("Copied to clipboard.");
    } catch {
      setNotice("Clipboard access is unavailable in this browser.");
    }
  };
  const importFile = async (file?: File) => {
    if (!file) return;
    const version = ++generation.current;
    try {
      if (file.size > 8_000_000)
        throw new Error("Choose a seed smaller than 8 MB.");
      await activateSeed(JSON.parse(await file.text()), "custom", version);
      if (version === generation.current)
        setNotice(
          `${file.name} loaded locally. Its data stays in this browser.`,
        );
    } catch (caught) {
      if (version !== generation.current) return;
      setLoading(false);
      setError(caught instanceof Error ? caught.message : String(caught));
    }
  };
  const audit = async () => {
    if (!changed.length) return;
    setSelected(changed[0]);
    setAnalyzing(true);
    setError("");
    setCustomResult(null);
    const version = ++analysis.current;
    try {
      const value = await client.current!.request("impact", {
        entities: changed,
        hops,
        direction: "downstream",
      });
      if (version === analysis.current) setResult(value);
    } catch (caught) {
      setError(caught instanceof Error ? caught.message : String(caught));
    } finally {
      if (version === analysis.current) setAnalyzing(false);
    }
  };
  const runQuery = async () => {
    const version = ++analysis.current;
    setAnalyzing(true);
    setError("");
    try {
      const value = await client.current!.request("query", {
        query: customQuery,
        params: {},
      });
      if (version !== analysis.current) return;
      setCustomResult(value);
      const problem = value.envelope?.error;
      if (problem)
        setError(
          typeof problem === "string"
            ? problem
            : problem.message || JSON.stringify(problem),
        );
      setActiveTab("cypher");
    } catch (caught) {
      if (version === analysis.current)
        setError(caught instanceof Error ? caught.message : String(caught));
    } finally {
      if (version === analysis.current) setAnalyzing(false);
    }
  };
  const graphData = useMemo(() => {
    const subgraph = showOverview
      ? {
          nodes:
            seed?.nodes
              .filter(
                (node) => !["Symbol", "Author", "Commit"].includes(node.label),
              )
              .slice(0, 250) || [],
          edges: seed?.edges || [],
        }
      : visibleResult?.subgraph;
    let entries: Entity[] = subgraph?.nodes || (entity ? [entity] : []);
    const allowed = new Set(
      LAYERS.filter((layer) => layers.includes(layer.label)).flatMap(
        (layer) => layer.types,
      ),
    );
    entries = entries
      .filter((node) => allowed.has(node.label) || node.id === selected)
      .slice(0, showOverview ? 250 : 110);
    const ids = new Set(entries.map((node) => node.id));
    const links: VisualLink[] = (subgraph?.edges || [])
      .filter((edge: Edge) => ids.has(edge.source) && ids.has(edge.target))
      .map((edge: Edge) => ({ ...edge }));
    const visual: VisualNode[] = entries.map((node, index) => ({
      ...node,
      x:
        node.id === selected
          ? 0
          : Math.cos(index * 2.39996) * (90 + Math.sqrt(index) * 32),
      y:
        node.id === selected
          ? 0
          : Math.sin(index * 2.39996) * (90 + Math.sqrt(index) * 32),
    }));
    return { nodes: visual, links };
  }, [visibleResult, seed, selected, entity, layers, showOverview]);
  const fitGraph = useCallback(() => {
    const current = graph.current;
    const bounds = current?.getGraphBbox();
    if (!current || !bounds) return;
    const zoom = Math.min(
      1.25,
      Math.max(
        0.25,
        Math.min(
          (size.width - 100) / (bounds.x[1] - bounds.x[0] + 230),
          (size.height - 220) / (bounds.y[1] - bounds.y[0] + 110),
        ),
      ),
    );
    const duration = reducedMotion ? 0 : 350;
    current.centerAt(
      (bounds.x[0] + bounds.x[1]) / 2,
      (bounds.y[0] + bounds.y[1]) / 2 - 25 / zoom,
      duration,
    );
    current.zoom(zoom, duration);
  }, [size, reducedMotion]);
  useEffect(() => {
    graph.current?.d3Force("link")?.distance?.(180);
    graph.current?.d3Force("charge")?.strength?.(-650);
    const timer = setTimeout(fitGraph, 600);
    return () => clearTimeout(timer);
  }, [graphData, fitGraph]);
  const drawNode = (
    node: NodeObject<VisualNode>,
    context: CanvasRenderingContext2D,
    scale: number,
  ) => {
    const color = COLORS[node.label] || "#a5b2c8";
    const chosen = node.id === selected || node.id === hovered;
    const name = display(node);
    const label = graphLabel(name, node.label === "File");
    const x = node.x || 0;
    const y = node.y || 0;
    context.font = `500 ${11 / Math.max(scale, 0.65)}px "JetBrains Mono Variable", monospace`;
    node.__dot = scale < 0.65 && !chosen;
    if (node.__dot) {
      const radius = 5 / Math.max(scale, 0.4);
      node.__hitbox = [radius * 2, radius * 2];
      context.beginPath();
      context.arc(x, y, 5 / Math.max(scale, 0.4), 0, Math.PI * 2);
      context.fillStyle = color;
      context.fill();
      return;
    }
    const width = context.measureText(label).width + 31;
    const height = 29;
    node.__hitbox = [width, height];
    context.beginPath();
    context.roundRect(x - width / 2, y - height / 2, width, height, 6);
    context.fillStyle = chosen ? "#20313d" : "#141c25";
    context.shadowColor = color;
    context.shadowBlur = node.id === hovered ? 10 : 0;
    context.fill();
    context.lineWidth = chosen ? 1.8 : 0.8;
    context.strokeStyle = chosen ? "#edf7ff" : `${color}80`;
    context.stroke();
    context.fillStyle = color;
    context.beginPath();
    context.arc(x - width / 2 + 12, y, 3, 0, Math.PI * 2);
    context.fill();
    context.fillStyle = chosen ? "#ffffff" : "#d9e5f4";
    context.textAlign = "left";
    context.textBaseline = "middle";
    context.fillText(label, x - width / 2 + 21, y + 0.5);
    context.shadowBlur = 0;
  };
  const pointerNode = (
    node: NodeObject<VisualNode>,
    color: string,
    context: CanvasRenderingContext2D,
  ) => {
    if (!node.__hitbox) return;
    const [width, height] = node.__hitbox;
    context.fillStyle = color;
    if (node.__dot) {
      context.beginPath();
      context.arc(node.x || 0, node.y || 0, width / 2, 0, Math.PI * 2);
      context.fill();
    } else {
      context.beginPath();
      context.roundRect(
        (node.x || 0) - width / 2,
        (node.y || 0) - height / 2,
        width,
        height,
        6,
      );
      context.fill();
    }
  };
  const sourceUrl = useMemo(() => {
    if (!entity || !seed) return null;
    const base = seed.metadata.demo?.url;
    const revision = seed.metadata.demo?.revision;
    const file =
      entity.properties.file ||
      (entity.label === "File" ? entity.properties.path : null);
    if (
      typeof base !== "string" ||
      !base.startsWith("https://github.com/") ||
      !revision ||
      typeof file !== "string" ||
      !seed.nodes.some((node) => node.id === `File:${file}`)
    )
      return null;
    return `${base}/blob/${encodeURIComponent(revision)}/${file.split("/").map(encodeURIComponent).join("/")}#L${entity.properties.start_line || 1}`;
  }, [entity, seed]);
  const files = useMemo(
    () => seed?.nodes.filter((node) => node.label === "File") || [],
    [seed],
  );
  const filteredFiles = files
    .filter((node) =>
      display(node).toLowerCase().includes(diffFilter.toLowerCase()),
    )
    .slice(0, 100);
  const affected: Values[] = result?.affected || [];
  const impactedFiles = new Set(affected.map((item) => item.id));
  if (entity?.label === "File") impactedFiles.add(entity.id);
  if (typeof entity?.properties.file === "string")
    impactedFiles.add(`File:${entity.properties.file}`);
  const associations = new Map<string, Set<string>>();
  for (const edge of seed?.edges || []) {
    const other = impactedFiles.has(edge.source)
      ? edge.target
      : impactedFiles.has(edge.target)
        ? edge.source
        : "";
    if (
      !["Service", "Endpoint", "Contract"].includes(
        nodes.get(other)?.label || "",
      )
    )
      continue;
    if (!associations.has(other)) associations.set(other, new Set());
    associations.get(other)!.add(edge.type);
  }
  const boundaryGroups = [
    { title: "Services", labels: ["Service"] },
    { title: "Endpoints & contracts", labels: ["Endpoint", "Contract"] },
  ].map((group) => ({
    ...group,
    entities: [...associations].filter(([id]) =>
      group.labels.includes(nodes.get(id)?.label || ""),
    ),
  }));
  const highlightRow = (id: string) => ({
    onMouseEnter: () => setHovered(id),
    onMouseLeave: () => setHovered(""),
    onFocus: () => setHovered(id),
    onBlur: () => setHovered(""),
  });
  const affectedSymbols: Values[] = result?.affected_symbols || [];
  const ghosts: Values[] = result?.co_change_warnings || result?.pairs || [];
  const findings: Values[] = result?.findings || [];
  const tests: string[] = result?.suggested_tests || [];
  const query =
    visibleResult?.query || "MATCH (n:Entity) RETURN count(n) AS entities";
  const params = visibleResult?.params || {};
  const telemetry = visibleResult?.envelope || {};
  const elapsed = visibleResult?.engine_elapsed_ms ?? telemetry.elapsed_ms;
  const terminal = visibleResult?.plan || {};

  return (
    <div
      className="application"
      onDragOver={(event) => event.preventDefault()}
      onDrop={(event) => {
        event.preventDefault();
        void importFile(event.dataTransfer.files[0]);
      }}
    >
      <header className="appbar">
        <div className="brand">
          <Radar size={25} strokeWidth={1.7} />
          <span>
            BlastRadius<span className="brand-studio"> Studio</span>
          </span>
          <span className="beta">LOCAL</span>
        </div>
        <div className="repo-control">
          <GitBranch size={15} />
          <label className="sr-only" htmlFor="repository">
            Repository
          </label>
          <select
            id="repository"
            value={repoId}
            disabled={loading}
            onChange={(event) => {
              const item = catalog.find((row) => row.id === event.target.value);
              if (item) void loadRepo(item);
            }}
          >
            {repoId === "custom" && (
              <option value="custom">Local imported graph</option>
            )}
            {catalog.map((item) => (
              <option key={item.id} value={item.id}>
                {item.repository}
              </option>
            ))}
          </select>
          <ChevronDown size={13} />
        </div>
        <button
          ref={searchButton}
          className="search-launch"
          aria-label="Search the code graph"
          onClick={() => setSearchOpen(true)}
          disabled={!seed || loading}
        >
          <Search size={16} />
          <span>Find an entity or intent</span>
          <kbd>⌘ K</kbd>
        </button>
        <div className="appbar-actions">
          <button
            className="icon-button"
            aria-label="Import a local JSON seed"
            title="Import a local JSON seed"
            onClick={() => upload.current?.click()}
          >
            <Upload size={17} />
          </button>
          <button
            className="icon-button"
            aria-label="Dataset details and coverage"
            onClick={() => setInfoOpen((value) => !value)}
          >
            <CircleHelp size={17} />
          </button>
        </div>
        <input
          ref={upload}
          type="file"
          accept=".json,application/json"
          className="sr-only"
          tabIndex={-1}
          aria-hidden="true"
          aria-label="Choose graph seed"
          onChange={(event) => {
            const file = event.target.files?.[0];
            event.currentTarget.value = "";
            void importFile(file);
          }}
        />
      </header>
      <div className="workspace">
        <aside
          className={`rail ${railOpen ? "mobile-open" : ""}`}
          aria-label="Scenarios and graph filters"
        >
          <div className="rail-heading">
            <h2>Explore a change</h2>
            <button
              className="icon-button mobile-only"
              aria-label="Close scenarios"
              onClick={() => setRailOpen(false)}
            >
              <X size={16} />
            </button>
          </div>
          <p className="rail-intro">
            One repository. Connections your imports don’t show.
          </p>
          <div className="scenario-list">
            {scenarios.map((scenario, index) => (
              <button
                key={`${scenario.target}-${index}`}
                className={`scenario ${selected === scenario.target && mode === scenario.mode ? "active" : ""}`}
                onClick={() => choose(scenario.target, scenario.mode)}
              >
                <span className="scenario-symbol">
                  {scenario.mode === "ghost" ? (
                    <GitBranch size={16} />
                  ) : scenario.mode === "cves" ? (
                    <ShieldAlert size={16} />
                  ) : scenario.target.startsWith("EnvVar:") ? (
                    <Settings2 size={16} />
                  ) : (
                    <ArrowDownRight size={16} />
                  )}
                </span>
                <span>
                  <strong>{scenario.title}</strong>
                  <small>
                    {scenario.mode === "ghost"
                      ? "Historical evidence"
                      : scenario.mode === "cves"
                        ? "Observed exposure paths"
                        : scenario.target.startsWith("EnvVar:")
                          ? "Configuration ripple"
                          : "Across a runtime boundary"}
                  </small>
                </span>
                <ChevronRight size={14} />
              </button>
            ))}
          </div>
          <div className="rail-section">
            <h3>
              <Layers3 size={14} /> Graph layers
            </h3>
            {LAYERS.map((layer) => (
              <label className="layer" key={layer.label}>
                <span
                  className="layer-dot"
                  style={{ background: layer.color }}
                />
                <span>{layer.label}</span>
                <input
                  type="checkbox"
                  checked={layers.includes(layer.label)}
                  onChange={() =>
                    setLayers((values) =>
                      values.includes(layer.label)
                        ? values.filter((value) => value !== layer.label)
                        : [...values, layer.label],
                    )
                  }
                />
              </label>
            ))}
          </div>
          {mode === "pr" ? (
            <div className="rail-section diff-files">
              <h3>
                <FileCode2 size={14} /> Changed files{" "}
                <span>{changed.length}</span>
              </h3>
              <input
                className="field"
                placeholder="Filter files…"
                aria-label="Filter diff files"
                value={diffFilter}
                onChange={(event) => setDiffFilter(event.target.value)}
              />
              <div className="file-checks">
                {filteredFiles.map((node) => (
                  <label key={node.id} title={display(node)}>
                    <input
                      type="checkbox"
                      checked={changed.includes(node.id)}
                      onChange={() =>
                        setChanged((values) =>
                          values.includes(node.id)
                            ? values.filter((value) => value !== node.id)
                            : [...values, node.id],
                        )
                      }
                    />
                    <span>{compact(display(node))}</span>
                  </label>
                ))}
              </div>
              <button
                className="primary-button"
                disabled={!changed.length || analyzing}
                onClick={() => void audit()}
              >
                <Play size={14} /> Audit selected files
              </button>
              <button
                className="quiet-button"
                onClick={() => {
                  const file =
                    files.find((node) => node.id === selected) ||
                    files.find((node) =>
                      node.properties.path?.includes("score"),
                    ) ||
                    files[0];
                  if (file) setChanged([file.id]);
                }}
              >
                Load example diff
              </button>
            </div>
          ) : (
            <div className="rail-section engine-card">
              <div className="engine-label">
                <span className={`status-dot ${loading ? "pending" : ""}`} />
                <strong>Relate WASM</strong>
                <span>1.0.1</span>
              </div>
              <p>
                Queries execute in this browser. Your imported source graph
                stays here.
              </p>
              <dl>
                <div>
                  <dt>Hydration</dt>
                  <dd>
                    {hydration ? `${millis(hydration)} ms` : "Initializing"}
                  </dd>
                </div>
                <div>
                  <dt>Graph entities</dt>
                  <dd>{seed?.nodes.length.toLocaleString() || "—"}</dd>
                </div>
              </dl>
            </div>
          )}
          <div className="rail-bottom">
            <button
              className="quiet-button"
              onClick={() => upload.current?.click()}
            >
              <Upload size={14} /> Load your own graph
            </button>
            <a
              href="https://github.com/James-Begin/BlastRadius"
              target="_blank"
              rel="noreferrer"
            >
              CLI & agent tools <ArrowUpRight size={13} />
            </a>
          </div>
        </aside>
        <main className="stage-area">
          <div className="modebar">
            <button
              className="icon-button mobile-only"
              aria-label="Open scenarios"
              onClick={() => setRailOpen((value) => !value)}
            >
              <Menu size={18} />
            </button>
            <nav className="mode-tabs" aria-label="Analysis mode">
              {MODES.map((item) => (
                <button
                  key={item.id}
                  aria-pressed={mode === item.id}
                  aria-label={item.label}
                  className={mode === item.id ? "selected" : ""}
                  onClick={() => {
                    setError("");
                    setMode(item.id);
                    if (item.id === "ghost" && entity?.label !== "File") {
                      const target =
                        scenarios.find((scenario) => scenario.mode === "ghost")
                          ?.target ||
                        seed?.edges.find(
                          (edge) => edge.type === "CO_CHANGED_WITH",
                        )?.source;
                      if (target) setSelected(target);
                    }
                    setCustomResult(null);
                  }}
                >
                  <item.icon size={15} />
                  {item.id === "ghost" ? (
                    <>
                      <span className="mode-full" aria-hidden="true">
                        Ghost coupling
                      </span>
                      <span className="mode-short" aria-hidden="true">
                        Ghost
                      </span>
                    </>
                  ) : (
                    <span>{item.label}</span>
                  )}
                </button>
              ))}
            </nav>
            <button
              className="icon-button inspector-toggle"
              aria-label="Toggle evidence inspector"
              onClick={() => setInspectorOpen((value) => !value)}
            >
              <PanelRight size={17} />
            </button>
          </div>
          <div className="canvas-stage" ref={stage}>
            <div className="canvas-title">
              <h1>
                {mode === "ghost"
                  ? "The hidden connections"
                  : mode === "cves"
                    ? "Follow the exposure path"
                    : mode === "pr"
                      ? "What else needs to change?"
                      : display(entity) || "Explore the blast radius"}
              </h1>
              <p>
                {mode === "ghost"
                  ? "Co-change is a signal to investigate, not a dependency."
                  : mode === "cves"
                    ? "Observed static paths, with uncertainty preserved."
                    : mode === "pr"
                      ? "Choose files on the left, then audit their neighborhood."
                      : "Select a node to follow its impact across the stack."}
              </p>
            </div>
            {loading ? (
              <div className="stage-status" role="status">
                <LoaderCircle size={30} className="spin" />
                <strong>Building your local graph</strong>
                <p>Loading Relate WASM and the repository snapshot…</p>
              </div>
            ) : (
              <ForceGraph2D<VisualNode, VisualLink>
                ref={graph}
                width={size.width}
                height={size.height}
                graphData={graphData}
                backgroundColor="rgba(0,0,0,0)"
                nodeCanvasObject={drawNode}
                nodePointerAreaPaint={pointerNode}
                nodeLabel={(node) => escape(display(node))}
                linkLabel={(link) =>
                  escape(`${link.type}: ${link.properties?.evidence || ""}`)
                }
                linkColor={(link) =>
                  link.type === "CO_CHANGED_WITH"
                    ? "#b65cc9"
                    : link.type === "AFFECTS"
                      ? "#d65364"
                      : "#3a5164"
                }
                linkLineDash={(link) =>
                  link.type === "CO_CHANGED_WITH" ? [5, 5] : null
                }
                linkWidth={(link) =>
                  link.type === "CO_CHANGED_WITH" ? 1.6 : 1.1
                }
                linkCurvature={(link) =>
                  link.type === "CO_CHANGED_WITH" ? 0.17 : 0
                }
                linkDirectionalArrowLength={4}
                linkDirectionalArrowRelPos={0.8}
                linkDirectionalParticles={reducedMotion ? 0 : 1}
                linkDirectionalParticleWidth={1.5}
                linkDirectionalParticleSpeed={0.002}
                nodeRelSize={6}
                minZoom={0.2}
                maxZoom={5}
                d3AlphaDecay={0.06}
                d3VelocityDecay={0.45}
                warmupTicks={100}
                cooldownTicks={70}
                onNodeClick={(node) => choose(String(node.id))}
                onLinkClick={(link) => {
                  const source =
                    typeof link.source === "object"
                      ? link.source.id
                      : link.source;
                  if (source) {
                    setSelected(String(source));
                    setInspectorOpen(true);
                  }
                }}
              />
            )}
            {!loading && graphData.nodes.length === 0 && !error && (
              <div className="stage-status">
                <Network size={28} />
                <strong>No connections in this view</strong>
                <p>
                  Enable another layer, choose a scenario, or inspect the full
                  map.
                </p>
              </div>
            )}
            {analyzing && (
              <div className="analysis-status" role="status">
                <LoaderCircle size={14} className="spin" /> Running Cypher
              </div>
            )}
            {error && (
              <div className="error-banner" role="alert">
                <ShieldAlert size={18} />
                <div>
                  <strong>Analysis needs attention</strong>
                  <p>{error}</p>
                  <button
                    onClick={() => {
                      setError("");
                      if (!seed && !currentRepo)
                        setCatalogAttempt((value) => value + 1);
                      else if (!seed && currentRepo) void loadRepo(currentRepo);
                      else setRetry((value) => value + 1);
                    }}
                  >
                    Retry analysis
                  </button>
                </div>
                <button
                  className="icon-button"
                  aria-label="Dismiss error"
                  onClick={() => setError("")}
                >
                  <X size={15} />
                </button>
              </div>
            )}
            <div className="canvas-controls">
              <div className="hops-control">
                <span>Hops</span>
                {[1, 2, 3, 4, 5].map((value) => (
                  <button
                    key={value}
                    aria-label={`${value} hop${value === 1 ? "" : "s"}`}
                    aria-pressed={hops === value}
                    className={hops === value ? "selected" : ""}
                    onClick={() => {
                      setError("");
                      setHops(value);
                    }}
                  >
                    {value}
                  </button>
                ))}
              </div>
              <div className="control-divider" />
              <label className="direction">
                <span className="sr-only">Dependency direction</span>
                <select
                  value={direction}
                  onChange={(event) => {
                    setError("");
                    setDirection(event.target.value);
                  }}
                >
                  <option value="downstream">Downstream impact</option>
                  <option value="upstream">Upstream dependencies</option>
                  <option value="both">Both directions</option>
                </select>
              </label>
              <button
                className="icon-button"
                aria-label="Center graph"
                title="Center graph"
                onClick={fitGraph}
              >
                <Focus size={17} />
              </button>
              <button
                className={`icon-button ${showOverview ? "active" : ""}`}
                aria-label={
                  showOverview
                    ? "Show focused graph"
                    : "Show repository overview"
                }
                title={
                  showOverview
                    ? "Focus neighborhood"
                    : "Repository overview (250 nodes)"
                }
                onClick={() => setShowOverview((value) => !value)}
              >
                <Filter size={16} />
              </button>
            </div>
            <div className="canvas-caption">
              <span>{graphData.nodes.length} visible entities</span>
              <span>Drag to arrange · scroll to zoom</span>
            </div>
          </div>
        </main>
        <aside
          className={`inspector ${inspectorOpen ? "mobile-open" : ""}`}
          aria-label="Evidence and engine inspector"
        >
          <div className="inspector-top">
            <div className="selection-heading">
              <span
                className="entity-badge"
                style={{ color: COLORS[entity?.label || "File"] }}
              >
                {entity?.label || "Graph"}
              </span>
              <button
                className="icon-button mobile-only"
                aria-label="Close inspector"
                onClick={() => setInspectorOpen(false)}
              >
                <X size={16} />
              </button>
              <button
                className="icon-button"
                aria-label="Copy entity id"
                onClick={() => void copy(selected)}
              >
                <Copy size={14} />
              </button>
            </div>
            <h2 title={selected}>{display(entity) || "Select an entity"}</h2>
            <p className="entity-path">{entity?.properties.file || selected}</p>
            {entity?.properties.database_services && (
              <p className="coverage-note">
                Database scope:{" "}
                {entity.properties.database_services.join(" / ")}
              </p>
            )}
            {sourceUrl && (
              <a
                className="source-link"
                href={sourceUrl}
                target="_blank"
                rel="noreferrer"
              >
                View pinned source <ExternalLink size={12} />
              </a>
            )}
            <div className="scoreline">
              {mode === "cves" ? (
                <>
                  <div>
                    <strong className="red">
                      {result?.counts?.reachable ?? "—"}
                    </strong>
                    <span>Observed paths</span>
                  </div>
                  <div>
                    <strong>{result?.counts?.unknown ?? "—"}</strong>
                    <span>Unknown</span>
                  </div>
                  <div>
                    <strong>{result?.counts?.not_observed ?? "—"}</strong>
                    <span>Not observed</span>
                  </div>
                </>
              ) : (
                <>
                  <div>
                    <strong>{affected.length}</strong>
                    <span>Affected files</span>
                  </div>
                  <div>
                    <strong className="magenta">{ghosts.length}</strong>
                    <span>Ghost warnings</span>
                  </div>
                  <div>
                    <strong>{tests.length}</strong>
                    <span>Test files</span>
                  </div>
                </>
              )}
            </div>
            {(entity?.properties.loc !== undefined ||
              entity?.properties.churn_90d !== undefined) && (
              <div className="file-facts">
                {entity?.properties.loc !== undefined && (
                  <span>{entity.properties.loc} LOC</span>
                )}
                {entity?.properties.churn_90d !== undefined && (
                  <span>{entity.properties.churn_90d} changes / 90d</span>
                )}
                {entity?.properties.author_count !== undefined && (
                  <span>{entity.properties.author_count} authors</span>
                )}
              </div>
            )}
            {entity?.properties.author_count === 1 &&
              Number(entity.properties.churn_90d) >= 10 && (
                <p className="ownership-warning">
                  <ShieldAlert size={13} /> Single author in the indexed 90-day
                  history. Review ownership before changing this file.
                </p>
              )}
          </div>
          <div
            className="inspector-tabs"
            role="tablist"
            aria-label="Inspector view"
          >
            {(["evidence", "cypher", "plan"] as const).map((tab) => (
              <button
                key={tab}
                role="tab"
                aria-selected={activeTab === tab}
                onClick={() => setActiveTab(tab)}
              >
                {tab === "plan"
                  ? "EXPLAIN"
                  : tab === "cypher"
                    ? "Cypher"
                    : "Evidence"}
              </button>
            ))}
          </div>
          <div className="inspector-content">
            {visibleResult?.truncated && (
              <p className="coverage-note" role="status">
                Impact results reached the browser limit and are partial. Narrow
                the selection or use the native CLI for a larger result bound.
              </p>
            )}
            {visibleResult?.subgraph?.truncated && (
              <p className="coverage-note" role="status">
                Canvas preview limited to 100 entities and 800 relationships.
                The evidence list may contain more results.
              </p>
            )}
            {activeTab === "evidence" && (
              <>
                {mode === "cves" ? (
                  <>
                    <p className="coverage-note">
                      A reachable import path is evidence of potential exposure.
                      It does not prove exploitability. “Not observed” does not
                      mean safe.
                    </p>
                    {findings.length ? (
                      findings.slice(0, 80).map((finding, index) => (
                        <details
                          className="finding"
                          key={`${finding.package_id}-${finding.advisory_id}-${index}`}
                        >
                          <summary>
                            <span className={`state-dot ${finding.state}`} />
                            <span>
                              <strong>
                                {finding.advisory_id || finding.cve_id}
                              </strong>
                              <small>
                                {finding.package}@{finding.version}
                              </small>
                            </span>
                            <span className={`finding-state ${finding.state}`}>
                              {finding.state.replace("_", " ")}
                            </span>
                          </summary>
                          <p>{finding.summary}</p>
                          <div className="finding-meta">
                            <span>
                              {finding.severity}{" "}
                              {Number(finding.cvss) >= 0 ? finding.cvss : ""}
                            </span>
                            <span>
                              Fixed:{" "}
                              {finding.fixed_versions?.join(", ") ||
                                "Not reported"}
                            </span>
                          </div>
                          <pre>
                            {(finding.evidence?.nodes || []).join("\n↓\n")}
                          </pre>
                          <button
                            className="quiet-button"
                            onClick={() =>
                              choose(
                                finding.vulnerability_id ||
                                  `Vulnerability:${finding.advisory_id}`,
                              )
                            }
                          >
                            Inspect graph path <ArrowUpRight size={12} />
                          </button>
                        </details>
                      ))
                    ) : (
                      <div className="empty-inspector">
                        <ShieldAlert size={23} />
                        <p>No advisory records in this snapshot.</p>
                        <small>
                          {seed?.metadata.osv?.complete
                            ? "The scanned package snapshot returned no advisories."
                            : "Inspect scan coverage before drawing conclusions."}
                        </small>
                      </div>
                    )}
                  </>
                ) : (
                  <>
                    {boundaryGroups
                      .filter((group) => group.entities.length)
                      .map((group) => (
                        <details
                          className="evidence-section boundary-group"
                          key={group.title}
                        >
                          <summary>
                            {group.title} <span>{group.entities.length}</span>
                          </summary>
                          <p className="coverage-note">
                            Direct graph associations with the selected or
                            affected source files.
                          </p>
                          {group.entities
                            .slice(0, 80)
                            .map(([id, relationships]) => (
                              <button
                                className="entity-row"
                                key={id}
                                {...highlightRow(id)}
                                onClick={() => choose(id)}
                              >
                                <span
                                  className="layer-dot"
                                  style={{
                                    background: COLORS[nodes.get(id)!.label],
                                  }}
                                />
                                <span>
                                  {display(nodes.get(id))}
                                  <small>
                                    {[...relationships].join(" · ")}
                                  </small>
                                </span>
                              </button>
                            ))}
                        </details>
                      ))}
                    {affected.length > 0 && (
                      <section className="evidence-section">
                        <h3>
                          Source file paths <span>{affected.length}</span>
                        </h3>
                        {affected.map((item) => (
                          <details
                            className="path-item"
                            key={item.id}
                            {...highlightRow(item.id)}
                          >
                            <summary>
                              <FileCode2 size={14} />
                              <span title={item.path}>
                                {compact(item.path)}
                              </span>
                              <small>{item.hops}h</small>
                            </summary>
                            {(item.evidence || []).map(
                              (step: Values, index: number) => (
                                <div className="evidence-step" key={index}>
                                  <span>{step.kind || step.type}</span>
                                  <p>
                                    {step.evidence ||
                                      `${step.source} → ${step.target}`}
                                  </p>
                                  <small>
                                    {step.file}
                                    {step.line ? `:${step.line}` : ""}
                                  </small>
                                </div>
                              ),
                            )}
                            <button
                              className="quiet-button"
                              onClick={() => choose(item.id)}
                            >
                              Focus this file <ArrowUpRight size={12} />
                            </button>
                          </details>
                        ))}
                      </section>
                    )}
                    {ghosts.length > 0 && (
                      <section className="evidence-section">
                        <h3>
                          <GitBranch size={14} /> Hidden co-change{" "}
                          <span>{ghosts.length}</span>
                        </h3>
                        {ghosts.slice(0, 40).map((pair, index) => {
                          const evidence =
                            pair.evidence || pair.properties || pair;
                          return (
                            <details
                              className="ghost-item"
                              key={index}
                              {...highlightRow(
                                pair.id ||
                                  pair.target_id ||
                                  `File:${pair.partner || pair.target || ""}`,
                              )}
                            >
                              <summary>
                                <span>
                                  {compact(
                                    pair.partner ||
                                      pair.target ||
                                      pair.source ||
                                      "Associated file",
                                  )}
                                </span>
                                <strong>
                                  {Math.round((evidence.confidence || 0) * 100)}
                                  %
                                </strong>
                              </summary>
                              <p>
                                {pair.source} ↔ {pair.partner || pair.target}
                              </p>
                              <dl>
                                <div>
                                  <dt>Shared commits</dt>
                                  <dd>
                                    {evidence.shared_commits ??
                                      evidence.support ??
                                      "—"}
                                  </dd>
                                </div>
                                <div>
                                  <dt>Jaccard similarity</dt>
                                  <dd>
                                    {Number(evidence.jaccard || 0).toFixed(2)}
                                  </dd>
                                </div>
                              </dl>
                              {pair.author_evidence?.available ? (
                                <>
                                  <p>
                                    Author overlap:{" "}
                                    {Math.round(
                                      pair.author_evidence.overlap * 100,
                                    )}
                                    % · primary authors{" "}
                                    {pair.author_evidence.primary_overlap
                                      ? "overlap"
                                      : "differ"}
                                    .
                                  </p>
                                  <p>
                                    Shared authors:{" "}
                                    {pair.author_evidence.shared_authors?.join(
                                      ", ",
                                    ) ||
                                      pair.author_evidence.shared_author_count}
                                    .
                                  </p>
                                  {!pair.author_evidence.complete && (
                                    <p className="coverage-note">
                                      Some author metadata was unavailable in
                                      this history window.
                                    </p>
                                  )}
                                </>
                              ) : (
                                <p className="coverage-note">
                                  Author overlap was not included in this
                                  snapshot.
                                </p>
                              )}
                              {pair.sample_commits?.map((commit: Values) => (
                                <p key={commit.sha}>
                                  <code>{commit.sha.slice(0, 12)}</code>{" "}
                                  {commit.subject}
                                </p>
                              ))}
                              <code>
                                {evidence.last_sha?.slice(0, 12) ||
                                  "No sample commit"}
                              </code>
                              <p className="coverage-note">
                                Association in the indexed history window; no
                                static dependency path was found.
                              </p>
                            </details>
                          );
                        })}
                      </section>
                    )}
                    {tests.length > 0 && (
                      <section className="evidence-section">
                        <h3>
                          <Check size={14} /> Suggested tests
                        </h3>
                        {tests.map((file) => (
                          <button
                            className="test-file"
                            key={file}
                            {...highlightRow(`File:${file}`)}
                            onClick={() => choose(`File:${file}`)}
                          >
                            <FileCode2 size={13} />
                            <span>{file}</span>
                          </button>
                        ))}
                      </section>
                    )}
                    {affectedSymbols.length > 0 && (
                      <section className="evidence-section">
                        <h3>
                          Symbol callers <span>{affectedSymbols.length}</span>
                        </h3>
                        {affectedSymbols.map((item) => (
                          <details
                            className="path-item"
                            key={item.id}
                            {...highlightRow(item.id)}
                          >
                            <summary>
                              <FileCode2 size={14} />
                              <span>{item.name}</span>
                              <small>{item.hops}h</small>
                            </summary>
                            {(item.evidence || []).map(
                              (step: Values, index: number) => (
                                <div className="evidence-step" key={index}>
                                  <span>CALLS</span>
                                  <p>
                                    {step.source} → {step.target}
                                  </p>
                                  <small>
                                    {step.file}
                                    {step.line ? `:${step.line}` : ""}
                                  </small>
                                </div>
                              ),
                            )}
                            <button
                              className="quiet-button"
                              onClick={() => choose(item.id)}
                            >
                              Focus this caller <ArrowUpRight size={12} />
                            </button>
                          </details>
                        ))}
                      </section>
                    )}
                    {affected.length === 0 &&
                      affectedSymbols.length === 0 &&
                      ghosts.length === 0 &&
                      !analyzing && (
                        <div className="empty-inspector">
                          <Network size={23} />
                          <p>No paths in the selected depth.</p>
                          <small>
                            Try a scenario or increase the hop bound. Missing
                            paths do not establish safety.
                          </small>
                        </div>
                      )}
                    {mode === "pr" && (
                      <button
                        className="secondary-button"
                        onClick={() =>
                          void copy(
                            JSON.stringify(
                              {
                                name: "audit_git_diff",
                                arguments: { repo_dir: ".", base: "HEAD" },
                              },
                              null,
                              2,
                            ),
                          )
                        }
                      >
                        <Copy size={14} /> Copy MCP audit call
                      </button>
                    )}
                  </>
                )}
                <details className="coverage-details">
                  <summary>
                    <CircleHelp size={13} /> Coverage & provenance{" "}
                    <span>{seed?.warnings.length || 0}</span>
                  </summary>
                  <p>
                    Source revision{" "}
                    <code>
                      {seed?.metadata.demo?.revision?.slice(0, 12) ||
                        seed?.metadata.git?.commit?.slice(0, 12) ||
                        "Local dataset"}
                    </code>
                  </p>
                  {seed?.metadata.browser_coverage && (
                    <p>
                      Browser semantic vectors:{" "}
                      {seed.metadata.browser_coverage.vectors} /{" "}
                      {seed.metadata.browser_coverage.native_vectors} native
                      symbols.
                    </p>
                  )}
                  {seed?.metadata.osv && (
                    <p>
                      OSV: {seed.metadata.osv.scanned_packages || 0} package
                      versions scanned;{" "}
                      {seed.metadata.osv.complete
                        ? "complete for this package snapshot"
                        : "coverage incomplete"}
                      .
                    </p>
                  )}
                  {seed?.warnings.map((warning, index) => (
                    <p key={index}>{warning}</p>
                  ))}
                </details>
                <details className="coverage-details">
                  <summary>
                    <Layers3 size={13} /> Visible graph entities
                  </summary>
                  {graphData.nodes.map((node) => (
                    <button
                      className="entity-row"
                      key={node.id}
                      {...highlightRow(node.id)}
                      onClick={() => choose(node.id)}
                    >
                      <span
                        className="layer-dot"
                        style={{ background: COLORS[node.label] }}
                      />
                      <span>{compact(display(node))}</span>
                    </button>
                  ))}
                </details>
              </>
            )}
            {activeTab === "cypher" && (
              <div className="query-editor">
                <h3>Live query</h3>
                <CypherPreview query={query} />
                <details>
                  <summary>Bound parameters</summary>
                  <pre>{JSON.stringify(params, null, 2)}</pre>
                </details>
                <label htmlFor="custom-query">Try your own Cypher</label>
                <textarea
                  id="custom-query"
                  spellCheck={false}
                  value={customQuery}
                  onChange={(event) => setCustomQuery(event.target.value)}
                />
                <button
                  className="primary-button"
                  disabled={!seed || analyzing || !customQuery.trim()}
                  onClick={() => void runQuery()}
                >
                  <Play size={13} /> Run in this browser
                </button>
                <p className="coverage-note">
                  Changes affect this temporary browser graph. Switch datasets
                  to restore its snapshot.
                </p>
                {customResult && (
                  <>
                    <h3>Query rows</h3>
                    <p className="coverage-note" role="status">
                      {customResult.rows_returned ??
                        customResult.envelope?.rows?.length ??
                        0}{" "}
                      of{" "}
                      {customResult.rows_total ??
                        customResult.envelope?.rows?.length ??
                        0}{" "}
                      rows shown.
                      {(customResult.rows_truncated ||
                        customResult.values_truncated) &&
                        " Preview limited to protect browser responsiveness; use LIMIT or an aggregate for a smaller result. Nested values and long strings may be shortened."}
                    </p>
                    <pre className="result-table">
                      {JSON.stringify(
                        customResult.envelope?.rows || customResult.rows || [],
                        null,
                        2,
                      )}
                    </pre>
                  </>
                )}
              </div>
            )}
            {activeTab === "plan" && (
              <div className="query-plan">
                <h3>Engine operator plan</h3>
                <p className="coverage-note">
                  EXPLAIN is executed against the same in-browser database.
                </p>
                <ExplainPlan
                  plan={terminal}
                  notifications={telemetry.notifications}
                />
                {visibleResult?.trace && (
                  <details>
                    <summary>
                      Executed statements ({visibleResult.trace.length})
                    </summary>
                    <pre>{JSON.stringify(visibleResult.trace, null, 2)}</pre>
                  </details>
                )}
              </div>
            )}
          </div>
          <div className="telemetry">
            <Activity size={13} />
            <span>
              {millis(elapsed)} <small>ms</small>
            </span>
            <span className="telemetry-label">Relate query time</span>
            <span className="status-dot" />
          </div>
          <div className="telemetry-phases" aria-label="Engine timing details">
            <span>parse {millis(telemetry.parse_ms)} ms</span>
            <span>plan {millis(telemetry.plan_ms)} ms</span>
            <span>exec {millis(telemetry.execute_ms)} ms</span>
            <span>
              cache{" "}
              {typeof telemetry.plan_cache === "string"
                ? telemetry.plan_cache
                : "—"}
            </span>
          </div>
        </aside>
      </div>
      <footer className="statusbar">
        <div>
          <span className={`status-dot ${loading ? "pending" : ""}`} />
          <span>
            {loading ? "Initializing local engine" : "Browser-local analysis"}
          </span>
          <span className="footer-divider" />
          <span>
            {seed?.nodes.length.toLocaleString() || "—"} nodes ·{" "}
            {seed?.edges.length.toLocaleString() || "—"} relationships
          </span>
        </div>
        <div>
          <span>
            {currentRepo?.revision.slice(0, 8) ||
              (repoId === "custom" ? "Imported snapshot" : "")}
          </span>
          <span className="footer-divider" />
          <Zap size={12} />
          <span>No API keys</span>
        </div>
      </footer>
      {notice && (
        <div className="toast" role="status">
          <Check size={15} />
          <span>{notice}</span>
          <button
            className="icon-button"
            aria-label="Dismiss notification"
            onClick={() => setNotice("")}
          >
            <X size={14} />
          </button>
        </div>
      )}
      {infoOpen && (
        <div className="popover dataset-info">
          <div>
            <h2>About this snapshot</h2>
            <button
              className="icon-button"
              aria-label="Close dataset details"
              onClick={() => setInfoOpen(false)}
            >
              <X size={16} />
            </button>
          </div>
          <p>
            {currentRepo?.description ||
              "A graph imported from your local machine."}
          </p>
          <p>
            Source code is indexed statically. Native stores retain additional
            vectors and historical nodes; browser compaction is reported under
            coverage.
          </p>
          <code>{currentRepo?.revision || "Custom local seed"}</code>
          <button
            className="secondary-button"
            disabled={!seed}
            onClick={() => {
              if (!seed) return;
              const url = URL.createObjectURL(
                new Blob([JSON.stringify(seed)], { type: "application/json" }),
              );
              const a = document.createElement("a");
              a.href = url;
              a.download = `${repoId}.seed.json`;
              a.click();
              URL.revokeObjectURL(url);
            }}
          >
            <Download size={14} /> Download this seed
          </button>
          <a
            href="https://github.com/James-Begin/BlastRadius"
            target="_blank"
            rel="noreferrer"
          >
            Source, CLI and validation <ExternalLink size={13} />
          </a>
        </div>
      )}
      {searchOpen && (
        <div
          className="modal-backdrop"
          onMouseDown={(event) => {
            if (event.target === event.currentTarget) closeSearch();
          }}
        >
          <div
            ref={searchDialog}
            className="search-dialog"
            role="dialog"
            aria-modal="true"
            aria-label="Search the code graph"
            onKeyDown={(event) => {
              if (event.key === "ArrowDown") {
                event.preventDefault();
                setSearchCursor((value) =>
                  Math.min(searchResults.length - 1, value + 1),
                );
              }
              if (event.key === "ArrowUp") {
                event.preventDefault();
                setSearchCursor((value) => Math.max(0, value - 1));
              }
              if (
                event.key === "Enter" &&
                event.target === searchInput.current &&
                searchResults[searchCursor]
              ) {
                event.preventDefault();
                choose(searchResults[searchCursor].id);
                closeSearch();
              }
              if (event.key === "Tab") {
                const controls =
                  searchDialog.current?.querySelectorAll<HTMLElement>(
                    "input,button,[href]",
                  );
                if (controls?.length) {
                  const first = controls[0];
                  const last = controls[controls.length - 1];
                  if (event.shiftKey && document.activeElement === first) {
                    event.preventDefault();
                    last.focus();
                  } else if (
                    !event.shiftKey &&
                    document.activeElement === last
                  ) {
                    event.preventDefault();
                    first.focus();
                  }
                }
              }
            }}
          >
            <div className="search-field">
              <Search size={21} />
              <input
                ref={searchInput}
                value={queryText}
                onChange={(event) => setQueryText(event.target.value)}
                placeholder="Search a symbol, file, key or advisory…"
                aria-label="Search query"
              />
              <button
                className="icon-button"
                aria-label="Close search"
                onClick={closeSearch}
              >
                <X size={18} />
              </button>
            </div>
            <div className="semantic-presets">
              <span>
                <Sparkles size={13} /> Semantic presets
              </span>
              {Object.keys(seed?.metadata.embedding?.query_vectors || {}).map(
                (preset) => (
                  <button key={preset} onClick={() => setQueryText(preset)}>
                    {preset}
                  </button>
                ),
              )}
            </div>
            <div className="search-results">
              {searching ? (
                <div className="search-empty">
                  <LoaderCircle size={18} className="spin" /> Searching the
                  local graph…
                </div>
              ) : searchResults.length ? (
                searchResults.map((match, index) => (
                  <button
                    key={match.id}
                    className={searchCursor === index ? "highlighted" : ""}
                    onMouseEnter={() => setSearchCursor(index)}
                    onClick={() => {
                      choose(match.id);
                      closeSearch();
                    }}
                  >
                    <span
                      className="layer-dot"
                      style={{
                        background:
                          COLORS[nodes.get(match.id)?.label || "File"],
                      }}
                    />
                    <span>
                      <strong>
                        {display(nodes.get(match.id)) || match.id}
                      </strong>
                      <small>{match.id}</small>
                    </span>
                    <span className="search-reasons">
                      {match.reasons?.map((reason: Values, i: number) => (
                        <small key={i}>
                          {reason.kind}
                          {reason.kind === "vector"
                            ? ` ${Number(reason.score).toFixed(2)}`
                            : ""}
                        </small>
                      ))}
                    </span>
                    <ArrowUpRight size={13} />
                  </button>
                ))
              ) : (
                <div className="search-empty">
                  {queryText
                    ? "No indexed entities match. Try a file name or semantic preset."
                    : "Exact matches, native full-text and indexed semantic vectors."}
                </div>
              )}
            </div>
            <div className="search-footer">
              <span>
                <kbd>↑</kbd>
                <kbd>↓</kbd> navigate <kbd>↵</kbd> inspect
              </span>
              <span>
                <kbd>esc</kbd> close
              </span>
            </div>
          </div>
        </div>
      )}
    </div>
  );
}
