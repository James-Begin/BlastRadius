import { FixtureEditor } from "./FixtureEditor";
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
const compact = (id: string) => {
  if (id.length <= 36) return id;
  if (id.includes("/") && !id.includes(" ")) {
    const parts = id.split("/");
    const base = parts.at(-1) || id;
    if (base.length >= 34) return `…${base.slice(-33)}`;
    const head = parts[0] || "";
    return head && head.length + base.length + 3 <= 36
      ? `${head}/…/${base}`
      : `…/${base}`;
  }
  return `…${id.slice(-35)}`;
};
const display = (node?: Entity) =>
  String(
    node?.properties.name ||
      node?.properties.path ||
      node?.id.split(":").slice(1).join(":") ||
      "",
  );
const canvasLabel = (node?: Entity) => {
  const name = display(node);
  if (name.length <= 36) return name;
  if (name.includes("/") && !name.includes(" ")) return compact(name);
  return `${name.slice(0, 17)}…${name.slice(-17)}`;
};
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

const githubBlob = (
  base: unknown,
  revision: unknown,
  file: unknown,
  line: unknown,
) =>
  typeof base === "string" &&
  base.startsWith("https://github.com/") &&
  typeof revision === "string" &&
  revision &&
  typeof file === "string" &&
  file
    ? `${base}/blob/${encodeURIComponent(revision)}/${file.split("/").map(encodeURIComponent).join("/")}#L${Number(line) || 1}`
    : null;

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
  const [activeTab, setActiveTab] = useState<
    "evidence" | "brief" | "cypher" | "plan"
  >("evidence");
  const [briefFormat, setBriefFormat] = useState<"markdown" | "toon">(
    "markdown",
  );
  const [briefBudget, setBriefBudget] = useState<number>(1200);
  const CYPHER_PRESETS = useMemo(
    () => [
      {
        label: "Orphaned routes",
        query:
          "MATCH (f:File)-[c:CALLS_ROUTE]->(e:Endpoint)\nWHERE e.origin IS NULL AND NOT ()-[:EXPOSES_ROUTE]->(e)\nRETURN f.path AS caller, c.line AS line, e.name AS route\nORDER BY caller, line",
      },
      {
        label: "Reachable CVEs (4-hop)",
        query:
          "MATCH (ep:Endpoint)<-[:EXPOSES_ROUTE]-(f:File)-[:IMPORTS_PKG]->(p:Package)<-[:AFFECTS]-(v:Vulnerability)\nRETURN ep.name AS route, f.path AS file, p.name AS package, v.name AS advisory\nLIMIT 25",
      },
      {
        label: "Undeclared env keys",
        query:
          "MATCH (f:File)-[r:READS_ENV]->(e:EnvVar)\nWHERE NOT ()-[:DECLARES_ENV]->(e)\nRETURN f.path AS file, r.line AS line, e.name AS env_key\nORDER BY file, line LIMIT 25",
      },
    ],
    [],
  );
  const [customQuery, setCustomQuery] = useState(CYPHER_PRESETS[0].query);
  const [customResult, setCustomResult] = useState<Result | null>(null);
  const [layers, setLayers] = useState<string[]>(
    LAYERS.map((layer) => layer.label),
  );
  const [showOverview, setShowOverview] = useState(false);
  const [hovered, setHovered] = useState("");
  const [changed, setChanged] = useState<string[]>([]);
  const [diffFilter, setDiffFilter] = useState("");
  const [ghostScopeAll, setGhostScopeAll] = useState(false);
  const [infoOpen, setInfoOpen] = useState(false);
  const [retry, setRetry] = useState(0);
  const [size, setSize] = useState({ width: 600, height: 600 });
  const [reducedMotion, setReducedMotion] = useState(false);
  const client = useRef<StudioClient | null>(null);
  const generation = useRef(0);
  const analysis = useRef(0);
  const pendingCaseRef = useRef<string>("");
  const pendingTabRef = useRef<"evidence" | "brief" | "cypher" | "plan" | "">(
    "",
  );
  const r1DeltaRef = useRef<Values | null>(null);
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
      setQueryText("");
      setSearchResults([]);
      setGhostScopeAll(false);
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
    async (item: Catalog, initialMode?: Mode, initialCase?: string) => {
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
        pendingCaseRef.current = initialCase || "";
        await activateSeed(data, item.id, version);
        if (initialMode) setMode(initialMode);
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
    const parseHash = () => {
      const raw = window.location.hash.replace(/^#/, "");
      const params = new URLSearchParams(raw);
      const hRepo = params.get("repo") || "";
      const rawMode = (params.get("mode") || "").toLowerCase();
      const hCase = (params.get("case") || "").toLowerCase();
      const rawTab = (params.get("tab") || "").toLowerCase();
      const hTab: "" | "evidence" | "brief" | "cypher" | "plan" =
        rawTab === "cypher" ||
        rawTab === "plan" ||
        rawTab === "brief" ||
        rawTab === "evidence"
          ? rawTab
          : "";
      const hMode: Mode | undefined =
        rawMode === "diff" || rawMode === "pr"
          ? "pr"
          : rawMode === "cves"
            ? "cves"
            : rawMode === "ghost"
              ? "ghost"
              : rawMode === "impact"
                ? "impact"
                : hCase
                  ? "pr"
                  : undefined;
      return { hRepo, hMode, hCase, hTab };
    };
    fetch(new URL("seeds/catalog.json", document.baseURI))
      .then((response) => {
        if (!response.ok)
          throw new Error("The demo catalog could not be loaded.");
        return response.json();
      })
      .then((items: Catalog[]) => {
        if (!cancelled) {
          setCatalog(items);
          const { hRepo, hMode, hCase, hTab } = parseHash();
          pendingTabRef.current = hTab;
          const target = items.find((it) => it.id === hRepo) || items[0];
          if (target) void loadRepo(target, hMode, hCase);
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
  }, [loadRepo]);
  useEffect(() => {
    const onHash = () => {
      const raw = window.location.hash.replace(/^#/, "");
      const params = new URLSearchParams(raw);
      const hRepo = params.get("repo") || "";
      const rawMode = (params.get("mode") || "").toLowerCase();
      const hCase = (params.get("case") || "").toLowerCase();
      const rawTab = (params.get("tab") || "").toLowerCase();
      const hTab: "" | "evidence" | "brief" | "cypher" | "plan" =
        rawTab === "cypher" ||
        rawTab === "plan" ||
        rawTab === "brief" ||
        rawTab === "evidence"
          ? rawTab
          : "";
      const hMode: Mode | undefined =
        rawMode === "diff" || rawMode === "pr"
          ? "pr"
          : rawMode === "cves"
            ? "cves"
            : rawMode === "ghost"
              ? "ghost"
              : rawMode === "impact"
                ? "impact"
                : hCase
                  ? "pr"
                  : undefined;
      if (hTab) pendingTabRef.current = hTab;
      if (hRepo && hRepo !== repoId && catalog.length) {
        const target = catalog.find((it) => it.id === hRepo);
        if (target) {
          void loadRepo(target, hMode, hCase);
          return;
        }
      }
      if (hMode) setMode(hMode);
      if (hCase || hTab) {
        if (hCase) pendingCaseRef.current = hCase;
        setRetry((n) => n + 1);
      }
    };
    window.addEventListener("hashchange", onHash);
    return () => window.removeEventListener("hashchange", onHash);
  }, [catalog, repoId, loadRepo]);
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
    if (!seed || loading) return;
    if (mode === "pr") {
      if (!changed.length) return;
      let live = true;
      const version = ++analysis.current;
      setAnalyzing(true);
      setCustomResult(null);
      client
        .current!.request("impact", {
          entities: changed,
          hops,
          direction: "downstream",
        })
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
    }
    if (!selected && mode !== "cves" && !(mode === "ghost" && ghostScopeAll))
      return;
    let live = true;
    const version = ++analysis.current;
    setAnalyzing(true);
    setCustomResult(null);
    const op = mode === "ghost" ? "ghosts" : mode;
    const payload =
      mode === "ghost"
        ? { entities: ghostScopeAll || !selected ? [] : [selected] }
        : mode === "cves"
          ? {}
          : { entities: [selected], hops, direction };
    client
      .current!.request(op, payload)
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
  }, [seed, loading, selected, mode, hops, direction, ghostScopeAll, retry]);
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
    setGhostScopeAll(false);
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
    if (changed.length === 1) setSelected(changed[0]);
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
  const simulateWhatIf = useCallback(
    async (
      simulation:
        "r1" | "r1_paired" | "l1" | "zero_lockfile_cve" | "orphaned_route",
    ) => {
      setRailOpen(false);
      setAnalyzing(true);
      setError("");
      setCustomResult(null);
      const version = ++analysis.current;
      try {
        let delta: Values | undefined;
        if (simulation === "r1" || simulation === "r1_paired") {
          if (!r1DeltaRef.current) {
            try {
              const resp = await fetch(
                new URL("seeds/r1.delta.json", document.baseURI),
              );
              if (resp.ok) r1DeltaRef.current = await resp.json();
            } catch {
              // Fallback metadata inside engine.ts handles offline tests
            }
          }
          delta = r1DeltaRef.current ?? undefined;
        }
        const value = await client.current!.request("what_if", {
          simulation,
          ...(delta ? { delta } : {}),
        });
        if (version === analysis.current) {
          if (value.what_if?.changed_file) {
            const cf = String(value.what_if.changed_file);
            setSelected(cf.startsWith("File:") ? cf : `File:${cf}`);
          } else if (value.what_if?.endpoint) {
            setSelected(String(value.what_if.endpoint));
          }
          setResult(value);
          setActiveTab("evidence");
          setInspectorOpen(true);
        }
      } catch (caught) {
        if (version === analysis.current)
          setError(caught instanceof Error ? caught.message : String(caught));
      } finally {
        if (version === analysis.current) setAnalyzing(false);
      }
    },
    [],
  );
  const runQuery = useCallback(
    async (override?: string) => {
      const q = (override ?? customQuery).trim();
      if (!q) return;
      if (override !== undefined) setCustomQuery(override);
      const version = ++analysis.current;
      setAnalyzing(true);
      setError("");
      try {
        const value = await client.current!.request("query", {
          query: q,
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
        setInspectorOpen(true);
      } catch (caught) {
        if (version === analysis.current)
          setError(caught instanceof Error ? caught.message : String(caught));
      } finally {
        if (version === analysis.current) setAnalyzing(false);
      }
    },
    [customQuery],
  );
  useEffect(() => {
    if (!seed || loading) return;
    if (pendingTabRef.current) {
      const tab = pendingTabRef.current;
      pendingTabRef.current = "";
      setActiveTab(tab);
      setInspectorOpen(true);
      if (tab === "cypher") {
        void runQuery(CYPHER_PRESETS[0].query);
        return;
      }
    }
    if (!pendingCaseRef.current) return;
    const c = pendingCaseRef.current;
    pendingCaseRef.current = "";
    const map: Record<
      string,
      "r1" | "r1_paired" | "l1" | "zero_lockfile_cve" | "orphaned_route"
    > = {
      r1: "r1",
      "r1-paired": "r1_paired",
      r1_paired: "r1_paired",
      l1: "l1",
      cve: "zero_lockfile_cve",
      route: "orphaned_route",
    };
    const sim = map[c];
    if (sim) {
      setMode("pr");
      void simulateWhatIf(sim);
    }
  }, [seed, loading, retry, simulateWhatIf, runQuery, CYPHER_PRESETS]);
  const graphData = useMemo(() => {
    const activeSub = visibleResult?.subgraph?.nodes?.length
      ? visibleResult.subgraph
      : result?.subgraph?.nodes?.length
        ? result.subgraph
        : null;
    const subgraph =
      showOverview || !activeSub
        ? {
            nodes:
              seed?.nodes
                .filter(
                  (node) =>
                    !["Symbol", "Author", "Commit"].includes(node.label),
                )
                .slice(0, 250) || [],
            edges: seed?.edges || [],
          }
        : activeSub;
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
  }, [visibleResult, result, seed, selected, entity, layers, showOverview]);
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
    const label = canvasLabel(node);
    const x = node.x || 0;
    const y = node.y || 0;
    const fontSize = 11 / Math.max(scale, 0.65);
    context.font = `500 ${fontSize}px "JetBrains Mono Variable", monospace`;
    if (scale < 0.65 && !chosen) {
      const radius = 5 / Math.max(scale, 0.4);
      node.__hitbox = [radius * 2 + 4, radius * 2 + 4];
      context.beginPath();
      context.arc(x, y, radius, 0, Math.PI * 2);
      context.fillStyle = color;
      context.fill();
      return;
    }
    const pad = 31 / Math.max(scale, 0.65);
    const width = context.measureText(label).width + pad;
    const height = Math.max(29, fontSize * 2.55);
    node.__hitbox = [width, height];
    context.beginPath();
    context.roundRect(x - width / 2, y - height / 2, width, height, 6);
    context.fillStyle = chosen ? "#20313d" : "#141c25";
    context.shadowColor = color;
    context.shadowBlur = node.id === hovered && !reducedMotion ? 10 : 0;
    context.fill();
    context.lineWidth = chosen ? 1.8 : 0.8;
    context.strokeStyle = chosen ? "#edf7ff" : `${color}80`;
    context.stroke();
    context.fillStyle = color;
    context.beginPath();
    context.arc(
      x - width / 2 + 12 / Math.max(scale, 0.65),
      y,
      3 / Math.max(scale, 0.65),
      0,
      Math.PI * 2,
    );
    context.fill();
    context.fillStyle = chosen ? "#ffffff" : "#d9e5f4";
    context.textAlign = "left";
    context.textBaseline = "middle";
    context.fillText(
      label,
      x - width / 2 + 21 / Math.max(scale, 0.65),
      y + 0.5,
    );
    context.shadowBlur = 0;
  };
  const pointerNode = (
    node: NodeObject<VisualNode>,
    color: string,
    context: CanvasRenderingContext2D,
  ) => {
    const [width, height] = node.__hitbox || [
      Math.min(36, canvasLabel(node).length) * 7 + 35,
      32,
    ];
    context.fillStyle = color;
    context.fillRect(
      (node.x || 0) - width / 2,
      (node.y || 0) - height / 2,
      width,
      height,
    );
  };
  const sourceUrl = useMemo(
    () =>
      entity && seed
        ? githubBlob(
            seed.metadata.demo?.url,
            seed.metadata.demo?.revision,
            entity.properties.file || entity.properties.path,
            entity.properties.start_line,
          )
        : null,
    [entity, seed],
  );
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
  const agentBrief = useMemo(() => {
    const tokCount = (s: string) =>
      (
        s.match(
          /[A-Z]?[a-z]{1,8}|[A-Z]{1,8}(?![a-z])|\d{1,4}|[ \t]+|\n|[^\w\s]/g,
        ) || []
      ).length;
    const rawJsonStr = result
      ? JSON.stringify({
          affected,
          affected_symbols: affectedSymbols,
          co_change_warnings: ghosts,
          suggested_tests: tests,
          findings,
          warnings: seed?.warnings || [],
        })
      : "";
    const rawTokens = Math.max(
      1,
      (rawJsonStr.match(/\w+|[^\w\s]/g) || []).length,
    );
    const testSet = new Set(tests);
    const codeAffected = affected.filter((item) => !testSet.has(item.path));
    const crossKinds = new Set([
      "contract",
      "http",
      "env",
      "package",
      "DECLARES_CONTRACT",
      "READS_CONTRACT",
      "WRITES_CONTRACT",
      "EXPOSES_ROUTE",
      "CALLS_ROUTE",
      "READS_ENV",
      "DECLARES_ENV",
      "PACKAGE_REACHABILITY",
    ]);
    const changedPaths = new Set(changed.map((id) => id.replace(/^File:/, "")));
    const missingGhosts = ghosts.filter(
      (g) => mode !== "pr" || !changedPaths.has(g.partner),
    );
    const targetLabel =
      mode === "pr"
        ? `diff gate (${changed.length} changed)`
        : mode === "cves"
          ? "advisory triage"
          : selected || "selection";
    const lines: string[] = [];
    const fits = (extra: string[], reserve = 25) =>
      tokCount([...lines, ...extra].join("\n")) + reserve <= briefBudget;
    let crossCount = 0;
    const rows = codeAffected.map((item) => {
      const evs: Values[] = item.evidence || [];
      const cross = evs.some(
        (e) => crossKinds.has(e.kind) || crossKinds.has(e.type),
      );
      if (cross) crossCount += 1;
      const chain = evs
        .slice(-2)
        .map((e) => {
          const k = e.kind || e.type || "dep";
          const loc =
            e.file && e.line
              ? ` @${String(e.file).split("/").pop()}:${e.line}`
              : "";
          const desc =
            typeof e.evidence === "string" && e.evidence.length <= 44
              ? e.evidence
              : `${String(e.source || "")
                  .replace(/^File:/, "")
                  .split("/")
                  .pop()}->${String(e.target || "")
                  .replace(/^File:/, "")
                  .split("/")
                  .pop()}`;
          return `${k}(${desc})${loc}`;
        })
        .join(" -> ");
      return {
        hop: Number(item.hops || 1),
        cross,
        path: String(item.path),
        md: `- ${item.hops}h ${item.path} -> ${chain || "seed"}`,
        toon: `  ${item.hops},${item.path},${cross ? "cross" : "code"},${chain || "seed"}`,
      };
    });
    rows.sort(
      (a, b) =>
        a.hop - b.hop ||
        (a.cross === b.cross ? 0 : a.cross ? -1 : 1) ||
        a.path.localeCompare(b.path),
    );
    if (briefFormat === "toon") {
      lines.push(
        "brief{mode,target,affected,cross_boundary,missing_ghosts,tests,engine_ms}:",
      );
      lines.push(
        `  ${mode},${targetLabel},${rows.length},${crossCount},${missingGhosts.length},${tests.length},${millis(elapsed)}`,
      );
    } else {
      lines.push(`# BlastRadius Agent Brief: ${targetLabel}`);
      lines.push(
        `Impact: ${rows.length} code file(s) (${crossCount} cross-boundary) · ${missingGhosts.length} ghost warning(s) · ${tests.length} test(s) · ${millis(elapsed)} ms`,
      );
    }
    if (missingGhosts.length) {
      const hdr =
        briefFormat === "toon"
          ? `ghosts_missing[${missingGhosts.length}]{source,partner,confidence,shared_commits}:`
          : "\n## Ghost Coupling (Check Before Commit)";
      if (fits([hdr])) {
        lines.push(hdr);
        for (const g of missingGhosts.slice(0, 6)) {
          const conf = Math.round(Number(g.evidence?.confidence || 0) * 100);
          const shared = g.evidence?.shared_commits || 0;
          const r =
            briefFormat === "toon"
              ? `  ${g.source},${g.partner},${conf}%,${shared}`
              : `- ${g.partner} (co-changes ${conf}% / ${shared} commits with ${g.source})`;
          if (fits([r])) lines.push(r);
        }
      }
    }
    if (tests.length) {
      const hdr =
        briefFormat === "toon"
          ? `tests[${tests.length}]{path}:`
          : "\n## Verification Tests";
      const body =
        briefFormat === "toon"
          ? tests.slice(0, 8).map((t) => `  ${t}`)
          : [`- Run: ${tests.slice(0, 8).join(", ")}`];
      if (fits([hdr, ...body])) lines.push(hdr, ...body);
    }
    if (mode === "cves" && findings.length) {
      const reach = findings.filter((f) => f.state === "reachable");
      const hdr =
        briefFormat === "toon"
          ? `reachable_cves[${reach.length}]{advisory,severity,package,entrypoint}:`
          : `\n## Reachable Advisories (${reach.length} of ${findings.length})`;
      if (fits([hdr])) {
        lines.push(hdr);
        for (const f of reach.slice(0, 12)) {
          const r =
            briefFormat === "toon"
              ? `  ${f.advisory_id},${f.severity},${f.package}@${f.version},${f.entrypoint || ""}`
              : `- ${f.advisory_id} (${f.severity}) ${f.package}@${f.version} <- ${f.entrypoint || "entrypoint"}`;
          if (fits([r])) lines.push(r);
        }
      }
    } else if (rows.length) {
      const hdr =
        briefFormat === "toon"
          ? `affected[${rows.length}]{hop,path,boundary,evidence}:`
          : "\n## Affected Code Paths";
      if (fits([hdr])) {
        lines.push(hdr);
        let kept = 0;
        for (const row of rows) {
          const line = briefFormat === "toon" ? row.toon : row.md;
          if (fits([line], 35)) {
            lines.push(line);
            kept += 1;
          } else break;
        }
        if (rows.length > kept) {
          lines.push(
            `  # +${rows.length - kept} file(s) omitted to fit ${briefBudget}-token budget`,
          );
        }
      }
    }
    const text = `${lines.join("\n")}\n`;
    const briefTokens = tokCount(text);
    const reduction =
      rawTokens > briefTokens
        ? Math.round((1 - briefTokens / rawTokens) * 1000) / 10
        : 0;
    return { text, briefTokens, rawTokens, reduction };
  }, [
    result,
    affected,
    ghosts,
    findings,
    tests,
    changed,
    mode,
    selected,
    elapsed,
    briefFormat,
    briefBudget,
  ]);

  const whatIf: Values | undefined = result?.what_if;
  const variantPaired = whatIf?.variant === "r1_paired";
  const callerCommit = variantPaired ? whatIf?.commit : whatIf?.parent_commit;
  const pinnedRevision: string | undefined = seed?.metadata.demo?.revision;
  const shortSha = (sha: unknown) => String(sha || "").slice(0, 7);
  const blobAt = (revision: unknown, file: unknown, line: unknown) =>
    githubBlob(seed?.metadata.demo?.url, revision, file, line);
  const linkAt = (href: string | null, label: string) =>
    href ? (
      <a
        className="evidence-source"
        href={href}
        target="_blank"
        rel="noreferrer"
      >
        <code>{label}</code>
      </a>
    ) : (
      <code>{label}</code>
    );
  const replayHeading =
    whatIf?.kind === "R1_REPLAY"
      ? "R1 commit replay"
      : whatIf?.kind === "LIVE_UPSTREAM_ORPHAN"
        ? "L1 pinned revision"
        : "What-if replay";
  const replaySubtitle =
    whatIf?.kind === "R1_REPLAY"
      ? `Transactional rollback replay of ${shortSha(whatIf.commit)}; ${variantPaired ? "caller delta applied" : "backend half only"}.`
      : whatIf?.kind === "LIVE_UPSTREAM_ORPHAN"
        ? `Static finding at pinned revision ${shortSha(pinnedRevision)}, not a live upstream query.`
        : "Transactional rollback replay of the proposed change.";
  const whatIfCard = whatIf ? (
    <section className="whatif-card whatif-focus" aria-label="What-if verdict">
      <div className="whatif-badge-row">
        <span
          className={`whatif-verdict ${result?.verdict === "CLEAN" ? "clean" : ""}`}
        >
          {result?.verdict}
        </span>
        <small>
          {whatIf.transaction_rolled_back
            ? "Transaction rolled back"
            : "Read-only check"}{" "}
          · main store unchanged:{" "}
          <code>{String(whatIf.main_store_unchanged)}</code>
        </small>
      </div>
      <h3>
        {whatIf.kind === "LIVE_UPSTREAM_ORPHAN"
          ? whatIf.caller_file
            ? "Pinned L1 finding"
            : "No stranded callers at the pinned revision"
          : whatIf.title}
      </h3>
      {whatIf.kind === "R1_REPLAY" ? (
        <>
          <p>
            <strong>
              Caller{variantPaired ? " (precomputed delta)" : ""}:
            </strong>{" "}
            {linkAt(
              blobAt(callerCommit, whatIf.caller_file, whatIf.caller_line),
              `${whatIf.caller_file}:${whatIf.caller_line}`,
            )}{" "}
            @ <code>{shortSha(callerCommit)}</code> (
            <code>{whatIf.caller_symbol}</code>) calls{" "}
            <code>{variantPaired ? whatIf.new_route : whatIf.old_route}</code>.
          </p>
          <p>
            <strong>Handler:</strong>{" "}
            {linkAt(
              blobAt(
                whatIf.parent_commit,
                whatIf.handler_file,
                whatIf.previous_handler_line,
              ),
              `${whatIf.handler_file}:${whatIf.previous_handler_line}`,
            )}{" "}
            @ <code>{shortSha(whatIf.parent_commit)}</code> moved{" "}
            <code>{whatIf.old_route}</code> → <code>{whatIf.new_route}</code> at{" "}
            {linkAt(
              blobAt(
                whatIf.commit,
                whatIf.handler_file,
                whatIf.replacement_handler_line,
              ),
              `${whatIf.handler_file}:${whatIf.replacement_handler_line}`,
            )}{" "}
            @ <code>{shortSha(whatIf.commit)}</code>.
          </p>
          {whatIf.next_step && (
            <p>
              <strong>Next edit:</strong> {whatIf.next_step}
            </p>
          )}
          <button
            type="button"
            className="secondary-button whatif-action"
            disabled={analyzing}
            onClick={() =>
              void simulateWhatIf(variantPaired ? "r1" : "r1_paired")
            }
          >
            {variantPaired
              ? "Replay backend-only half (no caller delta)"
              : "Apply precomputed caller delta & recheck"}
          </button>
        </>
      ) : whatIf.kind === "LIVE_UPSTREAM_ORPHAN" ? (
        whatIf.caller_file ? (
          <p>
            {linkAt(
              blobAt(pinnedRevision, whatIf.caller_file, whatIf.caller_line),
              `${whatIf.caller_file}:${whatIf.caller_line}`,
            )}{" "}
            still calls <code>{whatIf.old_route}</code>, which has had no
            handler since{" "}
            {linkAt(
              blobAt(pinnedRevision, "backend/score.py", 336),
              "backend/score.py:336",
            )}{" "}
            switched to <code>POST /sources_list</code> in commit{" "}
            <code>f056d99</code>.
          </p>
        ) : (
          <p>
            No internal caller at the pinned revision still calls a route
            without a handler.
          </p>
        )
      ) : whatIf.kind === "NEW_ZERO_LOCKFILE_CVE" ? (
        <>
          <p>
            Wiring <code>{whatIf.package}</code> into{" "}
            <code>{whatIf.changed_file}</code> flips{" "}
            <code>{whatIf.cve_id}</code> from{" "}
            <code>{whatIf.previous_status}</code> to{" "}
            <code>{whatIf.current_status}</code> via{" "}
            <code>{whatIf.endpoint}</code> with{" "}
            <strong>0 lockfile changes</strong>.
          </p>
          {whatIf.matched_sinks?.length > 0 && (
            <p>
              Sinks: <code>{whatIf.matched_sinks.join(", ")}</code>
            </p>
          )}
          {whatIf.exposed_envs?.length > 0 && (
            <p>
              Exposed env keys:{" "}
              <code>{whatIf.exposed_envs.slice(0, 5).join(", ")}</code>
            </p>
          )}
        </>
      ) : (
        <p>
          Removing handler on <code>{whatIf.endpoint}</code> orphans{" "}
          <code>
            {(whatIf.orphaned_callers || []).join(", ") ||
              "cross-boundary callers"}
          </code>
          .
        </p>
      )}
    </section>
  ) : null;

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
            Connections that never show up in your imports.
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
              <div className="whatif-actions">
                <FixtureEditor
                  run={(fixture) =>
                    client
                      .current!.request("fixture_edit", { fixture })
                      .then(
                        ({
                          verdict,
                          reason,
                          caller_route,
                          handler_route,
                          caller_line,
                          handler_line,
                          query,
                          engine_elapsed_ms,
                        }) => ({
                          verdict,
                          reason,
                          caller_route,
                          handler_route,
                          caller_line,
                          handler_line,
                          query,
                          engine_elapsed_ms,
                        }),
                      )
                  }
                />
                <small className="whatif-caption">Interactive replays</small>
                {repoId === "llm-graph-builder" && (
                  <div className="whatif-row">
                    <button
                      type="button"
                      className="secondary-button"
                      disabled={analyzing || !seed}
                      onClick={() => void simulateWhatIf("r1")}
                    >
                      <Sparkles size={13} /> Replay R1 (e5ca90a)
                    </button>
                    <button
                      type="button"
                      className="secondary-button"
                      disabled={analyzing || !seed}
                      onClick={() => void simulateWhatIf("l1")}
                    >
                      <ShieldAlert size={13} /> L1 pinned finding
                    </button>
                  </div>
                )}
                <div className="whatif-row">
                  <button
                    type="button"
                    className="secondary-button"
                    disabled={analyzing || !seed}
                    onClick={() => void simulateWhatIf("zero_lockfile_cve")}
                  >
                    <ShieldAlert size={13} /> 0-Lockfile CVE
                  </button>
                  <button
                    type="button"
                    className="secondary-button"
                    disabled={analyzing || !seed}
                    onClick={() => void simulateWhatIf("orphaned_route")}
                  >
                    <Sparkles size={13} /> Broken Route
                  </button>
                </div>
              </div>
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
                <span>1.6.0</span>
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
                    if (item.id === "ghost") {
                      const hasDirectGhost = seed?.edges.some(
                        (edge) =>
                          edge.type === "CO_CHANGED_WITH" &&
                          (edge.source === selected ||
                            edge.target === selected),
                      );
                      if (entity?.label === "File" && hasDirectGhost) {
                        setGhostScopeAll(false);
                      } else {
                        const target =
                          scenarios.find(
                            (scenario) => scenario.mode === "ghost",
                          )?.target ||
                          seed?.edges.find(
                            (edge) => edge.type === "CO_CHANGED_WITH",
                          )?.source;
                        if (target) setSelected(target);
                        setGhostScopeAll(true);
                      }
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
                      ? whatIf
                        ? replayHeading
                        : "What else needs to change?"
                      : display(entity) || "Explore the blast radius"}
              </h1>
              <p>
                {mode === "ghost"
                  ? "These pairs tend to change together, so check the partner file before you commit."
                  : mode === "cves"
                    ? "Observed static paths, with uncertainty preserved."
                    : mode === "pr"
                      ? whatIf
                        ? replaySubtitle
                        : "Choose files on the left, then audit their neighborhood."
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
                    choose(String(source));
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
                      if (!seed && currentRepo) void loadRepo(currentRepo);
                      else if (mode === "pr") void audit();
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
              {(mode === "impact" || mode === "pr") && (
                <>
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
                </>
              )}
              {mode === "impact" && (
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
              )}
              {mode === "ghost" && (
                <button
                  className="quiet-button"
                  onClick={() => setGhostScopeAll((value) => !value)}
                >
                  {ghostScopeAll ? "All repo pairs" : "Selected file only"}
                </button>
              )}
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
            <h2 title={selected}>
              {mode === "pr" && changed.length > 1
                ? `${changed.length} changed files`
                : display(entity) || "Select an entity"}
            </h2>
            <p className="entity-path">
              {mode === "pr" && changed.length > 1
                ? changed.map((id) => id.replace(/^File:/, "")).join(", ")
                : entity?.properties.file || selected}
            </p>
            {whatIfCard ?? (
              <>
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
                      <ShieldAlert size={13} /> Single author in the indexed
                      90-day history. Review ownership before changing this
                      file.
                    </p>
                  )}
              </>
            )}
          </div>
          <div
            className="inspector-tabs"
            role="tablist"
            aria-label="Inspector view"
          >
            {(["evidence", "brief", "cypher", "plan"] as const).map((tab) => (
              <button
                key={tab}
                role="tab"
                aria-selected={activeTab === tab}
                onClick={() => setActiveTab(tab)}
              >
                {tab === "plan"
                  ? "PROFILE"
                  : tab === "cypher"
                    ? "Cypher"
                    : tab === "brief"
                      ? "Brief"
                      : "Evidence"}
              </button>
            ))}
          </div>
          <div className="inspector-content">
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
                              {finding.sink_status === "sink_reachable"
                                ? "sink reachable"
                                : finding.sink_status === "package_only"
                                  ? "pkg only"
                                  : finding.state.replace("_", " ")}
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
                          {finding.sink_status === "sink_reachable" &&
                            finding.matched_sinks?.length > 0 && (
                              <p className="coverage-note">
                                Matched vulnerable sinks:{" "}
                                <code>{finding.matched_sinks.join(", ")}</code>
                              </p>
                            )}
                          {finding.sink_status === "package_only" && (
                            <p className="coverage-note">
                              Package imported along route, <code>0</code>{" "}
                              vulnerable sinks matched.
                            </p>
                          )}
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
                                    background:
                                      COLORS[nodes.get(id)?.label || "File"] ||
                                      "#a5b2c8",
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
                      !result?.what_if &&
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
            {activeTab === "brief" && (
              <div className="agent-brief-panel">
                <div className="brief-metrics">
                  <span>
                    <strong>{agentBrief.briefTokens.toLocaleString()}</strong>{" "}
                    tokens
                  </span>
                  <span>
                    vs <strong>{agentBrief.rawTokens.toLocaleString()}</strong>{" "}
                    raw JSON
                  </span>
                  {agentBrief.reduction > 0 && (
                    <span className="brief-saving">
                      −{agentBrief.reduction}% tokens
                    </span>
                  )}
                </div>
                <div className="brief-controls">
                  <div
                    className="segmented"
                    role="group"
                    aria-label="Brief format"
                  >
                    {(["markdown", "toon"] as const).map((fmt) => (
                      <button
                        key={fmt}
                        type="button"
                        className={briefFormat === fmt ? "selected" : ""}
                        onClick={() => setBriefFormat(fmt)}
                      >
                        {fmt === "toon" ? "TOON" : "Markdown"}
                      </button>
                    ))}
                  </div>
                  <div
                    className="segmented"
                    role="group"
                    aria-label="Token budget"
                  >
                    {[600, 1200, 2400].map((cap) => (
                      <button
                        key={cap}
                        type="button"
                        className={briefBudget === cap ? "selected" : ""}
                        onClick={() => setBriefBudget(cap)}
                      >
                        {cap}t
                      </button>
                    ))}
                  </div>
                  <button
                    type="button"
                    className="quiet-button"
                    onClick={() => {
                      void navigator.clipboard?.writeText(agentBrief.text);
                      setNotice("Copied agent brief to clipboard");
                    }}
                  >
                    <Copy size={12} /> Copy
                  </button>
                </div>
                <p className="coverage-note">
                  One-shot context payload for coding and PR-review agents (
                  <code>blast-radius brief</code> / MCP <code>agent_brief</code>
                  ). The local CLI can also append <code>L&lt;n&gt;:</code>
                  source slices.
                </p>
                <pre className="brief-output">{agentBrief.text}</pre>
              </div>
            )}
            {activeTab === "cypher" && (
              <div className="query-editor">
                {customResult && (
                  <>
                    <h3>Query rows</h3>
                    <pre className="result-table">
                      {JSON.stringify(
                        customResult.envelope?.rows || customResult.rows || [],
                        null,
                        2,
                      )}
                    </pre>
                  </>
                )}
                <label htmlFor="custom-query">Try your own Cypher</label>
                <div className="cypher-presets">
                  {CYPHER_PRESETS.map((preset) => (
                    <button
                      key={preset.label}
                      type="button"
                      className="preset-pill"
                      disabled={!seed || analyzing}
                      onClick={() => void runQuery(preset.query)}
                    >
                      {preset.label}
                    </button>
                  ))}
                </div>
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
                <button
                  className="quiet-button"
                  disabled={!seed || loading || analyzing}
                  onClick={() => {
                    if (seed) void activateSeed(seed, repoId);
                  }}
                >
                  Restore snapshot
                </button>
                <p className="coverage-note">
                  Changes affect this temporary browser graph. Restore or switch
                  datasets anytime.
                </p>
                <details>
                  <summary>Active query &amp; parameters</summary>
                  <CypherPreview query={query} />
                  <pre>{JSON.stringify(params, null, 2)}</pre>
                </details>
              </div>
            )}
            {activeTab === "plan" && (
              <div className="query-plan">
                <h3>Engine operator plan</h3>
                <p className="coverage-note">
                  PROFILE executes against the same in-browser Relate 1.6.0
                  database, reporting live operator rows and db hits.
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
              if (event.key === "Enter" && searchResults[searchCursor]) {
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
