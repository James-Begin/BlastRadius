import { readFixtureRoutes } from "./fixture-route.ts";
import { isWasmTrap } from "@relate/relate-wasm/trap.js";
import type {
  DatabaseLike,
  Direction,
  EngineResult,
  GraphEdge,
  GraphNode,
  GraphSeed,
  Properties,
  QueryTrace,
  Subgraph,
  WireEnvelope,
  WorkerRequest,
} from "./types.ts";

const IDENTIFIER = /^[A-Za-z][A-Za-z0-9_]*$/;
const MAX_SEED_BYTES = 8_000_000;
const MAX_NODES = 15_000;
const MAX_EDGES = 100_000;
const MAX_DISPLAY_NODES = 100;
const MAX_DISPLAY_EDGES = 800;
const FULLTEXT =
  "CREATE FULLTEXT INDEX search_entities IF NOT EXISTS FOR (n:Entity) " +
  "ON EACH [n.id,n.name,n.path,n.signature,n.summary]";
const PROVIDER_SEED_KINDS: Record<string, string> = {
  DECLARES_ENV: "env",
  EXPOSES_ROUTE: "http",
  DECLARES_CONTRACT: "contract",
};
const JS_SUFFIXES: Record<string, true> = {
  ".ts": true,
  ".tsx": true,
  ".js": true,
  ".jsx": true,
  ".mjs": true,
  ".cjs": true,
  ".mts": true,
  ".cts": true,
};
const compare = (a: string, b: string) => (a < b ? -1 : a > b ? 1 : 0);
const plain = (value: unknown): value is Record<string, any> =>
  value !== null &&
  typeof value === "object" &&
  !Array.isArray(value) &&
  (Object.getPrototypeOf(value) === Object.prototype ||
    Object.getPrototypeOf(value) === null);

export class EngineTrapError extends Error {
  readonly needsWorkerRestart = true;
  constructor(message: string) {
    super(
      `Relate WebAssembly trapped. Restart the worker and reload the snapshot before retrying. ${message}`,
    );
    this.name = "EngineTrapError";
  }
}

function canonical(value: unknown): string {
  if (Array.isArray(value)) return `[${value.map(canonical).join(",")}]`;
  if (plain(value))
    return `{${Object.keys(value)
      .sort(compare)
      .map((key) => `${JSON.stringify(key)}:${canonical(value[key])}`)
      .join(",")}}`;
  return JSON.stringify(value);
}

function validateJSON(value: unknown, depth = 0): void {
  if (depth > 32)
    throw new Error("JSON metadata or parameters are nested too deeply");
  if (value === null || typeof value === "string" || typeof value === "boolean")
    return;
  if (
    typeof value === "number" &&
    Number.isFinite(value) &&
    (!Number.isInteger(value) || Number.isSafeInteger(value))
  )
    return;
  if (Array.isArray(value)) {
    for (const child of value) validateJSON(child, depth + 1);
    return;
  }
  if (plain(value)) {
    for (const child of Object.values(value)) validateJSON(child, depth + 1);
    return;
  }
  throw new Error(
    "Only finite JSON values and safe integer numbers are supported",
  );
}

function validateProperties(value: unknown): asserts value is Properties {
  if (!plain(value))
    throw new Error("Entity and relationship properties must be objects");
  for (const property of Object.values(value)) {
    const values = Array.isArray(property) ? property : [property];
    if (new Set(values.map((item) => typeof item)).size > 1) {
      throw new Error("Property lists must contain one scalar type");
    }
    for (const item of values) {
      if (!["string", "number", "boolean"].includes(typeof item)) {
        throw new Error(
          "Properties must contain scalar values or homogeneous scalar lists without null",
        );
      }
      validateJSON(item);
    }
  }
}

export function validateSeed(input: unknown): GraphSeed {
  if (
    !plain(input) ||
    input.schema_version !== 1 ||
    !Array.isArray(input.nodes) ||
    !Array.isArray(input.edges)
  )
    throw new Error("Expected a BlastRadius graph seed, schema_version 1");
  if (input.nodes.length > MAX_NODES || input.edges.length > MAX_EDGES) {
    throw new Error(
      `Browser seed exceeds ${MAX_NODES} nodes or ${MAX_EDGES} edges`,
    );
  }
  if (
    !plain(input.metadata ?? {}) ||
    !Array.isArray(input.warnings ?? []) ||
    (input.warnings ?? []).some(
      (warning: unknown) => typeof warning !== "string",
    )
  ) {
    throw new Error(
      "Seed metadata must be an object and warnings must be strings",
    );
  }
  validateJSON(input.metadata ?? {});
  const ids = new Set<string>();
  for (const node of input.nodes) {
    if (
      !plain(node) ||
      typeof node.label !== "string" ||
      !IDENTIFIER.test(node.label) ||
      node.label === "Entity" ||
      typeof node.id !== "string" ||
      !node.id.startsWith(`${node.label}:`) ||
      node.id === `${node.label}:` ||
      ids.has(node.id)
    ) {
      throw new Error("Invalid, reserved or duplicate seed node identifier");
    }
    validateProperties(node.properties);
    if (Object.hasOwn(node.properties, "id"))
      throw new Error("Node id is reserved storage metadata");
    if (node.label === "File" && typeof node.properties.path !== "string") {
      throw new Error("File nodes require a path string");
    }
    ids.add(node.id);
  }
  for (const edge of input.edges) {
    if (
      !plain(edge) ||
      typeof edge.type !== "string" ||
      !IDENTIFIER.test(edge.type) ||
      typeof edge.source !== "string" ||
      typeof edge.target !== "string" ||
      !ids.has(edge.source) ||
      !ids.has(edge.target)
    ) {
      throw new Error(
        "Invalid relationship type or unknown relationship endpoint",
      );
    }
    validateProperties(edge.properties);
  }
  const metadata = input.metadata ?? {};
  if (
    metadata.scenarios !== undefined &&
    (!Array.isArray(metadata.scenarios) ||
      metadata.scenarios.some(
        (scenario: unknown) =>
          !plain(scenario) ||
          typeof scenario.title !== "string" ||
          !scenario.title ||
          !["impact", "ghost", "cves", "pr"].includes(scenario.mode) ||
          typeof scenario.target !== "string" ||
          !ids.has(scenario.target),
      ))
  ) {
    throw new Error(
      "Scenario metadata requires a title, supported mode and existing entity target",
    );
  }
  for (const field of ["demo", "git", "browser_coverage", "osv", "embedding"]) {
    if (metadata[field] !== undefined && !plain(metadata[field])) {
      throw new Error(`metadata.${field} must be an object`);
    }
  }
  for (const field of ["url", "revision", "repository", "id", "description"]) {
    if (
      metadata.demo?.[field] !== undefined &&
      typeof metadata.demo[field] !== "string"
    ) {
      throw new Error(`metadata.demo.${field} must be a string`);
    }
  }
  if (
    metadata.git?.commit !== undefined &&
    typeof metadata.git.commit !== "string"
  ) {
    throw new Error("metadata.git.commit must be a string");
  }
  for (const field of ["vectors", "native_vectors"]) {
    const value = metadata.browser_coverage?.[field];
    if (
      value !== undefined &&
      (typeof value !== "number" || value < 0 || !Number.isSafeInteger(value))
    ) {
      throw new Error(
        `metadata.browser_coverage.${field} must be a nonnegative integer`,
      );
    }
  }
  if (
    metadata.osv?.scanned_packages !== undefined &&
    (typeof metadata.osv.scanned_packages !== "number" ||
      metadata.osv.scanned_packages < 0)
  ) {
    throw new Error(
      "metadata.osv.scanned_packages must be a nonnegative number",
    );
  }
  if (
    metadata.embedding?.query_vectors !== undefined &&
    (!plain(metadata.embedding.query_vectors) ||
      Object.values(metadata.embedding.query_vectors).some(
        (value) =>
          !Array.isArray(value) ||
          !value.length ||
          value.some(
            (item) => typeof item !== "number" || !Number.isFinite(item),
          ),
      ))
  ) {
    throw new Error(
      "Semantic preset metadata must map queries to numeric vectors",
    );
  }
  const serialized = JSON.stringify(input);
  if (new TextEncoder().encode(serialized).byteLength > MAX_SEED_BYTES) {
    throw new Error(`Browser seed exceeds ${MAX_SEED_BYTES} bytes`);
  }
  const seed = JSON.parse(serialized) as GraphSeed;
  seed.metadata ??= {};
  seed.warnings ??= [];
  return seed;
}

function isTest(path: string): boolean {
  const parts = path.split("/");
  const name = parts.at(-1) ?? "";
  return (
    parts.includes("tests") ||
    parts.includes("__tests__") ||
    name.startsWith("test_") ||
    name.endsWith("_test.py") ||
    name.includes(".test.") ||
    name.includes(".spec.")
  );
}

function boundedInteger(
  value: unknown,
  fallback: number,
  low: number,
  high: number,
  name: string,
): number {
  const result = value ?? fallback;
  if (
    typeof result !== "number" ||
    !Number.isInteger(result) ||
    result < low ||
    result > high
  ) {
    throw new Error(`${name} must be an integer between ${low} and ${high}`);
  }
  return result;
}

export class Engine {
  private readonly createDatabase: () => DatabaseLike;
  private db: DatabaseLike | null = null;
  private currentSeed: GraphSeed | null = null;
  private poisoned = false;
  private trace: QueryTrace[] = [];
  private elapsed = 0;
  private started = 0;

  constructor(options: { createDatabase: () => DatabaseLike }) {
    this.createDatabase = options.createDatabase;
  }

  dispose(): void {
    if (!this.poisoned) this.db?.free?.();
    this.db = null;
  }

  async handle(request: WorkerRequest): Promise<EngineResult> {
    if (this.poisoned)
      throw new EngineTrapError(
        "This worker cannot safely execute another statement.",
      );
    this.trace = [];
    this.elapsed = 0;
    this.started = performance.now();
    if (!plain(request) || !["string", "number"].includes(typeof request.id)) {
      throw new Error("A request requires a string or numeric id");
    }
    if (request.op === "load") return this.load(request.seed);
    if (request.op === "fixture_edit") return this.fixtureEdit(request);
    if (!this.db || !this.currentSeed)
      throw new Error("Load a repository snapshot first");
    switch (request.op) {
      case "impact":
        return this.impact(request);
      case "ghosts":
        return this.ghosts(request);
      case "cves":
        return this.cves();
      case "search":
        return this.search(request);
      case "query":
        return this.query(request);
      case "what_if":
        return this.whatIf(request);
      default:
        throw new Error("Unknown worker operation");
    }
  }

  private execute(
    database: DatabaseLike,
    query: string,
    params: Properties = {},
    strict = true,
    record = true,
  ): QueryTrace {
    let raw: string;
    try {
      raw = database.execute(query, JSON.stringify(params));
    } catch (error) {
      if (isWasmTrap(error)) {
        this.poisoned = true;
        throw new EngineTrapError(
          error instanceof Error ? error.message : String(error),
        );
      }
      throw error;
    }
    const envelope = JSON.parse(raw) as WireEnvelope;
    if (!Array.isArray(envelope.rows) || !Array.isArray(envelope.columns)) {
      throw new Error("Relate returned an invalid wire envelope");
    }
    this.elapsed +=
      typeof envelope.elapsed_ms === "number" ? envelope.elapsed_ms : 0;
    const operation = { query, params, envelope };
    if (record) this.trace.push(operation);
    if (strict && envelope.error) throw new Error(`Cypher: ${envelope.error}`);
    return operation;
  }

  private run(
    query: string,
    params: Properties = {},
    strict = true,
  ): QueryTrace {
    if (!this.db) throw new Error("Load a repository snapshot first");
    return this.execute(this.db, query, params, strict);
  }

  private finish(
    result: Record<string, any>,
    primary: QueryTrace,
    ids: string[] = [],
    explicitGraph?: Subgraph,
  ): EngineResult {
    let plan = primary.envelope.plan ?? null;
    let planError: string | null = null;
    if (!plan && !/^\s*(EXPLAIN|PROFILE)\b/i.test(primary.query)) {
      const explained = this.run(
        `EXPLAIN ${primary.query}`,
        primary.params,
        false,
      );
      plan = explained.envelope.plan ?? null;
      planError = explained.envelope.error;
    }
    const subgraph = explicitGraph ?? this.subgraph(ids);
    return {
      ...result,
      query: primary.query,
      params: primary.params,
      envelope: primary.envelope,
      plan,
      plan_error: planError,
      engine_elapsed_ms: Number(this.elapsed.toFixed(4)),
      wall_elapsed_ms: Number((performance.now() - this.started).toFixed(3)),
      subgraph,
      trace: this.trace.slice(),
    };
  }

  private load(input: unknown): EngineResult {
    const seed = validateSeed(input);
    let candidate: DatabaseLike;
    try {
      candidate = this.createDatabase();
    } catch (error) {
      if (isWasmTrap(error)) {
        this.poisoned = true;
        throw new EngineTrapError(String(error));
      }
      throw error;
    }
    try {
      const write = (query: string, params: Properties = {}) =>
        this.execute(candidate, query, params, true, false);
      write(
        "CREATE CONSTRAINT entity_id_key FOR (n:Entity) REQUIRE n.id IS KEY",
      );
      const labels = new Map<string, GraphNode[]>();
      for (const node of seed.nodes) {
        const group = labels.get(node.label) ?? [];
        group.push(node);
        labels.set(node.label, group);
      }
      for (const [label, nodes] of [...labels].sort((a, b) =>
        compare(a[0], b[0]),
      )) {
        for (let start = 0; start < nodes.length; start += 100) {
          write(
            `UNWIND $rows AS row CREATE (n:Entity:${label}) SET n = row.properties SET n.id = row.id`,
            { rows: nodes.slice(start, start + 100) },
          );
        }
      }
      const relations = new Map<string, GraphEdge[]>();
      for (const edge of seed.edges) {
        const group = relations.get(edge.type) ?? [];
        group.push(edge);
        relations.set(edge.type, group);
      }
      for (const [type, edges] of [...relations].sort((a, b) =>
        compare(a[0], b[0]),
      )) {
        for (let start = 0; start < edges.length; start += 100) {
          write(
            "UNWIND $rows AS row MATCH (s:Entity {id:row.source}), (t:Entity {id:row.target}) " +
              `CREATE (s)-[r:${type}]->(t) SET r = row.properties`,
            { rows: edges.slice(start, start + 100) },
          );
        }
      }
      write(
        'CREATE (:BlastRadiusSnapshot {id:"snapshot",schema_version:1,metadata:$metadata,warnings:$warnings})',
        {
          metadata: JSON.stringify(seed.metadata ?? {}),
          warnings: JSON.stringify(seed.warnings ?? []),
        },
      );
      write(FULLTEXT);
      const dimensions = new Set(
        seed.nodes
          .filter(
            (node) =>
              node.label === "Symbol" &&
              Array.isArray(node.properties.embedding),
          )
          .map((node) => (node.properties.embedding as unknown[]).length),
      );
      if (dimensions.size) {
        const dimension = [...dimensions][0];
        if (dimensions.size !== 1 || dimension < 1 || dimension > 4096) {
          throw new Error(
            "Embedding dimensions must agree and be between 1 and 4096",
          );
        }
        write(
          "CREATE VECTOR INDEX symbol_vec FOR (s:Symbol) ON (s.embedding) " +
            'OPTIONS {indexConfig:{"vector.dimensions":$dimensions}}',
          { dimensions: dimension },
        );
      }
    } catch (error) {
      if (!this.poisoned) candidate.free?.();
      throw error;
    }
    this.db?.free?.();
    this.db = candidate;
    this.currentSeed = seed;
    const primary = this.run("MATCH (n:Entity) RETURN count(n) AS nodes");
    const edgeCount = this.run(
      "MATCH (:Entity)-[r]->(:Entity) RETURN count(r) AS edges",
    );
    if (
      primary.envelope.rows[0].nodes !== seed.nodes.length ||
      edgeCount.envelope.rows[0].edges !== seed.edges.length
    ) {
      throw new Error("Hydrated graph counts differ from the source snapshot");
    }
    const overview = this.run(
      "MATCH (n:Entity) RETURN n.id AS id ORDER BY n.id LIMIT 100",
    );
    const result = this.finish(
      {
        nodes: seed.nodes.length,
        edges: seed.edges.length,
        metadata: seed.metadata,
        warnings: seed.warnings,
        hydrated: true,
      },
      primary,
      overview.envelope.rows.map((row) => row.id),
    );
    result.hydration_ms = result.wall_elapsed_ms;
    return result;
  }

  private snapshot(): { metadata: Record<string, any>; warnings: string[] } {
    const rows = this.run(
      'MATCH (s:BlastRadiusSnapshot {id:"snapshot"}) ' +
        "RETURN s.metadata AS metadata,s.warnings AS warnings",
    ).envelope.rows;
    if (rows.length !== 1)
      throw new Error("The browser graph has no valid snapshot metadata");
    return {
      metadata: JSON.parse(rows[0].metadata),
      warnings: JSON.parse(rows[0].warnings),
    };
  }

  private resolve(entity: string): Record<string, any> {
    let rows = this.run(
      "MATCH (n:Entity) WHERE n.id=$entity " +
        "RETURN n.id AS id,labels(n) AS labels,properties(n) AS properties",
      { entity },
    ).envelope.rows;
    if (!rows.length)
      rows = this.run(
        "MATCH (n:Entity) WHERE n.name=$entity OR n.path=$entity " +
          "RETURN n.id AS id,labels(n) AS labels,properties(n) AS properties ORDER BY n.id",
        { entity },
      ).envelope.rows;
    if (!rows.length)
      throw new Error(`No indexed entity matches ${JSON.stringify(entity)}`);
    if (rows.length > 1)
      throw new Error(
        `Multiple entities match ${JSON.stringify(entity)}; use an exact id: ${rows.map((row) => row.id).join(", ")}`,
      );
    return rows[0];
  }

  private packageFiles(root: Record<string, any>): Record<string, any>[] {
    const initial = root.labels.includes("Package")
      ? [{ id: root.id }]
      : this.run(
          "MATCH (v:Entity {id:$id})-[:AFFECTS]->(p:Package) RETURN p.id AS id",
          { id: root.id },
        ).envelope.rows;
    const chains = new Map<string, string[]>(
      initial.map((row) => [row.id, [row.id]]),
    );
    let frontier = [...chains.keys()].sort(compare);
    for (let depth = 0; depth < 12 && frontier.length; depth++) {
      const rows = this.run(
        "MATCH (p:Package)-[:DEPENDS_ON]->(target:Package) WHERE target.id IN $ids " +
          "RETURN p.id AS id,target.id AS target ORDER BY p.id,target.id",
        { ids: frontier },
      ).envelope.rows;
      const next: string[] = [];
      for (const row of rows)
        if (!chains.has(row.id)) {
          chains.set(row.id, [row.id, ...chains.get(row.target)!]);
          next.push(row.id);
        }
      frontier = next;
    }
    return this.run(
      "MATCH (f:File)-[:IMPORTS_PKG]->(p:Package) WHERE p.id IN $ids " +
        "RETURN f.id AS id,f.path AS path,p.id AS package ORDER BY f.id,p.id",
      { ids: [...chains.keys()].sort(compare) },
    ).envelope.rows.map((row) => ({
      ...row,
      type: "PACKAGE_REACHABILITY",
      evidence: {
        kind: "package",
        package_chain: chains.get(row.package),
        evidence: "Observed package dependency chain (at most 12 package hops)",
      },
    }));
  }

  private impact(request: WorkerRequest): EngineResult {
    if (
      !Array.isArray(request.entities) ||
      !request.entities.length ||
      request.entities.some((entity) => typeof entity !== "string" || !entity)
    ) {
      throw new Error("At least one entity id or name string is required");
    }
    const hops = boundedInteger(request.hops, 3, 1, 8, "hops");
    const maximum = boundedInteger(
      request.max_results,
      500,
      1,
      2000,
      "max_results",
    );
    const direction: Direction = request.direction ?? "downstream";
    if (!["downstream", "upstream", "both"].includes(direction))
      throw new Error("Invalid traversal direction");
    const roots = [
      ...new Map(
        request.entities.map((entity) => {
          const root = this.resolve(entity);
          return [root.id, root];
        }),
      ).values(),
    ];
    const paths = new Map<string, Record<string, any>[]>();
    const names = new Map<string, string>();
    const anchors = new Set<string>();
    const seeds = new Map<string, Record<string, any>[]>();
    const consumerSeeds = new Set<string>();
    const providerOnlyKinds = new Map<string, Set<string>>();
    const choose = (
      map: Map<string, Record<string, any>[]>,
      id: string,
      path: Record<string, any>[],
    ) => {
      if (!map.has(id) || canonical(path) < canonical(map.get(id)))
        map.set(id, path);
    };
    for (const root of [...roots].sort((a, b) => compare(a.id, b.id))) {
      const labels = root.labels as string[];
      if (labels.includes("File")) {
        paths.set(root.id, []);
        names.set(root.id, root.properties.path);
        anchors.add(root.id);
      } else if (labels.includes("Symbol")) {
        const rows = this.run(
          "MATCH (f:File)-[:DECLARES]->(s:Entity {id:$id}) " +
            "RETURN DISTINCT f.id AS id,f.path AS path ORDER BY f.id",
          { id: root.id },
        ).envelope.rows;
        if (rows.length !== 1)
          throw new Error(
            `Symbol must have one declaring File in the index: ${root.id}`,
          );
        for (const row of rows) {
          paths.set(row.id, []);
          names.set(row.id, row.path);
          anchors.add(row.id);
        }
      } else {
        let rows: Record<string, any>[];
        if (labels.includes("Service"))
          rows = this.run(
            "MATCH (s:Entity {id:$id})-[r:OWNS_FILE]->(f:File) " +
              "RETURN f.id AS id,f.path AS path,type(r) AS type,properties(r) AS evidence",
            { id: root.id },
          ).envelope.rows;
        else if (labels.includes("Package") || labels.includes("Vulnerability"))
          rows = this.packageFiles(root);
        else if (labels.includes("Contract")) {
          const rels =
            direction === "upstream"
              ? "DECLARES_CONTRACT"
              : "READS_CONTRACT|WRITES_CONTRACT|DECLARES_CONTRACT";
          rows = this.run(
            `MATCH (f:File)-[r:${rels}]->` +
              "(n:Entity {id:$id}) RETURN f.id AS id,f.path AS path,type(r) AS type,properties(r) AS evidence " +
              "ORDER BY f.id,type(r)",
            { id: root.id },
          ).envelope.rows;
        } else if (labels.includes("EnvVar") || labels.includes("Endpoint")) {
          const rels =
            direction === "upstream"
              ? "DECLARES_ENV|EXPOSES_ROUTE"
              : "READS_ENV|DECLARES_ENV|CALLS_ROUTE|EXPOSES_ROUTE";
          rows = this.run(
            `MATCH (f:File)-[r:${rels}]->(n:Entity {id:$id}) ` +
              "RETURN f.id AS id,f.path AS path,type(r) AS type,properties(r) AS evidence ORDER BY f.id,type(r)",
            { id: root.id },
          ).envelope.rows;
        } else
          throw new Error(
            `Impact is unsupported for this entity type: ${root.id}`,
          );
        for (const row of rows.sort((a, b) =>
          compare(canonical(a), canonical(b)),
        )) {
          const providerKind = PROVIDER_SEED_KINDS[row.type];
          if (providerKind) {
            const set = providerOnlyKinds.get(row.id) ?? new Set<string>();
            set.add(providerKind);
            providerOnlyKinds.set(row.id, set);
          } else consumerSeeds.add(row.id);
          choose(seeds, row.id, [
            {
              ...row.evidence,
              source: labels.includes("Service") ? root.id : row.id,
              target: labels.includes("Service") ? row.id : root.id,
              type: row.type,
            },
          ]);
          names.set(row.id, row.path);
        }
      }
    }
    const changedFiles = [...new Set([...anchors, ...seeds.keys()])].sort(
      compare,
    );
    let truncated = false;
    let primary = this.trace.at(-1)!;
    for (let depth = 0; depth < hops; depth++) {
      const frontier = [...paths]
        .filter(([, path]) => path.length === depth)
        .map(([id]) => id)
        .sort(compare);
      const candidates =
        depth === 0 ? new Map(seeds) : new Map<string, Record<string, any>[]>();
      if (frontier.length) {
        const outgoing = direction === "upstream";
        const pattern =
          direction === "both"
            ? "(f:File)-[r:DEPENDS_ON]-(target:File)"
            : outgoing
              ? "(f:File)<-[r:DEPENDS_ON]-(target:File)"
              : "(f:File)-[r:DEPENDS_ON]->(target:File)";
        const step = this.run(
          `MATCH ${pattern} WHERE target.id IN $frontier RETURN f.id AS id,f.path AS path,` +
            "target.id AS target,startNode(r).id AS edge_source,endNode(r).id AS edge_target," +
            "properties(r) AS evidence ORDER BY f.id,target.id",
          { frontier },
        );
        if (depth === 0 && anchors.size) primary = step;
        for (const row of step.envelope.rows)
          if (!paths.has(row.id)) {
            if (
              row.edge_target === row.target &&
              !anchors.has(row.target) &&
              !consumerSeeds.has(row.target) &&
              providerOnlyKinds
                .get(row.target)
                ?.has(String(row.evidence?.kind ?? ""))
            ) {
              continue;
            }
            choose(candidates, row.id, [
              ...paths.get(row.target)!,
              {
                ...row.evidence,
                source: row.edge_source,
                target: row.edge_target,
                type: "DEPENDS_ON",
                ...(direction === "downstream"
                  ? {}
                  : { traversal_direction: direction }),
              },
            ]);
            names.set(row.id, row.path);
          }
      }
      for (const id of paths.keys()) candidates.delete(id);
      const available = maximum - (paths.size - anchors.size);
      const ordered = [...candidates.keys()].sort(compare);
      truncated ||= ordered.length > available;
      for (const id of ordered.slice(0, available))
        paths.set(id, candidates.get(id)!);
    }
    const ghosts = this.run(
      "MATCH (f:File)-[r:CO_CHANGED_WITH]->(partner:File) WHERE f.id IN $files " +
        "RETURN f.path AS source,partner.path AS partner,partner.id AS id,properties(r) AS evidence " +
        "ORDER BY f.path,partner.path",
      { files: changedFiles },
    ).envelope.rows;
    const affected = [...paths]
      .sort((a, b) => a[1].length - b[1].length || compare(a[0], b[0]))
      .filter(([id]) => !anchors.has(id))
      .map(([id, evidence]) => ({
        id,
        path: names.get(id),
        hops: evidence.length,
        evidence,
      }));
    const symbolPaths = new Map<string, Record<string, any>[]>(
      roots
        .filter((root) => root.labels.includes("Symbol"))
        .map((root) => [root.id, []]),
    );
    const affectedSymbols: Record<string, any>[] = [];
    for (let depth = 0; depth < hops; depth++) {
      const frontier = [...symbolPaths]
        .filter(([, path]) => path.length === depth)
        .map(([id]) => id);
      if (!frontier.length) break;
      const pattern =
        direction === "upstream"
          ? "(caller:Symbol)<-[r:CALLS]-(target:Symbol)"
          : direction === "both"
            ? "(caller:Symbol)-[r:CALLS]-(target:Symbol)"
            : "(caller:Symbol)-[r:CALLS]->(target:Symbol)";
      const rows = this.run(
        `MATCH ${pattern} WHERE target.id IN $ids RETURN caller.id AS id,caller.name AS name,` +
          "caller.file AS file,target.id AS target,startNode(r).id AS edge_source,endNode(r).id AS edge_target," +
          "properties(r) AS evidence ORDER BY caller.id,target.id",
        { ids: frontier },
      ).envelope.rows;
      for (const row of rows.sort((a, b) =>
        compare(canonical(a), canonical(b)),
      )) {
        if (symbolPaths.has(row.id)) continue;
        if (affectedSymbols.length >= maximum) {
          truncated = true;
          continue;
        }
        const evidence = [
          ...symbolPaths.get(row.target)!,
          {
            ...row.evidence,
            source: row.edge_source,
            target: row.edge_target,
            type: "CALLS",
            ...(direction === "downstream"
              ? {}
              : { traversal_direction: direction }),
          },
        ];
        symbolPaths.set(row.id, evidence);
        affectedSymbols.push({
          id: row.id,
          name: row.name,
          file: row.file,
          hops: evidence.length,
          evidence,
        });
      }
    }
    const { warnings } = this.snapshot();
    return this.finish(
      {
        roots,
        affected,
        affected_symbols: affectedSymbols,
        hops,
        direction,
        truncated,
        warnings,
        co_change_warnings: ghosts
          .sort((a, b) => compare(canonical(a), canonical(b)))
          .filter((row) => !paths.has(row.id))
          .map((row) => this.ghostDetails(row)),
        suggested_tests: [...paths.keys()]
          .map((id) => names.get(id)!)
          .filter(isTest)
          .sort(compare),
      },
      primary,
      [
        ...roots.map((root) => root.id),
        ...symbolPaths.keys(),
        ...anchors,
        ...paths.keys(),
        ...affected.flatMap((item) =>
          item.evidence.flatMap((step) => [
            step.source,
            step.target,
            ...(step.package_chain ?? []),
          ]),
        ),
      ],
    );
  }

  private ghosts(request: WorkerRequest): EngineResult {
    const limit = boundedInteger(request.limit, 100, 1, 1000, "limit");
    if (
      request.entities !== undefined &&
      (!Array.isArray(request.entities) ||
        request.entities.some(
          (entity) => typeof entity !== "string" || !entity,
        ))
    ) {
      throw new Error("Ghost filters must be entity id or name strings");
    }
    const ids = (request.entities ?? []).map(
      (entity) => this.resolve(entity).id,
    );
    const primary = this.run(
      "MATCH (f:File)-[r:CO_CHANGED_WITH]->(partner:File) " +
        "WHERE size($ids)=0 OR f.id IN $ids OR partner.id IN $ids " +
        "RETURN f.id AS source_id,f.path AS source,partner.id AS id,partner.path AS partner,properties(r) AS evidence " +
        "ORDER BY r.confidence DESC,r.shared_commits DESC,f.id,partner.id LIMIT $limit",
      { ids, limit },
    );
    return this.finish(
      {
        pairs: primary.envelope.rows.map((row) => this.ghostDetails(row)),
        warnings: this.snapshot().warnings,
      },
      primary,
      primary.envelope.rows.flatMap((row) => [row.source_id, row.id]),
    );
  }

  private ghostDetails(row: Record<string, any>): Record<string, any> {
    const evidence = row.evidence ?? {};
    const ratio = evidence.author_overlap;
    const available =
      typeof ratio === "number" &&
      ratio >= 0 &&
      ratio <= 1 &&
      typeof evidence.primary_author_overlap === "boolean" &&
      Number.isInteger(evidence.shared_author_count) &&
      evidence.shared_author_count >= 0;
    const author: Record<string, any> = { available, complete: false };
    if (available) {
      Object.assign(author, {
        complete: evidence.author_evidence_complete === true,
        overlap: ratio,
        primary_overlap: evidence.primary_author_overlap,
        shared_author_count: evidence.shared_author_count,
      });
      for (const key of [
        "source_primary_authors",
        "target_primary_authors",
        "shared_authors",
      ]) {
        const values = evidence[key];
        author[key] =
          Array.isArray(values) &&
          values.every((value) => typeof value === "string")
            ? values.slice(0, 3)
            : [];
      }
    }
    const samples: { sha: string; subject: string }[] = [];
    if (
      Array.isArray(evidence.sample_commit_shas) &&
      Array.isArray(evidence.sample_commit_subjects)
    ) {
      const count = Math.min(
        3,
        evidence.sample_commit_shas.length,
        evidence.sample_commit_subjects.length,
      );
      for (let index = 0; index < count; index++) {
        const sha = evidence.sample_commit_shas[index],
          subject = evidence.sample_commit_subjects[index];
        if (typeof sha === "string" && sha && typeof subject === "string")
          samples.push({ sha, subject });
      }
    }
    return {
      ...row,
      author_evidence: author,
      sample_commits: samples,
      sample_subjects_available: samples.length > 0,
    };
  }

  private cves(): EngineResult {
    const primary = this.run(
      "MATCH (v:Vulnerability)-[a:AFFECTS]->(pkg:Package) " +
        "RETURN v.id AS source,properties(v) AS source_properties,properties(a) AS properties," +
        "pkg.id AS target,properties(pkg) AS target_properties ORDER BY v.id,pkg.id",
    );
    const { metadata, warnings } = this.snapshot();
    const affects = primary.envelope.rows;
    const nodeLabels = new Map<string, string[]>();
    const adjacency = new Map<
      string,
      { target: string; evidence: Record<string, any> }[]
    >();
    const entries = new Set<string>();
    const imports = new Set<string>();
    if (affects.length) {
      const edges = this.run(
        "MATCH (s:Entity)-[r:DEPENDS_ON|IMPORTS|IMPORTS_PKG|EXPOSES_ROUTE|DECLARES]->(t:Entity) " +
          "RETURN s.id AS source,labels(s) AS source_labels,type(r) AS type," +
          "properties(r) AS properties,t.id AS target,labels(t) AS target_labels " +
          "ORDER BY s.id,t.id,type(r)",
      );
      for (const row of edges.envelope.rows) {
        const s = row.source_labels as string[],
          t = row.target_labels as string[];
        nodeLabels.set(row.source, s);
        nodeLabels.set(row.target, t);
        let start = row.source,
          end = row.target,
          direction = "forward";
        let allowed =
          (row.type === "DEPENDS_ON" &&
            s.includes("Package") &&
            t.includes("Package")) ||
          (row.type === "IMPORTS" &&
            s.includes("File") &&
            t.includes("File")) ||
          (row.type === "IMPORTS_PKG" &&
            s.includes("File") &&
            t.includes("Package"));
        if (
          row.type === "EXPOSES_ROUTE" &&
          (s.includes("File") || s.includes("Symbol")) &&
          t.includes("Endpoint")
        ) {
          allowed = true;
          start = row.target;
          end = row.source;
          direction = "reverse";
          entries.add(row.target);
        } else if (
          row.type === "DECLARES" &&
          s.includes("File") &&
          t.includes("Symbol")
        ) {
          allowed = true;
          start = row.target;
          end = row.source;
          direction = "reverse";
        }
        if (allowed) {
          const edge = {
            target: end,
            evidence: {
              ...row.properties,
              source: row.source,
              target: row.target,
              type: row.type,
              direction,
            },
          };
          const group = adjacency.get(start) ?? [];
          group.push(edge);
          adjacency.set(start, group);
        }
        if (row.type === "IMPORTS_PKG") imports.add(row.target);
      }
    }
    for (const edges of adjacency.values())
      edges.sort(
        (a, b) =>
          compare(a.target, b.target) ||
          compare(canonical(a.evidence), canonical(b.evidence)),
      );
    const parents = new Map<
      string,
      { parent: string | null; evidence: Record<string, any> | null }
    >();
    const queue = [...entries].sort(compare);
    for (const entry of queue)
      parents.set(entry, { parent: null, evidence: null });
    for (let cursor = 0; cursor < queue.length; cursor++)
      for (const edge of adjacency.get(queue[cursor]) ?? []) {
        if (!parents.has(edge.target)) {
          parents.set(edge.target, {
            parent: queue[cursor],
            evidence: edge.evidence,
          });
          queue.push(edge.target);
        }
      }
    const imported = new Set(imports),
      packageQueue = [...imports];
    for (let cursor = 0; cursor < packageQueue.length; cursor++)
      for (const edge of adjacency.get(packageQueue[cursor]) ?? []) {
        if (
          nodeLabels.get(edge.target)?.includes("Package") &&
          !imported.has(edge.target)
        ) {
          imported.add(edge.target);
          packageQueue.push(edge.target);
        }
      }
    const endpointFiles = new Set(
      [...parents.keys()].filter((nid) =>
        nodeLabels.get(nid)?.includes("File"),
      ),
    );
    const pkgTokens = new Map<string, Set<string>>();
    const sinkQueue: string[] = [];
    for (const [src, outEdges] of adjacency.entries()) {
      if (!endpointFiles.has(src)) continue;
      for (const edge of outEdges) {
        if (edge.evidence.type !== "IMPORTS_PKG") continue;
        if (!pkgTokens.has(edge.target)) pkgTokens.set(edge.target, new Set());
        const toks = pkgTokens.get(edge.target)!;
        const syms = edge.evidence.imported_symbols;
        if (Array.isArray(syms)) {
          for (const s of syms) if (typeof s === "string") toks.add(s);
        }
        const sub = edge.evidence.submodule;
        if (typeof sub === "string" && sub) {
          toks.add(sub);
          const leaf = sub.split(".").at(-1)?.split("/").at(-1);
          if (leaf) toks.add(leaf);
        }
        if (toks.size) sinkQueue.push(edge.target);
      }
    }
    for (let cursor = 0; cursor < sinkQueue.length; cursor++) {
      const pnode = sinkQueue[cursor];
      const curToks = pkgTokens.get(pnode);
      if (!curToks) continue;
      for (const edge of adjacency.get(pnode) ?? []) {
        if (!nodeLabels.get(edge.target)?.includes("Package")) continue;
        if (!pkgTokens.has(edge.target)) pkgTokens.set(edge.target, new Set());
        const dst = pkgTokens.get(edge.target)!;
        const before = dst.size;
        for (const t of curToks) dst.add(t);
        if (dst.size > before) sinkQueue.push(edge.target);
      }
    }
    const grouped: Record<string, Record<string, any>[]> = {
      reachable: [],
      unknown: [],
      not_observed: [],
    };
    const warningAffects = (warning: string, ecosystem: string): boolean => {
      if (warning.startsWith("Python syntax error"))
        return ecosystem === "PyPI";
      if (
        warning.startsWith("TypeScript syntax error") ||
        warning.startsWith("Source syntax errors")
      )
        return ecosystem === "npm";
      if (warning.startsWith("Skipped oversized")) {
        const idx = warning.indexOf(": ");
        if (idx < 0) return true;
        const skipped = warning.slice(idx + 2);
        const name = skipped.split("/").at(-1) ?? "";
        const dot = name.lastIndexOf(".");
        const suffix = dot >= 0 ? name.slice(dot).toLowerCase() : "";
        if (
          suffix === ".py" ||
          ["uv.lock", "poetry.lock", "Pipfile", "pyproject.toml"].includes(
            name,
          ) ||
          (name.startsWith("requirements") && name.endsWith(".txt"))
        )
          return ecosystem === "PyPI";
        if (
          JS_SUFFIXES[suffix] ||
          [
            "package.json",
            "package-lock.json",
            "yarn.lock",
            "pnpm-lock.yaml",
          ].includes(name)
        )
          return ecosystem === "npm";
        if (suffix === ".go" || name === "go.mod") return ecosystem === "Go";
        if (suffix === ".rs" || name === "Cargo.lock")
          return ecosystem === "crates.io";
        if (suffix === ".rb" || name === "Gemfile.lock")
          return ecosystem === "RubyGems";
        if (suffix === ".php" || name === "composer.lock")
          return ecosystem === "Packagist";
        return false;
      }
      if (warning.startsWith("Ambiguous local import"))
        return warning.includes(".py:")
          ? ecosystem === "PyPI"
          : ecosystem === "npm";
      return false;
    };
    const ecosystemIncomplete = (ecosystem: string): boolean => {
      const sc = metadata.supplychain ?? {};
      const scInc = Array.isArray(sc.incomplete_ecosystems)
        ? sc.incomplete_ecosystems.includes(ecosystem)
        : Boolean(sc.incomplete);
      const osv = metadata.osv ?? {};
      const osvInc = plain(osv.ecosystem_complete)
        ? osv.ecosystem_complete[ecosystem] === false
        : osv.complete === false;
      return (
        scInc || osvInc || warnings.some((w) => warningAffects(w, ecosystem))
      );
    };
    for (const edge of affects.sort(
      (a, b) => compare(a.source, b.source) || compare(a.target, b.target),
    )) {
      const vulnerability = edge.source_properties,
        pkg = edge.target_properties;
      const ecosystem = String(pkg.ecosystem ?? "");
      const state = parents.has(edge.target)
        ? "reachable"
        : !entries.size ||
            imported.has(edge.target) ||
            ecosystemIncomplete(ecosystem) ||
            ["failed", "details_incomplete", "not_scannable"].includes(
              pkg.osv_status,
            )
          ? "unknown"
          : "not_observed";
      const evidence: {
        nodes: string[];
        relationships: Record<string, any>[];
      } = { nodes: [], relationships: [] };
      if (parents.has(edge.target)) {
        let cursor: string | null = edge.target;
        while (cursor !== null) {
          evidence.nodes.push(cursor);
          const parent = parents.get(cursor)!;
          if (parent.evidence) evidence.relationships.push(parent.evidence);
          cursor = parent.parent;
        }
        evidence.nodes.reverse();
        evidence.relationships.reverse();
      }
      const vulnSinks = Array.isArray(vulnerability.vulnerable_sinks)
        ? vulnerability.vulnerable_sinks.filter(
            (s: unknown): s is string => typeof s === "string",
          )
        : [];
      let matchedSinks: string[] = [];
      let sinkStatus = "not_reached";
      if (state === "reachable") {
        if (vulnSinks.length) {
          const obs = pkgTokens.get(edge.target) ?? new Set<string>();
          matchedSinks = [...vulnSinks].filter((s) => obs.has(s)).sort(compare);
          sinkStatus = matchedSinks.length ? "sink_reachable" : "package_only";
        } else {
          sinkStatus = "unscoped";
        }
      }
      grouped[state].push({
        advisory_id: vulnerability.name ?? edge.source,
        vulnerability_id: edge.source,
        package_id: edge.target,
        package: pkg.name ?? "",
        version: pkg.version ?? "",
        ecosystem: pkg.ecosystem ?? "",
        state,
        sink_status: sinkStatus,
        vulnerable_sinks: vulnSinks,
        matched_sinks: matchedSinks,
        severity:
          edge.properties.severity ?? vulnerability.severity ?? "UNKNOWN",
        cvss: edge.properties.cvss ?? vulnerability.cvss ?? -1,
        summary: vulnerability.summary ?? "",
        cve_id: vulnerability.cve_id ?? "",
        url: vulnerability.url ?? "",
        fixed_versions:
          edge.properties.fixed_versions ?? vulnerability.fixed_versions ?? [],
        entrypoint: evidence.nodes[0] ?? null,
        evidence,
        interpretation:
          sinkStatus === "sink_reachable"
            ? "Observed static endpoint -> sink symbol path; exploitability still depends on untrusted input."
            : sinkStatus === "package_only"
              ? "Package is imported along an endpoint path, but none of the advisory's vulnerable sinks were observed."
              : state === "reachable"
                ? "A supported static endpoint/import path was observed; exploitability is not established."
                : "No supported endpoint path was observed; this does not establish safety.",
      });
    }
    const findings = Object.values(grouped).flat();
    return this.finish(
      {
        ...grouped,
        findings,
        counts: Object.fromEntries(
          Object.entries(grouped).map(([key, values]) => [key, values.length]),
        ),
        scan: metadata.osv ?? { complete: false, status: "not_run" },
        warnings,
        limitations: [
          "Reachability is file/package-level static evidence, not proof of exploitability.",
          "Dynamic imports, reflection, unsupported languages and deployment configuration may hide paths.",
          "Not observed never means safe or dead; scan failures and unresolved versions remain unknown.",
        ],
      },
      primary,
      findings.flatMap((finding) => [
        finding.vulnerability_id,
        finding.package_id,
        ...finding.evidence.nodes,
      ]),
    );
  }

  private search(request: WorkerRequest): EngineResult {
    const query = request.query;
    if (typeof query !== "string" || query.length > 2000)
      throw new Error(
        "Search query must be a string of at most 2000 characters",
      );
    const limit = boundedInteger(request.limit, 25, 1, 200, "limit");
    const { metadata } = this.snapshot();
    const terms = (query.toLowerCase().match(/[\p{L}\p{N}_]+/gu) ?? []).join(
      " ",
    );
    const vectors = metadata.embedding?.query_vectors ?? {};
    const key = Object.keys(vectors).find(
      (item) => item.toLowerCase() === query.toLowerCase(),
    );
    const vector = key ? vectors[key] : null;
    const warnings: string[] = [];
    const branches = [
      "MATCH (n:Entity) WHERE toLower(n.id) CONTAINS toLower($raw_query) " +
        "WITH n ORDER BY n.id LIMIT $limit " +
        "WITH collect({node: n, raw_score: 1.0}) AS rows " +
        "UNWIND CASE WHEN size(rows) = 0 THEN [] ELSE range(0, size(rows) - 1) END AS idx " +
        "RETURN rows[idx].node AS n, 'exact' AS kind, rows[idx].raw_score AS raw_score, 1.0 / (61 + idx) AS rrf",
    ];
    const params: Properties = { raw_query: query, limit };
    if (terms) {
      branches.push(
        "MATCH (n:Entity) SEARCH n IN (FULLTEXT INDEX search_entities FOR $query LIMIT $limit) " +
          "SCORE AS score WITH n, score ORDER BY score DESC, n.id " +
          "WITH collect({node: n, raw_score: score}) AS rows " +
          "UNWIND CASE WHEN size(rows) = 0 THEN [] ELSE range(0, size(rows) - 1) END AS idx " +
          "RETURN rows[idx].node AS n, 'fulltext' AS kind, rows[idx].raw_score AS raw_score, 1.0 / (61 + idx) AS rrf",
      );
      params.query = terms;
    }
    if (vector && metadata.embedding?.symbols) {
      branches.push(
        "MATCH (n:Symbol) SEARCH n IN (VECTOR INDEX symbol_vec FOR $vector LIMIT $limit) " +
          "SCORE AS score WITH n, score ORDER BY score DESC, n.id " +
          "WITH collect({node: n, raw_score: score}) AS rows " +
          "UNWIND CASE WHEN size(rows) = 0 THEN [] ELSE range(0, size(rows) - 1) END AS idx " +
          "RETURN rows[idx].node AS n, 'vector' AS kind, rows[idx].raw_score AS raw_score, 1.0 / (61 + idx) AS rrf",
      );
      params.vector = vector;
    } else if (metadata.embedding?.symbols) {
      warnings.push(
        "Semantic queries use exported preset vectors; other queries use native full-text and exact matching.",
      );
    }
    const cypher =
      `CALL () {\n  ${branches.join("\n  UNION ALL\n  ")}\n}\n` +
      "WITH n, sum(rrf) AS score, collect({kind: kind, score: raw_score}) AS reasons, " +
      "max(CASE WHEN kind = 'exact' THEN 1 ELSE 0 END) AS is_exact\n" +
      "RETURN n.id AS id, labels(n) AS labels, properties(n) AS properties, score, reasons\n" +
      "ORDER BY is_exact DESC, score DESC, id ASC\n" +
      "LIMIT $limit";
    const primary = this.run(cypher, params);
    const ordered: Record<string, any>[] = primary.envelope.rows.map(
      (item: Record<string, any>) => {
        const properties = { ...item.properties };
        delete properties.id;
        delete properties.embedding;
        return { ...item, properties };
      },
    );
    return this.finish(
      {
        matches: ordered,
        warnings,
        semantic_used: Boolean(vector),
        semantic_presets: Object.keys(vectors),
      },
      primary,
      ordered.map((item) => item.id),
    );
  }

  private query(request: WorkerRequest): EngineResult {
    if (
      typeof request.query !== "string" ||
      !request.query.trim() ||
      request.query.length > 100_000
    ) {
      throw new Error(
        "Cypher must be a nonempty string of at most 100000 characters",
      );
    }
    if (!plain(request.params ?? {}))
      throw new Error("Cypher parameters must be an object");
    validateJSON(request.params ?? {});
    const primary = this.run(request.query, request.params ?? {}, false);
    const foundNodes = new Map<string, GraphNode>();
    const nativeIds = new Map<string, string>();
    const relationships: Record<string, any>[] = [];
    const ids: string[] = [];
    const visit = (value: any, depth = 0): void => {
      if (depth > 32 || value === null) return;
      if (Array.isArray(value)) {
        for (const child of value) visit(child, depth + 1);
        return;
      }
      if (plain(value)) {
        if (
          value.kind === "node" &&
          Array.isArray(value.labels) &&
          plain(value.properties)
        ) {
          const id =
            typeof value.properties.id === "string"
              ? value.properties.id
              : `native:${value.id}`;
          const properties = { ...value.properties };
          delete properties.id;
          delete properties.embedding;
          nativeIds.set(String(value.id), id);
          foundNodes.set(id, {
            id,
            label:
              value.labels.find((label: string) => label !== "Entity") ??
              "Node",
            properties,
          });
          ids.push(id);
        } else if (value.kind === "relationship") relationships.push(value);
        else for (const child of Object.values(value)) visit(child, depth + 1);
      } else if (
        typeof value === "string" &&
        /^[A-Za-z][A-Za-z0-9_]*:.+/.test(value)
      )
        ids.push(value);
    };
    for (const row of primary.envelope.rows) visit(row);
    const graph = this.subgraph(ids);
    for (const node of graph.nodes) foundNodes.set(node.id, node);
    const keptNodes = [...foundNodes.values()].slice(0, MAX_DISPLAY_NODES);
    const keptIds = new Set(keptNodes.map((node) => node.id));
    const edges = [...graph.edges];
    for (const relationship of relationships) {
      const source = nativeIds.get(String(relationship.start_node)),
        target = nativeIds.get(String(relationship.end_node));
      if (source && target && keptIds.has(source) && keptIds.has(target))
        edges.push({
          source,
          target,
          type: relationship.type,
          properties: relationship.properties ?? {},
        });
    }
    const uniqueEdges = [
      ...new Map(edges.map((edge) => [canonical(edge), edge])).values(),
    ];
    return this.finish(
      { warnings: primary.envelope.error ? [primary.envelope.error] : [] },
      primary,
      [],
      {
        nodes: keptNodes,
        edges: uniqueEdges.slice(0, MAX_DISPLAY_EDGES),
        truncated:
          graph.truncated ||
          foundNodes.size > keptNodes.length ||
          uniqueEdges.length > MAX_DISPLAY_EDGES,
      },
    );
  }

  private subgraph(candidates: string[]): Subgraph {
    const ids = [...new Set(candidates)].slice(0, MAX_DISPLAY_NODES);
    if (!ids.length) return { nodes: [], edges: [], truncated: false };
    const nodeRows = this.run(
      "MATCH (n:Entity) WHERE n.id IN $ids RETURN n.id AS id,labels(n) AS labels," +
        "properties(n) AS properties ORDER BY n.id",
      { ids },
    ).envelope.rows;
    const edgeRows = this.run(
      "MATCH (s:Entity)-[r]->(t:Entity) WHERE s.id IN $ids AND t.id IN $ids " +
        "RETURN s.id AS source,type(r) AS type,t.id AS target,properties(r) AS properties " +
        "ORDER BY s.id,t.id,type(r) LIMIT $limit",
      { ids, limit: MAX_DISPLAY_EDGES + 1 },
    ).envelope.rows;
    const nodes: GraphNode[] = nodeRows.map((row) => {
      const properties = { ...row.properties };
      delete properties.id;
      delete properties.embedding;
      return {
        id: row.id,
        label: row.labels.find((label: string) => label !== "Entity") ?? "Node",
        properties,
      };
    });
    return {
      nodes,
      edges: edgeRows.slice(0, MAX_DISPLAY_EDGES) as GraphEdge[],
      truncated:
        new Set(candidates).size > MAX_DISPLAY_NODES ||
        edgeRows.length > MAX_DISPLAY_EDGES,
    };
  }

  private fixtureEdit(request: WorkerRequest): EngineResult {
    const parsed = readFixtureRoutes(request.fixture?.handler, request.fixture?.caller);
    const empty = { query: "", params: {}, envelope: { columns: [], rows: [], stats: {}, error: null }, plan: null, subgraph: { nodes: [], edges: [] }, trace: this.trace, engine_elapsed_ms: 0, wall_elapsed_ms: 0 };
    if ("unsupported" in parsed) {
      return { ...empty, verdict: "UNSUPPORTED", reason: parsed.unsupported };
    }
    const sandbox = this.createDatabase();
    try {
      this.execute(
        sandbox,
        "CREATE (h:Entity:File {path: 'api/main.py'}), (c:Entity:File {path: 'web/poll.ts'}) " +
          "MERGE (handler:Endpoint {name: $handler}) " +
          "MERGE (caller:Endpoint {name: $caller}) " +
          "CREATE (h)-[:EXPOSES_ROUTE {line: $handlerLine}]->(handler), (c)-[:CALLS_ROUTE {line: $callerLine}]->(caller)",
        parsed,
      );
      const checked = this.execute(
        sandbox,
        "MATCH (f:File)-[c:CALLS_ROUTE]->(e:Endpoint) " +
          "WHERE NOT EXISTS { MATCH (:Entity)-[:EXPOSES_ROUTE]->(e) } " +
          "RETURN f.path AS caller, c.line AS line, e.name AS route",
      );
      return {
        ...empty,
        ...checked,
        verdict: checked.envelope.rows.length > 0 ? "ACTION_REQUIRED" : "CLEAN",
        handler_route: parsed.handler,
        caller_route: parsed.caller,
        handler_line: parsed.handlerLine,
        caller_line: parsed.callerLine,
        engine_elapsed_ms: this.elapsed,
        wall_elapsed_ms: performance.now() - this.started,
      };
    } finally {
      if (!this.poisoned) sandbox.free?.();
    }
  }

  private whatIf(request: WorkerRequest): EngineResult {
    if (!this.db || !this.currentSeed)
      throw new Error("Load a repository snapshot first");
    const rawSim = String(request.simulation || "zero_lockfile_cve");
    const simulation = [
      "r1",
      "r1_paired",
      "l1",
      "orphaned_route",
      "zero_lockfile_cve",
    ].includes(rawSim)
      ? rawSim
      : "zero_lockfile_cve";
    const seed = this.currentSeed;
    const preMainCount = Number(
      this.execute(
        this.db,
        "MATCH (n:Entity) RETURN count(n) AS c",
        {},
        true,
        false,
      ).envelope.rows[0]?.c ?? 0,
    );
    const sandbox = this.createDatabase();
    try {
      const write = (q: string, p: Properties = {}) =>
        this.execute(sandbox, q, p, true, false);
      write(
        "CREATE CONSTRAINT entity_id_key FOR (n:Entity) REQUIRE n.id IS KEY",
      );
      const labels = new Map<string, GraphNode[]>();
      for (const node of seed.nodes) {
        const props = { ...node.properties };
        delete props.embedding;
        const group = labels.get(node.label) ?? [];
        group.push({ id: node.id, label: node.label, properties: props });
        labels.set(node.label, group);
      }
      for (const [label, nodes] of [...labels].sort((a, b) =>
        compare(a[0], b[0]),
      )) {
        for (let start = 0; start < nodes.length; start += 200) {
          write(
            `UNWIND $rows AS row CREATE (n:Entity:${label}) SET n = row.properties SET n.id = row.id`,
            { rows: nodes.slice(start, start + 200) },
          );
        }
      }
      const relations = new Map<string, GraphEdge[]>();
      for (const edge of seed.edges) {
        const group = relations.get(edge.type) ?? [];
        group.push(edge);
        relations.set(edge.type, group);
      }
      for (const [type, edges] of [...relations].sort((a, b) =>
        compare(a[0], b[0]),
      )) {
        for (let start = 0; start < edges.length; start += 200) {
          write(
            "UNWIND $rows AS row MATCH (s:Entity {id:row.source}), (t:Entity {id:row.target}) " +
              `CREATE (s)-[r:${type}]->(t) SET r = row.properties`,
            { rows: edges.slice(start, start + 200) },
          );
        }
      }

      if (simulation === "r1" || simulation === "r1_paired") {
        const delta = (request.delta as Record<string, any> | undefined) ?? {
          caller_file: "frontend/src/services/ConnectAPI.ts",
          caller_line: 25,
          caller_symbol: "envConnectionAPI",
          handler_file: "backend/score.py",
          previous_handler_line: 971,
          replacement_handler_line: 968,
          old_route: "POST /backend_connection_configuation",
          new_route: "POST /backend_connection_configuration",
          parent_commit: "4f743dd186d8c9d6145727207fcc01966e02ba87",
          commit: "e5ca90aeb1d453459eddc7f516d92c8ecc6acf24",
          next_step:
            "Update frontend/src/services/ConnectAPI.ts:25 to call POST /backend_connection_configuration.",
        };
        const callerId = `File:${delta.caller_file}`;
        const handlerId = `File:${delta.handler_file}`;
        const oldEpId = `Endpoint:${delta.old_route}`;
        const newEpId = `Endpoint:${delta.new_route}`;

        // Reconstruct parent R1 state in isolated WASM graph, then apply backend-only or paired overlay
        this.execute(
          sandbox,
          "MERGE (f:Entity:File {id: $callerId}) SET f.path = $callerPath, f.name = $callerPath " +
            "MERGE (h:Entity:File {id: $handlerId}) SET h.path = $handlerPath, h.name = $handlerPath " +
            "MERGE (oldEp:Entity:Endpoint {id: $oldEpId}) SET oldEp.name = $oldRoute " +
            "MERGE (newEp:Entity:Endpoint {id: $newEpId}) SET newEp.name = $newRoute",
          {
            callerId,
            callerPath: delta.caller_file,
            handlerId,
            handlerPath: delta.handler_file,
            oldEpId,
            oldRoute: delta.old_route,
            newEpId,
            newRoute: delta.new_route,
          },
          true,
          true,
        );
        this.execute(
          sandbox,
          "MATCH (f:File {id: $callerId})-[r:CALLS_ROUTE]->(:Endpoint) " +
            "WHERE r.line = $callerLine OR endNode(r).name IN [$oldRoute, $newRoute] DELETE r",
          {
            callerId,
            callerLine: delta.caller_line,
            oldRoute: delta.old_route,
            newRoute: delta.new_route,
          },
          true,
          true,
        );
        this.execute(
          sandbox,
          "MATCH (h:File {id: $handlerId})-[r:EXPOSES_ROUTE]->(ep:Endpoint) " +
            "WHERE ep.name IN [$oldRoute, $newRoute] DELETE r",
          {
            handlerId,
            oldRoute: delta.old_route,
            newRoute: delta.new_route,
          },
          true,
          true,
        );
        this.execute(
          sandbox,
          "MATCH (h:File {id: $handlerId}), (newEp:Endpoint {id: $newEpId}) " +
            "MERGE (h)-[hr:EXPOSES_ROUTE]->(newEp) SET hr.line = $newLine, hr.file = $handlerPath",
          {
            handlerId,
            newEpId,
            newLine: delta.replacement_handler_line,
            handlerPath: delta.handler_file,
          },
          true,
          true,
        );
        // Caller still calls old_route in backend-only; calls new_route in paired
        const activeCallerEp = simulation === "r1_paired" ? newEpId : oldEpId;
        this.execute(
          sandbox,
          "MATCH (f:File {id: $callerId}), (ep:Endpoint {id: $epId}) " +
            "MERGE (f)-[cr:CALLS_ROUTE]->(ep) SET cr.line = $callerLine, cr.file = $callerPath",
          {
            callerId,
            epId: activeCallerEp,
            callerLine: delta.caller_line,
            callerPath: delta.caller_file,
          },
          true,
          true,
        );
        const checkCypher =
          "MATCH (caller:File)-[cr:CALLS_ROUTE]->(ep:Endpoint {id: $checkedEp}) " +
          "WHERE ep.origin IS NULL AND NOT EXISTS { MATCH (:Entity)-[:EXPOSES_ROUTE]->(ep) } " +
          "RETURN caller.path AS caller, cr.line AS caller_line, ep.name AS missing_route";
        const primary = this.execute(
          sandbox,
          checkCypher,
          { checkedEp: oldEpId },
          true,
          true,
        );
        const explained = this.execute(
          sandbox,
          `EXPLAIN ${checkCypher}`,
          { checkedEp: oldEpId },
          false,
          false,
        );
        const postMainCount = Number(
          this.execute(
            this.db,
            "MATCH (n:Entity) RETURN count(n) AS c",
            {},
            true,
            false,
          ).envelope.rows[0]?.c ?? 0,
        );
        const isBroken = primary.envelope.rows.length > 0;
        const visNodes: GraphNode[] = [
          {
            id: callerId,
            label: "File",
            properties: {
              name: delta.caller_file,
              path: delta.caller_file,
            },
          },
          {
            id: handlerId,
            label: "File",
            properties: {
              name: delta.handler_file,
              path: delta.handler_file,
            },
          },
          ...(isBroken
            ? [
                {
                  id: oldEpId,
                  label: "Endpoint",
                  properties: { name: delta.old_route },
                },
              ]
            : []),
          {
            id: newEpId,
            label: "Endpoint",
            properties: { name: delta.new_route },
          },
        ];
        const visEdges: GraphEdge[] = [
          {
            source: callerId,
            type: "CALLS_ROUTE",
            target: isBroken ? oldEpId : newEpId,
            properties: {
              file: delta.caller_file,
              line: delta.caller_line,
            },
          },
          {
            source: handlerId,
            type: "EXPOSES_ROUTE",
            target: newEpId,
            properties: {
              file: delta.handler_file,
              line: delta.replacement_handler_line,
            },
          },
        ];
        return {
          verdict: isBroken ? "ACTION_REQUIRED" : "CLEAN",
          what_if: {
            kind: "R1_REPLAY",
            variant: simulation,
            title: isBroken
              ? `Replay R1 (backend-only · ${String(delta.commit).slice(0, 7)}): stranded caller`
              : `Replay R1 (paired fix · ${String(delta.commit).slice(0, 7)}): route finding cleared`,
            caller_file: delta.caller_file,
            caller_line: delta.caller_line,
            caller_symbol: delta.caller_symbol,
            handler_file: delta.handler_file,
            previous_handler_line: delta.previous_handler_line,
            replacement_handler_line: delta.replacement_handler_line,
            old_route: delta.old_route,
            new_route: delta.new_route,
            endpoint: isBroken ? oldEpId : newEpId,
            changed_file: delta.handler_file,
            orphaned_callers: isBroken
              ? [`${delta.caller_file}:${delta.caller_line}`]
              : [],
            next_step: isBroken ? delta.next_step : null,
            parent_commit: delta.parent_commit,
            commit: delta.commit,
            sandbox_disposed: true,
            main_store_unchanged: preMainCount === postMainCount,
          },
          query: primary.query,
          params: primary.params,
          envelope: primary.envelope,
          plan: explained.envelope.plan ?? null,
          engine_elapsed_ms: Number(this.elapsed.toFixed(4)),
          wall_elapsed_ms: Number(
            (performance.now() - this.started).toFixed(3),
          ),
          subgraph: { nodes: visNodes, edges: visEdges, truncated: false },
          trace: this.trace.slice(),
        };
      }

      if (simulation === "l1") {
        const invCypher =
          "MATCH (f:File)-[c:CALLS_ROUTE]->(e:Endpoint) " +
          "WHERE e.origin IS NULL AND NOT EXISTS { MATCH (:Entity)-[:EXPOSES_ROUTE]->(e) } " +
          "RETURN f.path AS caller, c.line AS line, e.name AS route, f.id AS fileId, e.id AS epId " +
          "ORDER BY caller, line";
        const primary = this.execute(sandbox, invCypher, {}, true, true);
        const explained = this.execute(
          sandbox,
          `EXPLAIN ${invCypher}`,
          {},
          false,
          false,
        );
        const postMainCount = Number(
          this.execute(
            this.db,
            "MATCH (n:Entity) RETURN count(n) AS c",
            {},
            true,
            false,
          ).envelope.rows[0]?.c ?? 0,
        );
        const first = primary.envelope.rows[0];
        const hitIds = primary.envelope.rows
          .flatMap((r) => [String(r.fileId), String(r.epId)])
          .filter(Boolean);
        return {
          verdict: primary.envelope.rows.length ? "ACTION_REQUIRED" : "CLEAN",
          what_if: {
            kind: "LIVE_UPSTREAM_ORPHAN",
            title: first
              ? `Live upstream finding (L1): ${first.caller}:${first.line} -> ${first.route}`
              : "No stranded internal callers in this snapshot",
            caller_file: first?.caller ?? null,
            caller_line: first?.line ?? null,
            old_route: first?.route ?? null,
            endpoint: first?.epId ?? null,
            changed_file: first?.caller ?? null,
            orphaned_callers: primary.envelope.rows.map(
              (r) => `${r.caller}:${r.line} (${r.route})`,
            ),
            sandbox_disposed: true,
            main_store_unchanged: preMainCount === postMainCount,
          },
          query: primary.query,
          params: primary.params,
          envelope: primary.envelope,
          plan: explained.envelope.plan ?? null,
          engine_elapsed_ms: Number(this.elapsed.toFixed(4)),
          wall_elapsed_ms: Number(
            (performance.now() - this.started).toFixed(3),
          ),
          subgraph: this.subgraph(hitIds),
          trace: this.trace.slice(),
        };
      }

      if (simulation === "orphaned_route") {
        const pairRows = this.execute(
          sandbox,
          "MATCH (caller:Entity)-[:CALLS_ROUTE]->(ep:Endpoint)<-[:EXPOSES_ROUTE]-(prov:Entity) " +
            "RETURN ep.id AS epId, collect(DISTINCT caller.id)[0] AS callerId, " +
            "collect(DISTINCT prov.id)[0] AS provId ORDER BY epId LIMIT 1",
          {},
          true,
          false,
        ).envelope.rows;
        const targetEp =
          pairRows[0]?.epId ??
          seed.nodes.find((n) => n.label === "Endpoint")?.id;
        if (!targetEp)
          throw new Error("No HTTP/RPC Endpoint in this snapshot to simulate.");
        this.execute(
          sandbox,
          "MATCH (:Entity)-[r:EXPOSES_ROUTE]->(ep:Endpoint {id: $endpointId}) DELETE r",
          { endpointId: targetEp },
          true,
          true,
        );
        const checkCypher =
          "MATCH (caller:Entity)-[r:CALLS_ROUTE]->(ep:Endpoint {id: $endpointId}) " +
          "WHERE NOT EXISTS { MATCH (:Entity)-[:EXPOSES_ROUTE]->(ep) } " +
          "RETURN caller.id AS orphaned_caller, ep.id AS missing_endpoint, properties(r) AS evidence";
        const primary = this.execute(
          sandbox,
          checkCypher,
          { endpointId: targetEp },
          true,
          true,
        );
        const explained = this.execute(
          sandbox,
          `EXPLAIN ${checkCypher}`,
          { endpointId: targetEp },
          false,
          false,
        );
        const postMainCount = Number(
          this.execute(
            this.db,
            "MATCH (n:Entity) RETURN count(n) AS c",
            {},
            true,
            false,
          ).envelope.rows[0]?.c ?? 0,
        );
        const hitIds = [
          targetEp,
          pairRows[0]?.provId,
          ...primary.envelope.rows.map((r) => String(r.orphaned_caller)),
        ].filter((v): v is string => typeof v === "string" && Boolean(v));
        return {
          verdict: primary.envelope.rows.length ? "ACTION_REQUIRED" : "CLEAN",
          what_if: {
            kind: "ORPHANED_ROUTE",
            title: `Counterfactual: handler removed/renamed on ${targetEp}`,
            endpoint: targetEp,
            orphaned_callers: primary.envelope.rows.map((r) =>
              String(r.orphaned_caller),
            ),
            sandbox_disposed: true,
            main_store_unchanged: preMainCount === postMainCount,
          },
          query: primary.query,
          params: primary.params,
          envelope: primary.envelope,
          plan: explained.envelope.plan ?? null,
          engine_elapsed_ms: Number(this.elapsed.toFixed(4)),
          wall_elapsed_ms: Number(
            (performance.now() - this.started).toFixed(3),
          ),
          subgraph: this.subgraph(hitIds),
          trace: this.trace.slice(),
        };
      }

      const baseCves = this.cves();
      const dormant =
        baseCves.findings?.find(
          (f: Record<string, any>) =>
            f.state !== "reachable" || f.sink_status === "package_only",
        ) ?? baseCves.findings?.[0];
      const routeRow = this.execute(
        sandbox,
        "MATCH (ep:Endpoint)<-[:EXPOSES_ROUTE]-(h:Entity) " +
          "OPTIONAL MATCH (owner:File)-[:DECLARES]->(h) " +
          "WITH ep, CASE WHEN h:File THEN h.id ELSE owner.id END AS fileId " +
          "WHERE fileId IS NOT NULL RETURN ep.id AS epId, fileId ORDER BY epId LIMIT 1",
        {},
        true,
        false,
      ).envelope.rows[0];
      if (!dormant || !routeRow)
        throw new Error(
          "Snapshot needs at least one Endpoint and one OSV Advisory to simulate.",
        );
      const injectedSinks =
        Array.isArray(dormant.vulnerable_sinks) &&
        dormant.vulnerable_sinks.length
          ? dormant.vulnerable_sinks.slice(0, 2)
          : [String(dormant.package || "vulnerable_sink")];
      this.execute(
        sandbox,
        "MATCH (f:File {id: $fileId}), (p:Package {id: $pkgId}) " +
          "MERGE (f)-[r:IMPORTS_PKG]->(p) " +
          "SET r.imported_symbols = $sinks, r.extractor = 'wasm-counterfactual'",
        {
          fileId: routeRow.fileId,
          pkgId: dormant.package_id,
          sinks: injectedSinks,
        },
        true,
        true,
      );
      const deltaCypher =
        "MATCH (ep:Endpoint {id: $epId}) " +
        "MATCH (f:File {id: $fileId})-[imp:IMPORTS_PKG]->(pkg:Package {id: $pkgId})" +
        "<-[:AFFECTS]-(v:Vulnerability {id: $vulnId}) " +
        "OPTIONAL MATCH (:File)-[:DECLARES_ENV|READS_ENV]->(env:EnvVar) " +
        "RETURN ep.id AS endpoint, f.path AS changed_file, pkg.name AS package, " +
        "pkg.version AS version, v.cve_id AS cve_id, v.severity AS severity, " +
        "v.cvss AS cvss, imp.imported_symbols AS matched_sinks, " +
        "collect(DISTINCT env.name)[0..8] AS exposed_envs";
      const deltaParams: Properties = {
        epId: routeRow.epId,
        fileId: routeRow.fileId,
        pkgId: dormant.package_id,
        vulnId: dormant.vulnerability_id,
      };
      const primary = this.execute(
        sandbox,
        deltaCypher,
        deltaParams,
        true,
        true,
      );
      const explained = this.execute(
        sandbox,
        `EXPLAIN ${deltaCypher}`,
        deltaParams,
        false,
        false,
      );
      const postMainCount = Number(
        this.execute(
          this.db,
          "MATCH (n:Entity) RETURN count(n) AS c",
          {},
          true,
          false,
        ).envelope.rows[0]?.c ?? 0,
      );
      const row = primary.envelope.rows[0] ?? {};
      const visNodes = seed.nodes.filter((n) =>
        [
          routeRow.epId,
          routeRow.fileId,
          dormant.package_id,
          dormant.vulnerability_id,
        ].includes(n.id),
      );
      const visEdges: GraphEdge[] = [
        {
          source: routeRow.fileId,
          type: "EXPOSES_ROUTE",
          target: routeRow.epId,
          properties: { kind: "route" },
        },
        {
          source: routeRow.fileId,
          type: "IMPORTS_PKG",
          target: dormant.package_id,
          properties: {
            evidence: `counterfactual import (${injectedSinks.join(", ")})`,
          },
        },
        {
          source: dormant.vulnerability_id,
          type: "AFFECTS",
          target: dormant.package_id,
          properties: { severity: dormant.severity },
        },
      ];
      return {
        verdict: "ACTION_REQUIRED",
        what_if: {
          kind: "NEW_ZERO_LOCKFILE_CVE",
          title: `0-Lockfile-Diff Exposure: ${row.cve_id || dormant.advisory_id} (${row.severity || dormant.severity})`,
          cve_id: row.cve_id || dormant.advisory_id,
          severity: row.severity || dormant.severity,
          cvss: row.cvss ?? dormant.cvss,
          package: `${row.package || dormant.package}@${row.version || dormant.version}`,
          previous_status:
            dormant.state === "reachable" ? dormant.sink_status : dormant.state,
          current_status: "sink_reachable",
          endpoint: routeRow.epId,
          changed_file: row.changed_file || routeRow.fileId,
          matched_sinks: row.matched_sinks || injectedSinks,
          exposed_envs: row.exposed_envs || [],
          sandbox_disposed: true,
          main_store_unchanged: preMainCount === postMainCount,
        },
        query: primary.query,
        params: primary.params,
        envelope: primary.envelope,
        plan: explained.envelope.plan ?? null,
        engine_elapsed_ms: Number(this.elapsed.toFixed(4)),
        wall_elapsed_ms: Number((performance.now() - this.started).toFixed(3)),
        subgraph: { nodes: visNodes, edges: visEdges, truncated: false },
        trace: this.trace.slice(),
      };
    } finally {
      sandbox.free?.();
    }
  }
}
