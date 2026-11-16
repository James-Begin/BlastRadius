import { isWasmTrap } from '@relate/relate-wasm/trap.js';
import type {
  DatabaseLike, Direction, EngineResult, GraphEdge, GraphNode, GraphSeed,
  Properties, QueryTrace, Subgraph, WireEnvelope, WorkerRequest,
} from './types.ts';

const IDENTIFIER = /^[A-Za-z][A-Za-z0-9_]*$/;
const MAX_SEED_BYTES = 8_000_000;
const MAX_NODES = 15_000;
const MAX_EDGES = 100_000;
const MAX_DISPLAY_NODES = 100;
const MAX_DISPLAY_EDGES = 800;
const MAX_QUERY_ROWS = 500;

// Bound the data crossing into React, including one-row collect()/range() results.
// Queries still execute normally in the worker; the inspector is a result preview.
function previewRows(rows: Record<string, any>[], budget = { items: 10_000, characters: 100_000 }, maximum = MAX_QUERY_ROWS) {
  let valuesTruncated = false;
  const visit = (value: any, depth = 0): any => {
    if (--budget.items < 0 || budget.characters <= 0 || depth > 12) {
      valuesTruncated = true;
      return '[preview omitted]';
    }
    if (typeof value === 'string') {
      const length = Math.max(0, Math.min(4000, budget.characters));
      budget.characters -= Math.min(value.length, length);
      if (value.length > length) { valuesTruncated = true; return value.slice(0, length) + '…'; }
      return value;
    }
    if (Array.isArray(value)) {
      const result = [];
      for (const item of value.slice(0, 100)) {
        if (budget.items <= 0 || budget.characters <= 0) break;
        result.push(visit(item, depth + 1));
      }
      if (result.length < value.length) valuesTruncated = true;
      return result;
    }
    if (value && typeof value === 'object') {
      const result: Record<string, any> = Object.create(null);
      const entries = Object.entries(value);
      for (const [key, child] of entries.slice(0, 100)) {
        if (budget.items <= 0 || budget.characters <= 0) break;
        budget.characters -= key.length;
        result[key] = visit(child, depth + 1);
      }
      if (Object.keys(result).length < entries.length) valuesTruncated = true;
      return result;
    }
    return value;
  };
  const preview = [];
  for (const row of rows.slice(0, maximum)) {
    if (budget.items <= 0 || budget.characters <= 0) break;
    preview.push(visit(row));
  }
  return { rows: preview, total: rows.length, rowsTruncated: preview.length < rows.length, valuesTruncated };
}
const FULLTEXT = 'CREATE FULLTEXT INDEX search_entities IF NOT EXISTS FOR (n:Entity) '
  + 'ON EACH [n.id,n.name,n.path,n.signature,n.summary]';
const compare = (a: string, b: string) => a < b ? -1 : a > b ? 1 : 0;
const plain = (value: unknown): value is Record<string, any> =>
  value !== null && typeof value === 'object' && !Array.isArray(value)
  && (Object.getPrototypeOf(value) === Object.prototype || Object.getPrototypeOf(value) === null);

export class EngineTrapError extends Error {
  readonly needsWorkerRestart = true;
  constructor(message: string) {
    super(`Relate WebAssembly trapped. Restart the worker and reload the snapshot before retrying. ${message}`);
    this.name = 'EngineTrapError';
  }
}

function canonical(value: unknown): string {
  if (Array.isArray(value)) return `[${value.map(canonical).join(',')}]`;
  if (plain(value)) return `{${Object.keys(value).sort(compare)
    .map((key) => `${JSON.stringify(key)}:${canonical(value[key])}`).join(',')}}`;
  return JSON.stringify(value);
}

function validateJSON(value: unknown, depth = 0): void {
  if (depth > 32) throw new Error('JSON metadata or parameters are nested too deeply');
  if (value === null || typeof value === 'string' || typeof value === 'boolean') return;
  if (typeof value === 'number' && Number.isFinite(value)
    && (!Number.isInteger(value) || Number.isSafeInteger(value))) return;
  if (Array.isArray(value)) {
    for (const child of value) validateJSON(child, depth + 1);
    return;
  }
  if (plain(value)) {
    for (const child of Object.values(value)) validateJSON(child, depth + 1);
    return;
  }
  throw new Error('Only finite JSON values and safe integer numbers are supported');
}

function validateProperties(value: unknown): asserts value is Properties {
  if (!plain(value)) throw new Error('Entity and relationship properties must be objects');
  for (const property of Object.values(value)) {
    const values = Array.isArray(property) ? property : [property];
    if (new Set(values.map((item) => typeof item)).size > 1) {
      throw new Error('Property lists must contain one scalar type');
    }
    for (const item of values) {
      if (!['string', 'number', 'boolean'].includes(typeof item)) {
        throw new Error('Properties must contain scalar values or homogeneous scalar lists without null');
      }
      validateJSON(item);
    }
  }
}

export function validateSeed(input: unknown): GraphSeed {
  if (!plain(input) || input.schema_version !== 1 || !Array.isArray(input.nodes)
    || !Array.isArray(input.edges)) throw new Error('Expected a BlastRadius graph seed, schema_version 1');
  if (input.nodes.length > MAX_NODES || input.edges.length > MAX_EDGES) {
    throw new Error(`Browser seed exceeds ${MAX_NODES} nodes or ${MAX_EDGES} edges`);
  }
  if (!plain(input.metadata ?? {}) || !Array.isArray(input.warnings ?? [])
    || (input.warnings ?? []).some((warning: unknown) => typeof warning !== 'string')) {
    throw new Error('Seed metadata must be an object and warnings must be strings');
  }
  validateJSON(input.metadata ?? {});
  const ids = new Set<string>();
  for (const node of input.nodes) {
    if (!plain(node) || typeof node.label !== 'string' || !IDENTIFIER.test(node.label)
      || node.label === 'Entity' || typeof node.id !== 'string'
      || !node.id.startsWith(`${node.label}:`) || node.id === `${node.label}:` || ids.has(node.id)) {
      throw new Error('Invalid, reserved or duplicate seed node identifier');
    }
    validateProperties(node.properties);
    if (Object.hasOwn(node.properties, 'id')) throw new Error('Node id is reserved storage metadata');
    if (node.label === 'File' && typeof node.properties.path !== 'string') {
      throw new Error('File nodes require a path string');
    }
    ids.add(node.id);
  }
  for (const edge of input.edges) {
    if (!plain(edge) || typeof edge.type !== 'string' || !IDENTIFIER.test(edge.type)
      || typeof edge.source !== 'string' || typeof edge.target !== 'string'
      || !ids.has(edge.source) || !ids.has(edge.target)) {
      throw new Error('Invalid relationship type or unknown relationship endpoint');
    }
    validateProperties(edge.properties);
  }
  const metadata = input.metadata ?? {};
  if (metadata.scenarios !== undefined && (!Array.isArray(metadata.scenarios)
    || metadata.scenarios.some((scenario: unknown) => !plain(scenario)
      || typeof scenario.title !== 'string' || !scenario.title
      || !['impact', 'ghost', 'cves', 'pr'].includes(scenario.mode)
      || typeof scenario.target !== 'string' || !ids.has(scenario.target)))) {
    throw new Error('Scenario metadata requires a title, supported mode and existing entity target');
  }
  for (const field of ['demo', 'git', 'browser_coverage', 'osv', 'embedding']) {
    if (metadata[field] !== undefined && !plain(metadata[field])) {
      throw new Error(`metadata.${field} must be an object`);
    }
  }
  for (const field of ['url', 'revision', 'repository', 'id', 'description']) {
    if (metadata.demo?.[field] !== undefined && typeof metadata.demo[field] !== 'string') {
      throw new Error(`metadata.demo.${field} must be a string`);
    }
  }
  if (metadata.git?.commit !== undefined && typeof metadata.git.commit !== 'string') {
    throw new Error('metadata.git.commit must be a string');
  }
  for (const field of ['vectors', 'native_vectors']) {
    const value = metadata.browser_coverage?.[field];
    if (value !== undefined && (typeof value !== 'number' || value < 0 || !Number.isSafeInteger(value))) {
      throw new Error(`metadata.browser_coverage.${field} must be a nonnegative integer`);
    }
  }
  if (metadata.osv?.scanned_packages !== undefined
    && (typeof metadata.osv.scanned_packages !== 'number' || metadata.osv.scanned_packages < 0)) {
    throw new Error('metadata.osv.scanned_packages must be a nonnegative number');
  }
  if (metadata.embedding?.query_vectors !== undefined && (!plain(metadata.embedding.query_vectors)
    || Object.values(metadata.embedding.query_vectors).some(value => !Array.isArray(value)
      || !value.length || value.some(item => typeof item !== 'number' || !Number.isFinite(item))))) {
    throw new Error('Semantic preset metadata must map queries to numeric vectors');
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
  const parts = path.split('/');
  const name = parts.at(-1) ?? '';
  return parts.includes('tests') || parts.includes('__tests__') || name.startsWith('test_')
    || name.endsWith('_test.py') || name.includes('.test.') || name.includes('.spec.');
}

function boundedInteger(value: unknown, fallback: number, low: number, high: number, name: string): number {
  const result = value ?? fallback;
  if (typeof result !== 'number' || !Number.isInteger(result) || result < low || result > high) {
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
    if (this.poisoned) throw new EngineTrapError('This worker cannot safely execute another statement.');
    this.trace = [];
    this.elapsed = 0;
    this.started = performance.now();
    if (!plain(request) || !['string', 'number'].includes(typeof request.id)) {
      throw new Error('A request requires a string or numeric id');
    }
    if (request.op === 'load') return this.load(request.seed);
    if (!this.db || !this.currentSeed) throw new Error('Load a repository snapshot first');
    switch (request.op) {
      case 'impact': return this.impact(request);
      case 'ghosts': return this.ghosts(request);
      case 'cves': return this.cves();
      case 'search': return this.search(request);
      case 'query': return this.query(request);
      default: throw new Error('Unknown worker operation');
    }
  }

  private execute(
    database: DatabaseLike, query: string, params: Properties = {}, strict = true, record = true,
  ): QueryTrace {
    let raw: string;
    try {
      raw = database.execute(query, JSON.stringify(params));
    } catch (error) {
      if (isWasmTrap(error)) {
        this.poisoned = true;
        throw new EngineTrapError(error instanceof Error ? error.message : String(error));
      }
      throw error;
    }
    const envelope = JSON.parse(raw) as WireEnvelope;
    if (!Array.isArray(envelope.rows) || !Array.isArray(envelope.columns)) {
      throw new Error('Relate returned an invalid wire envelope');
    }
    this.elapsed += typeof envelope.elapsed_ms === 'number' ? envelope.elapsed_ms : 0;
    const operation = { query, params, envelope };
    if (record) this.trace.push(operation);
    if (strict && envelope.error) throw new Error(`Cypher: ${envelope.error}`);
    return operation;
  }

  private run(query: string, params: Properties = {}, strict = true): QueryTrace {
    if (!this.db) throw new Error('Load a repository snapshot first');
    return this.execute(this.db, query, params, strict);
  }

  private finish(
    result: Record<string, any>, primary: QueryTrace, ids: string[] = [],
    explicitGraph?: Subgraph,
  ): EngineResult {
    let plan = primary.envelope.plan ?? null;
    let planError: string | null = null;
    if (!plan && !/^\s*(EXPLAIN|PROFILE)\b/i.test(primary.query)) {
      const explained = this.run(`EXPLAIN ${primary.query}`, primary.params, false);
      plan = explained.envelope.plan ?? null;
      planError = explained.envelope.error;
    }
    const subgraph = explicitGraph ?? this.subgraph(ids);
    const wirePreview = (envelope: WireEnvelope, budget?: { items: number; characters: number }) => {
      const preview = previewRows(envelope.rows, budget);
      return { ...envelope, rows: preview.rows, preview: {
        total_rows: envelope.preview?.total_rows ?? preview.total,
        rows_returned: preview.rows.length,
        rows_truncated: Boolean(envelope.preview?.rows_truncated || preview.rowsTruncated),
        values_truncated: Boolean(envelope.preview?.values_truncated || preview.valuesTruncated),
      } };
    };
    const traceBudget = { items: 10_000, characters: 100_000 };
    const trace = this.trace.map(operation => {
      const parameters = previewRows([operation.params], traceBudget, 1);
      return { query: operation.query.slice(0, 5000), query_truncated: operation.query.length > 5000,
        params: parameters.rows[0] ?? {}, params_truncated: parameters.valuesTruncated || !parameters.rows.length,
        envelope: wirePreview(operation.envelope, traceBudget) };
    });
    return {
      ...result,
      query: primary.query, params: primary.params, envelope: wirePreview(primary.envelope), plan,
      plan_error: planError,
      engine_elapsed_ms: Number(this.elapsed.toFixed(4)),
      wall_elapsed_ms: Number((performance.now() - this.started).toFixed(3)),
      subgraph, trace,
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
      write('CREATE CONSTRAINT entity_id_key FOR (n:Entity) REQUIRE n.id IS KEY');
      const labels = new Map<string, GraphNode[]>();
      const nativeIds = new Map<string, unknown>();
      for (const node of seed.nodes) {
        const group = labels.get(node.label) ?? [];
        group.push(node); labels.set(node.label, group);
      }
      for (const [label, nodes] of [...labels].sort((a, b) => compare(a[0], b[0]))) {
        for (let start = 0; start < nodes.length; start += 100) {
          const created = write(`UNWIND $rows AS row CREATE (n:Entity:${label}) SET n = row.properties SET n.id = row.id RETURN n.id AS portable,id(n) AS native`,
            { rows: nodes.slice(start, start + 100) });
          for (const row of created.envelope.rows) nativeIds.set(row.portable, row.native);
        }
      }
      const relations = new Map<string, GraphEdge[]>();
      for (const edge of seed.edges) {
        const group = relations.get(edge.type) ?? [];
        group.push(edge); relations.set(edge.type, group);
      }
      for (const [type, edges] of [...relations].sort((a, b) => compare(a[0], b[0]))) {
        for (let start = 0; start < edges.length; start += 100) {
          write('UNWIND $rows AS row MATCH (s),(t) WHERE id(s)=row.source AND id(t)=row.target '
            + `CREATE (s)-[r:${type}]->(t) SET r = row.properties`, { rows: edges.slice(start, start + 100)
              .map(edge => ({source:nativeIds.get(edge.source),target:nativeIds.get(edge.target),properties:edge.properties})) });
        }
      }
      write('CREATE (:BlastRadiusSnapshot {id:"snapshot",schema_version:1,metadata:$metadata,warnings:$warnings})',
        { metadata: JSON.stringify(seed.metadata ?? {}), warnings: JSON.stringify(seed.warnings ?? []) });
      write(FULLTEXT);
      const dimensions = new Set(seed.nodes.filter((node) => node.label === 'Symbol'
        && Array.isArray(node.properties.embedding)).map((node) => (node.properties.embedding as unknown[]).length));
      if (dimensions.size) {
        const dimension = [...dimensions][0];
        if (dimensions.size !== 1 || dimension < 1 || dimension > 4096) {
          throw new Error('Embedding dimensions must agree and be between 1 and 4096');
        }
        write('CREATE VECTOR INDEX symbol_vec FOR (s:Symbol) ON (s.embedding) '
          + 'OPTIONS {indexConfig:{"vector.dimensions":$dimensions}}', { dimensions: dimension });
      }
    } catch (error) {
      if (!this.poisoned) candidate.free?.();
      throw error;
    }
    this.db?.free?.();
    this.db = candidate;
    this.currentSeed = seed;
    const primary = this.run('MATCH (n:Entity) RETURN count(n) AS nodes');
    const edgeCount = this.run('MATCH (:Entity)-[r]->(:Entity) RETURN count(r) AS edges');
    if (primary.envelope.rows[0].nodes !== seed.nodes.length
      || edgeCount.envelope.rows[0].edges !== seed.edges.length) {
      throw new Error('Hydrated graph counts differ from the source snapshot');
    }
    const overview = this.run('MATCH (n:Entity) RETURN n.id AS id ORDER BY n.id LIMIT 100');
    const result = this.finish({
      nodes: seed.nodes.length, edges: seed.edges.length, metadata: seed.metadata,
      warnings: seed.warnings, hydrated: true,
    }, primary, overview.envelope.rows.map((row) => row.id));
    result.hydration_ms = result.wall_elapsed_ms;
    return result;
  }

  private snapshot(): { metadata: Record<string, any>; warnings: string[] } {
    const rows = this.run('MATCH (s:BlastRadiusSnapshot {id:"snapshot"}) '
      + 'RETURN s.metadata AS metadata,s.warnings AS warnings').envelope.rows;
    if (rows.length !== 1) throw new Error('The browser graph has no valid snapshot metadata');
    return { metadata: JSON.parse(rows[0].metadata), warnings: JSON.parse(rows[0].warnings) };
  }

  private resolve(entity: string): Record<string, any> {
    let rows = this.run('MATCH (n:Entity) WHERE n.id=$entity '
      + 'RETURN n.id AS id,labels(n) AS labels,properties(n) AS properties', { entity }).envelope.rows;
    if (!rows.length) rows = this.run('MATCH (n:Entity) WHERE n.name=$entity OR n.path=$entity '
      + 'RETURN n.id AS id,labels(n) AS labels,properties(n) AS properties ORDER BY n.id', { entity }).envelope.rows;
    if (!rows.length) throw new Error(`No indexed entity matches ${JSON.stringify(entity)}`);
    if (rows.length > 1) throw new Error(`Multiple entities match ${JSON.stringify(entity)}; use an exact id: ${rows.map((row) => row.id).join(', ')}`);
    return rows[0];
  }

  private packageFiles(root: Record<string, any>): Record<string, any>[] {
    const initial = root.labels.includes('Package') ? [{ id: root.id }]
      : this.run('MATCH (v:Entity {id:$id})-[:AFFECTS]->(p:Package) RETURN p.id AS id', { id: root.id }).envelope.rows;
    const chains = new Map<string, string[]>(initial.map((row) => [row.id, [row.id]]));
    let frontier = [...chains.keys()].sort(compare);
    for (let depth = 0; depth < 12 && frontier.length; depth++) {
      const rows = this.run('MATCH (p:Package)-[:DEPENDS_ON]->(target:Package) WHERE target.id IN $ids '
        + 'RETURN p.id AS id,target.id AS target ORDER BY p.id,target.id', { ids: frontier }).envelope.rows;
      const next: string[] = [];
      for (const row of rows) if (!chains.has(row.id)) {
        chains.set(row.id, [row.id, ...chains.get(row.target)!]);
        next.push(row.id);
      }
      frontier = next;
    }
    return this.run('MATCH (f:File)-[:IMPORTS_PKG]->(p:Package) WHERE p.id IN $ids '
      + 'RETURN f.id AS id,f.path AS path,p.id AS package ORDER BY f.id,p.id', { ids: [...chains.keys()].sort(compare) })
      .envelope.rows.map((row) => ({ ...row, type: 'PACKAGE_REACHABILITY', evidence: {
        kind: 'package', package_chain: chains.get(row.package),
        evidence: 'Observed package dependency chain (at most 12 package hops)',
      } }));
  }

  private impact(request: WorkerRequest): EngineResult {
    if (!Array.isArray(request.entities) || !request.entities.length
      || request.entities.some((entity) => typeof entity !== 'string' || !entity)) {
      throw new Error('At least one entity id or name string is required');
    }
    const hops = boundedInteger(request.hops, 3, 1, 8, 'hops');
    const maximum = boundedInteger(request.max_results, 500, 1, 2000, 'max_results');
    const direction: Direction = request.direction ?? 'downstream';
    if (!['downstream', 'upstream', 'both'].includes(direction)) throw new Error('Invalid traversal direction');
    const roots = [...new Map(request.entities.map((entity) => {
      const root = this.resolve(entity); return [root.id, root];
    })).values()];
    const paths = new Map<string, Record<string, any>[]>();
    const names = new Map<string, string>();
    const anchors = new Set<string>();
    const seeds = new Map<string, Record<string, any>[]>();
    const providerKinds = new Map<string, Set<string>>();
    const propagatingSeeds = new Set<string>();
    const scopedEnv = new Map<string, Set<string>>(), globalEnv = new Set<string>();
    const choose = (map: Map<string, Record<string, any>[]>, id: string, path: Record<string, any>[]) => {
      if (!map.has(id) || canonical(path) < canonical(map.get(id))) map.set(id, path);
    };
    for (const root of [...roots].sort((a, b) => compare(a.id, b.id))) {
      const labels = root.labels as string[];
      if (labels.includes('File')) {
        paths.set(root.id, []); names.set(root.id, root.properties.path); anchors.add(root.id);
      } else if (labels.includes('Symbol')) {
        const rows = this.run('MATCH (f:File)-[:DECLARES]->(s:Entity {id:$id}) '
          + 'RETURN DISTINCT f.id AS id,f.path AS path ORDER BY f.id', { id: root.id }).envelope.rows;
        if (rows.length !== 1) throw new Error(`Symbol must have one declaring File in the index: ${root.id}`);
        for (const row of rows) { paths.set(row.id, []); names.set(row.id, row.path); anchors.add(row.id); }
      } else {
        let rows: Record<string, any>[];
        if (labels.includes('Service')) rows = this.run('MATCH (s:Entity {id:$id})-[r:OWNS_FILE]->(f:File) '
          + 'RETURN f.id AS id,f.path AS path,type(r) AS type,properties(r) AS evidence', { id: root.id }).envelope.rows;
        else if (labels.includes('Package') || labels.includes('Vulnerability')) rows = this.packageFiles(root);
        else if (labels.includes('Contract')) rows = this.run('MATCH (f:File)-[r:READS_CONTRACT|WRITES_CONTRACT|DECLARES_CONTRACT]->'
          + '(n:Entity {id:$id}) RETURN f.id AS id,f.path AS path,type(r) AS type,properties(r) AS evidence '
          + 'ORDER BY f.id,type(r)', { id: root.id }).envelope.rows;
        else if (labels.includes('EnvVar') || labels.includes('Endpoint')) rows = this.run(
          'MATCH (f:File)-[r:READS_ENV|DECLARES_ENV|CALLS_ROUTE|EXPOSES_ROUTE]->(n:Entity {id:$id}) '
          + 'RETURN f.id AS id,f.path AS path,type(r) AS type,properties(r) AS evidence ORDER BY f.id,type(r)',
          { id: root.id }).envelope.rows;
        else throw new Error(`Impact is unsupported for this entity type: ${root.id}`);
        const declaring = new Set(rows.filter(row => ['DECLARES_ENV', 'EXPOSES_ROUTE', 'DECLARES_CONTRACT'].includes(row.type)).map(row => row.id));
        for (const row of rows.sort((a, b) => compare(canonical(a), canonical(b)))) {
          if (labels.includes('EnvVar') && row.type === 'READS_ENV') {
            if (row.evidence.reader_symbol) {
              if (!scopedEnv.has(row.id)) scopedEnv.set(row.id, new Set());
              scopedEnv.get(row.id)!.add(root.properties.name);
            } else globalEnv.add(row.id);
          }
          const kind = ({ DECLARES_ENV: 'env', EXPOSES_ROUTE: 'http', DECLARES_CONTRACT: 'contract' } as Record<string, string>)[row.type];
          if (kind) {
            if (!providerKinds.has(row.id)) providerKinds.set(row.id, new Set());
            providerKinds.get(row.id)!.add(kind);
          }
          else if (!declaring.has(row.id)) propagatingSeeds.add(row.id);
          choose(seeds, row.id, [{ ...row.evidence,
            source: labels.includes('Service') ? root.id : row.id,
            target: labels.includes('Service') ? row.id : root.id, type: row.type }]);
          names.set(row.id, row.path);
        }
      }
    }
    const changedFiles = [...new Set([...anchors, ...seeds.keys()])].sort(compare);
    let truncated = false;
    const primary = this.run('MATCH (root:Entity) WHERE root.id IN $roots '
      + 'RETURN root.id AS id,labels(root) AS labels,properties(root) AS properties ORDER BY root.id',
      { roots: roots.map(root => root.id) });
    for (let depth = 0; depth < hops; depth++) {
      const frontier = [...paths].filter(([, path]) => path.length === depth).map(([id]) => id).sort(compare);
      const candidates = depth === 0 ? new Map(seeds) : new Map<string, Record<string, any>[]>();
      if (frontier.length) {
        const outgoing = direction === 'upstream';
        const pattern = direction === 'both' ? '(f:File)-[r:DEPENDS_ON]-(target:File)'
          : outgoing ? '(f:File)<-[r:DEPENDS_ON]-(target:File)' : '(f:File)-[r:DEPENDS_ON]->(target:File)';
        const expansion = this.run(`MATCH ${pattern} WHERE target.id IN $frontier RETURN f.id AS id,f.path AS path,`
          + 'target.id AS target,startNode(r).id AS edge_source,endNode(r).id AS edge_target,'
          + 'properties(r) AS evidence ORDER BY f.id,target.id', { frontier });
        for (const row of expansion.envelope.rows) if (!paths.has(row.id)) {
          const incoming = row.edge_target === row.target;
          if (incoming && scopedEnv.has(row.target) && !anchors.has(row.target) && !globalEnv.has(row.target)
            && ['import','call'].includes(row.evidence.kind)
            && !(Array.isArray(row.evidence.env_keys) && row.evidence.env_keys.some((key: string) => scopedEnv.get(row.target)!.has(key)))) continue;
          if (incoming && !anchors.has(row.target) && !propagatingSeeds.has(row.target)
            && providerKinds.get(row.target)?.has(row.evidence.kind)) continue;
          choose(candidates, row.id, [...paths.get(row.target)!, {
            ...row.evidence, source: row.edge_source, target: row.edge_target, type: 'DEPENDS_ON',
            ...(direction === 'downstream' ? {} : { traversal_direction: direction }),
          }]);
          names.set(row.id, row.path);
        }
      }
      for (const id of paths.keys()) candidates.delete(id);
      const available = maximum - (paths.size - anchors.size);
      const ordered = [...candidates.keys()].sort(compare);
      truncated ||= ordered.length > available;
      for (const id of ordered.slice(0, available)) paths.set(id, candidates.get(id)!);
    }
    const ghosts = this.run('MATCH (f:File)-[r:CO_CHANGED_WITH]->(partner:File) WHERE f.id IN $files '
      + 'RETURN f.path AS source,partner.path AS partner,partner.id AS id,properties(r) AS evidence '
      + 'ORDER BY f.path,partner.path', { files: changedFiles }).envelope.rows;
    const affected = [...paths].sort((a, b) => a[1].length - b[1].length || compare(a[0], b[0]))
      .filter(([id]) => !anchors.has(id)).map(([id, evidence]) => ({ id, path: names.get(id), hops: evidence.length, evidence }));
    const symbolPaths = new Map<string, Record<string, any>[]>(roots.filter((root) => root.labels.includes('Symbol')).map((root) => [root.id, []]));
    const affectedSymbols: Record<string, any>[] = [];
    for (let depth = 0; depth < hops; depth++) {
      const frontier = [...symbolPaths].filter(([, path]) => path.length === depth).map(([id]) => id);
      if (!frontier.length) break;
      const pattern = direction === 'upstream' ? '(caller:Symbol)<-[r:CALLS]-(target:Symbol)'
        : direction === 'both' ? '(caller:Symbol)-[r:CALLS]-(target:Symbol)' : '(caller:Symbol)-[r:CALLS]->(target:Symbol)';
      const rows = this.run(`MATCH ${pattern} WHERE target.id IN $ids RETURN caller.id AS id,caller.name AS name,`
        + 'caller.file AS file,target.id AS target,startNode(r).id AS edge_source,endNode(r).id AS edge_target,'
        + 'properties(r) AS evidence ORDER BY caller.id,target.id', { ids: frontier }).envelope.rows;
      for (const row of rows.sort((a, b) => compare(canonical(a), canonical(b)))) {
        if (symbolPaths.has(row.id)) continue;
        if (affectedSymbols.length >= maximum) { truncated = true; continue; }
        const evidence = [...symbolPaths.get(row.target)!, { ...row.evidence, source: row.edge_source, target: row.edge_target, type: 'CALLS' }];
        symbolPaths.set(row.id, evidence);
        affectedSymbols.push({ id: row.id, name: row.name, file: row.file, hops: evidence.length, evidence });
      }
    }
    const { warnings } = this.snapshot();
    return this.finish({
      roots, affected, affected_symbols: affectedSymbols, hops, direction, truncated, warnings,
      co_change_warnings: ghosts.sort((a, b) => compare(canonical(a), canonical(b))).filter((row) => !paths.has(row.id)).map((row) => this.ghostDetails(row)),
      suggested_tests: [...paths.keys()].map((id) => names.get(id)!).filter(isTest).sort(compare),
    }, primary, [...roots.map((root) => root.id), ...symbolPaths.keys(), ...anchors, ...paths.keys(),
      ...affected.flatMap((item) => item.evidence.flatMap((step) => [step.source, step.target, ...(step.package_chain ?? [])]))]);
  }

  private ghosts(request: WorkerRequest): EngineResult {
    const limit = boundedInteger(request.limit, 100, 1, 1000, 'limit');
    if (request.entities !== undefined && (!Array.isArray(request.entities)
      || request.entities.some((entity) => typeof entity !== 'string' || !entity))) {
      throw new Error('Ghost filters must be entity id or name strings');
    }
    const ids = (request.entities ?? []).map((entity) => this.resolve(entity).id);
    const primary = this.run('MATCH (f:File)-[r:CO_CHANGED_WITH]->(partner:File) '
      + 'WHERE size($ids)=0 OR f.id IN $ids OR partner.id IN $ids '
      + 'RETURN f.id AS source_id,f.path AS source,partner.id AS id,partner.path AS partner,properties(r) AS evidence '
      + 'ORDER BY r.confidence DESC,r.shared_commits DESC,f.id,partner.id LIMIT $limit', { ids, limit });
    return this.finish({ pairs: primary.envelope.rows.map((row) => this.ghostDetails(row)), warnings: this.snapshot().warnings }, primary,
      primary.envelope.rows.flatMap((row) => [row.source_id, row.id]));
  }

  private ghostDetails(row: Record<string, any>): Record<string, any> {
    const evidence = row.evidence ?? {};
    const ratio = evidence.author_overlap;
    const available = typeof ratio === 'number' && ratio >= 0 && ratio <= 1
      && typeof evidence.primary_author_overlap === 'boolean'
      && Number.isInteger(evidence.shared_author_count) && evidence.shared_author_count >= 0;
    const author: Record<string, any> = { available, complete: false };
    if (available) {
      Object.assign(author, {
        complete: evidence.author_evidence_complete === true,
        overlap: ratio, primary_overlap: evidence.primary_author_overlap,
        shared_author_count: evidence.shared_author_count,
      });
      for (const key of ['source_primary_authors', 'target_primary_authors', 'shared_authors']) {
        const values = evidence[key];
        author[key] = Array.isArray(values) && values.every((value) => typeof value === 'string') ? values.slice(0, 3) : [];
      }
    }
    const samples: { sha: string; subject: string }[] = [];
    if (Array.isArray(evidence.sample_commit_shas) && Array.isArray(evidence.sample_commit_subjects)) {
      const count = Math.min(3, evidence.sample_commit_shas.length, evidence.sample_commit_subjects.length);
      for (let index = 0; index < count; index++) {
        const sha = evidence.sample_commit_shas[index], subject = evidence.sample_commit_subjects[index];
        if (typeof sha === 'string' && sha && typeof subject === 'string') samples.push({ sha, subject });
      }
    }
    return { ...row, author_evidence: author, sample_commits: samples, sample_subjects_available: samples.length > 0 };
  }

  private cves(): EngineResult {
    const columns = ' RETURN s.id AS source,labels(s) AS source_labels,properties(s) AS source_properties,type(r) AS type,'
      + 'properties(r) AS properties,t.id AS target,labels(t) AS target_labels,properties(t) AS target_properties '
      + 'ORDER BY s.id,t.id,type(r)';
    const primary = this.run('MATCH (s:Entity)-[r:EXPOSES_ROUTE]->(t:Endpoint)' + columns);
    const rows = [...primary.envelope.rows,
      ...this.run('MATCH(s:Vulnerability)-[r:AFFECTS]->(t:Package)' + columns).envelope.rows,
      ...this.run('MATCH(s:File)-[r:IMPORTS_PKG]->(t:Package)' + columns).envelope.rows,
      ...this.run('MATCH(s:Package)-[r:DEPENDS_ON]->(t:Package)' + columns).envelope.rows];
    const routeSymbols = primary.envelope.rows.filter(row => row.source_labels.includes('Symbol')).map(row => row.source);
    const initialFiles = new Set<string>(primary.envelope.rows.filter(row => row.source_labels.includes('File')).map(row => row.source));
    for (let index = 0; index < routeSymbols.length; index += 500) {
      const declared = this.run('MATCH(s:File)-[r:DECLARES]->(t:Symbol) WHERE t.id IN $ids' + columns,
        { ids: routeSymbols.slice(index, index + 500) }).envelope.rows;
      rows.push(...declared); for (const row of declared) initialFiles.add(row.source);
    }
    let frontier = [...initialFiles].sort(compare);
    const visited = new Set<string>();
    while (frontier.length) {
      const following = new Set<string>();
      for (const id of frontier) visited.add(id);
      for (let index = 0; index < frontier.length; index += 500) {
        const imports = this.run('MATCH(s:File)-[r:IMPORTS]->(t:File) WHERE s.id IN $ids' + columns,
          { ids: frontier.slice(index, index + 500) }).envelope.rows;
        rows.push(...imports); for (const row of imports) if (!visited.has(row.target)) following.add(row.target);
      }
      frontier = [...following].sort(compare);
    }
    const { metadata, warnings } = this.snapshot();
    const nodes = new Map<string, { labels: string[]; properties: Properties }>();
    const adjacency = new Map<string, { target: string; evidence: Record<string, any> }[]>();
    const entries = new Set<string>();
    const imports = new Set<string>();
    const affects: Record<string, any>[] = [];
    for (const row of rows) {
      nodes.set(row.source, { labels: row.source_labels, properties: row.source_properties });
      nodes.set(row.target, { labels: row.target_labels, properties: row.target_properties });
      const s = row.source_labels as string[], t = row.target_labels as string[];
      let start = row.source, end = row.target, direction = 'forward';
      let allowed = row.type === 'DEPENDS_ON' && s.includes('Package') && t.includes('Package')
        || row.type === 'IMPORTS' && s.includes('File') && t.includes('File')
        || row.type === 'IMPORTS_PKG' && s.includes('File') && t.includes('Package');
      if (row.type === 'EXPOSES_ROUTE' && (s.includes('File') || s.includes('Symbol')) && t.includes('Endpoint')) {
        allowed = true; start = row.target; end = row.source; direction = 'reverse'; entries.add(row.target);
      } else if (row.type === 'DECLARES' && s.includes('File') && t.includes('Symbol')) {
        allowed = true; start = row.target; end = row.source; direction = 'reverse';
      }
      if (allowed) {
        const edge = { target: end, evidence: { ...row.properties, source: row.source, target: row.target, type: row.type, direction } };
        const group = adjacency.get(start) ?? [];
        group.push(edge); adjacency.set(start, group);
      }
      if (row.type === 'IMPORTS_PKG') imports.add(row.target);
      if (row.type === 'AFFECTS' && s.includes('Vulnerability') && t.includes('Package')) affects.push(row);
    }
    for (const edges of adjacency.values()) edges.sort((a, b) => compare(a.target, b.target) || compare(canonical(a.evidence), canonical(b.evidence)));
    const parents = new Map<string, { parent: string | null; evidence: Record<string, any> | null }>();
    const queue = [...entries].sort(compare);
    for (const entry of queue) parents.set(entry, { parent: null, evidence: null });
    for (let cursor = 0; cursor < queue.length; cursor++) for (const edge of adjacency.get(queue[cursor]) ?? []) {
      if (!parents.has(edge.target)) { parents.set(edge.target, { parent: queue[cursor], evidence: edge.evidence }); queue.push(edge.target); }
    }
    const imported = new Set(imports), packageQueue = [...imports];
    for (let cursor = 0; cursor < packageQueue.length; cursor++) for (const edge of adjacency.get(packageQueue[cursor]) ?? []) {
      if (nodes.get(edge.target)?.labels.includes('Package') && !imported.has(edge.target)) {
        imported.add(edge.target); packageQueue.push(edge.target);
      }
    }
    const grouped: Record<string, Record<string, any>[]> = { reachable: [], unknown: [], not_observed: [] };
    const incomplete = metadata.supplychain?.incomplete || metadata.osv?.complete === false
      || warnings.some((warning) => ['Python syntax error', 'TypeScript syntax error', 'Source syntax errors', 'Skipped oversized', 'Ambiguous local import'].some((prefix) => warning.startsWith(prefix)));
    for (const edge of affects.sort((a, b) => compare(a.source, b.source) || compare(a.target, b.target))) {
      const vulnerability = edge.source_properties, pkg = edge.target_properties;
      const state = parents.has(edge.target) ? 'reachable' : !entries.size || imported.has(edge.target) || incomplete
        || ['failed', 'details_incomplete', 'not_scannable'].includes(pkg.osv_status) ? 'unknown' : 'not_observed';
      const evidence: { nodes: string[]; relationships: Record<string, any>[] } = { nodes: [], relationships: [] };
      if (parents.has(edge.target)) {
        let cursor: string | null = edge.target;
        while (cursor !== null) {
          evidence.nodes.push(cursor);
          const parent = parents.get(cursor)!;
          if (parent.evidence) evidence.relationships.push(parent.evidence);
          cursor = parent.parent;
        }
        evidence.nodes.reverse(); evidence.relationships.reverse();
      }
      grouped[state].push({
        advisory_id: vulnerability.name ?? edge.source, vulnerability_id: edge.source, package_id: edge.target,
        package: pkg.name ?? '', version: pkg.version ?? '', ecosystem: pkg.ecosystem ?? '', state,
        severity: edge.properties.severity ?? vulnerability.severity ?? 'UNKNOWN', cvss: edge.properties.cvss ?? vulnerability.cvss ?? -1,
        summary: vulnerability.summary ?? '', cve_id: vulnerability.cve_id ?? '', url: vulnerability.url ?? '',
        fixed_versions: edge.properties.fixed_versions ?? vulnerability.fixed_versions ?? [],
        entrypoint: evidence.nodes[0] ?? null, evidence,
        interpretation: state === 'reachable'
          ? 'A supported static endpoint/import path was observed; exploitability is not established.'
          : 'No supported endpoint path was observed; this does not establish safety.',
      });
    }
    const findings = Object.values(grouped).flat();
    return this.finish({
      ...grouped, findings, counts: Object.fromEntries(Object.entries(grouped).map(([key, values]) => [key, values.length])),
      scan: metadata.osv ?? { complete: false, status: 'not_run' }, warnings,
      limitations: [
        'Reachability is file/package-level static evidence, not proof of exploitability.',
        'Dynamic imports, reflection, unsupported languages and deployment configuration may hide paths.',
        'Not observed never means safe or dead; scan failures and unresolved versions remain unknown.',
      ],
    }, primary, findings.flatMap((finding) => [finding.vulnerability_id, finding.package_id, ...finding.evidence.nodes]));
  }

  private search(request: WorkerRequest): EngineResult {
    const query = request.query;
    if (typeof query !== 'string' || query.length > 2000) throw new Error('Search query must be a string of at most 2000 characters');
    const limit = boundedInteger(request.limit, 25, 1, 200, 'limit');
    const { metadata } = this.snapshot();
    const matches = new Map<string, Record<string, any>>();
    const absorb = (operation: QueryTrace, reason: string) => {
      operation.envelope.rows.forEach((row, index) => {
        if (!matches.has(row.id)) matches.set(row.id, { ...row, reasons: [], score: 0 });
        const match = matches.get(row.id)!;
        match.score += 1 / (61 + index);
        match.reasons.push({ kind: reason, score: row.raw_score ?? 1 });
      });
    };
    let primary = this.run('MATCH (n:Entity) WHERE toLower(n.id) CONTAINS toLower($query) '
      + 'RETURN n.id AS id,labels(n) AS labels,properties(n) AS properties ORDER BY n.id LIMIT $limit', { query, limit });
    absorb(primary, 'exact');
    const terms = (query.toLowerCase().match(/[\p{L}\p{N}_]+/gu) ?? []).join(' ');
    if (terms) {
      primary = this.run('MATCH (n:Entity) SEARCH n IN (FULLTEXT INDEX search_entities FOR $query LIMIT $limit) '
        + 'SCORE AS score RETURN n.id AS id,labels(n) AS labels,properties(n) AS properties,score AS raw_score '
        + 'ORDER BY raw_score DESC,n.id', { query: terms, limit });
      absorb(primary, 'fulltext');
    }
    const vectors = metadata.embedding?.query_vectors ?? {};
    const key = Object.keys(vectors).find((key) => key.toLowerCase() === query.toLowerCase());
    const vector = key ? vectors[key] : null;
    const warnings: string[] = [];
    if (vector && metadata.embedding?.symbols) {
      primary = this.run('MATCH (n:Symbol) SEARCH n IN (VECTOR INDEX symbol_vec FOR $vector LIMIT $limit) '
        + 'SCORE AS score RETURN n.id AS id,labels(n) AS labels,properties(n) AS properties,score AS raw_score '
        + 'ORDER BY raw_score DESC,n.id', { vector, limit });
      absorb(primary, 'vector');
    } else if (metadata.embedding?.symbols) warnings.push('Semantic queries use exported preset vectors; other queries use native full-text and exact matching.');
    const exact = (match: Record<string, any>) => Number(match.reasons.some((reason: Record<string, any>) => reason.kind === 'exact'));
    const ordered = [...matches.values()].sort((a, b) => exact(b) - exact(a) || b.score - a.score || compare(a.id, b.id)).slice(0, limit);
    for (const item of ordered) { item.properties = { ...item.properties }; delete item.properties.embedding; delete item.raw_score; }
    return this.finish({ matches: ordered, warnings, semantic_used: Boolean(vector), semantic_presets: Object.keys(vectors) }, primary,
      ordered.map((item) => item.id));
  }

  private query(request: WorkerRequest): EngineResult {
    if (typeof request.query !== 'string' || !request.query.trim() || request.query.length > 100_000) {
      throw new Error('Cypher must be a nonempty string of at most 100000 characters');
    }
    if (!plain(request.params ?? {})) throw new Error('Cypher parameters must be an object');
    validateJSON(request.params ?? {});
    const primary = this.run(request.query, request.params ?? {}, false);
    const foundNodes = new Map<string, GraphNode>();
    const nativeIds = new Map<string, string>();
    const relationships: Record<string, any>[] = [];
    const ids: string[] = [];
    const visit = (value: any, depth = 0): void => {
      if (depth > 32 || value === null) return;
      if (Array.isArray(value)) { for (const child of value) visit(child, depth + 1); return; }
      if (plain(value)) {
        if (value.kind === 'node' && Array.isArray(value.labels) && plain(value.properties)) {
          const id = typeof value.properties.id === 'string' ? value.properties.id : `native:${value.id}`;
          const properties = { ...value.properties }; delete properties.id; delete properties.embedding;
          nativeIds.set(String(value.id), id);
          foundNodes.set(id, { id, label: value.labels.find((label: string) => label !== 'Entity') ?? 'Node', properties });
          ids.push(id);
        } else if (value.kind === 'relationship') relationships.push(value);
        else for (const child of Object.values(value)) visit(child, depth + 1);
      } else if (typeof value === 'string' && /^[A-Za-z][A-Za-z0-9_]*:.+/.test(value)) ids.push(value);
    };
    const preview = previewRows(primary.envelope.rows);
    // The trace shares this QueryTrace object, so it cannot retain a second,
    // unbounded copy of the rows behind the collapsed inspector section.
    primary.envelope = { ...primary.envelope, rows: preview.rows,
      preview: { total_rows: preview.total, rows_truncated: preview.rowsTruncated, values_truncated: preview.valuesTruncated } };
    for (const row of preview.rows) visit(row);
    const graph = this.subgraph(ids);
    for (const node of graph.nodes) foundNodes.set(node.id, node);
    const keptNodes = [...foundNodes.values()].slice(0, MAX_DISPLAY_NODES);
    const keptIds = new Set(keptNodes.map((node) => node.id));
    const edges = [...graph.edges];
    for (const relationship of relationships) {
      const source = nativeIds.get(String(relationship.start_node)), target = nativeIds.get(String(relationship.end_node));
      if (source && target && keptIds.has(source) && keptIds.has(target)) edges.push({
        source, target, type: relationship.type, properties: relationship.properties ?? {},
      });
    }
    const uniqueEdges = [...new Map(edges.map((edge) => [canonical(edge), edge])).values()];
    const warnings = primary.envelope.error ? [primary.envelope.error] : [];
    if (preview.rowsTruncated || preview.valuesTruncated) warnings.push('Custom query preview is bounded. Add LIMIT or aggregate results to inspect a smaller response.');
    return this.finish({ warnings, rows_total: preview.total, rows_returned: preview.rows.length,
      rows_truncated: preview.rowsTruncated, values_truncated: preview.valuesTruncated }, primary, [], {
      nodes: keptNodes, edges: uniqueEdges.slice(0, MAX_DISPLAY_EDGES),
      truncated: graph.truncated || foundNodes.size > keptNodes.length || uniqueEdges.length > MAX_DISPLAY_EDGES,
    });
  }

  private subgraph(candidates: string[]): Subgraph {
    const ids = [...new Set(candidates)].slice(0, MAX_DISPLAY_NODES);
    if (!ids.length) return { nodes: [], edges: [], truncated: false };
    const nodeRows = this.run('MATCH (n:Entity) WHERE n.id IN $ids RETURN n.id AS id,labels(n) AS labels,'
      + 'properties(n) AS properties ORDER BY n.id', { ids }).envelope.rows;
    const edgeRows = this.run('MATCH (s:Entity)-[r]->(t:Entity) WHERE s.id IN $ids AND t.id IN $ids '
      + 'RETURN s.id AS source,type(r) AS type,t.id AS target,properties(r) AS properties '
      + 'ORDER BY s.id,t.id,type(r) LIMIT $limit', { ids, limit: MAX_DISPLAY_EDGES + 1 }).envelope.rows;
    const nodes: GraphNode[] = nodeRows.map((row) => {
      const properties = { ...row.properties }; delete properties.id; delete properties.embedding;
      return { id: row.id, label: row.labels.find((label: string) => label !== 'Entity') ?? 'Node', properties };
    });
    return {
      nodes, edges: edgeRows.slice(0, MAX_DISPLAY_EDGES) as GraphEdge[],
      truncated: new Set(candidates).size > MAX_DISPLAY_NODES || edgeRows.length > MAX_DISPLAY_EDGES,
    };
  }
}
