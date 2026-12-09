import assert from 'node:assert/strict';
import { readFileSync, mkdtempSync, writeFileSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join, resolve, dirname } from 'node:path';
import { fileURLToPath } from 'node:url';
import { spawnSync } from 'node:child_process';
import { Worker } from 'node:worker_threads';
import test from 'node:test';
import { initSync, RelateDb } from '@relate/relate-wasm';
import { Engine, EngineTrapError, validateSeed } from '../src/engine.ts';

initSync({ module: readFileSync(fileURLToPath(import.meta.resolve('@relate/relate-wasm/relate_bg.wasm'))) });
const root = resolve(dirname(fileURLToPath(import.meta.url)), '../..');
const makeEngine = () => new Engine({ createDatabase: () => new RelateDb() });
let serial = 0;
const call = (engine, op, args = {}) => engine.handle({ id: ++serial, op, ...args });

function realWorker() {
  // Execute the production browser worker in an isolated Node Worker realm.
  // Only the browser message port and Vite's asset URL are adapted; the engine,
  // request queue, native WASM initialization and replies are production code.
  const wasmUrl = import.meta.resolve('@relate/relate-wasm/relate_bg.wasm');
  const packageUrl = import.meta.resolve('@relate/relate-wasm');
  const workerUrl = new URL('../src/relate.worker.ts', import.meta.url).href;
  const bootstrap = `
import { parentPort } from 'node:worker_threads';
import { registerHooks } from 'node:module';
import { readFileSync } from 'node:fs';
registerHooks({resolve(specifier,context,next){
  if(specifier.endsWith('/relate_bg.wasm?url')) return {shortCircuit:true,url:'data:text/javascript,'+encodeURIComponent('export default '+JSON.stringify(${JSON.stringify(wasmUrl)}))};
  return next(specifier,context);
}});
const originalFetch=globalThis.fetch;
globalThis.fetch=(input,options)=>String(input).startsWith('file:')
  ? Promise.resolve(new Response(readFileSync(new URL(input)),{headers:{'Content-Type':'application/wasm'}}))
  : originalFetch(input,options);
globalThis.self={performance:globalThis.performance,onmessage:null,postMessage(value){parentPort.postMessage(value)},close(){parentPort.close()}};
const {RelateDb}=await import(${JSON.stringify(packageUrl)});
const execute=RelateDb.prototype.execute;
RelateDb.prototype.execute=function(query,params,...rest){
  if(query==='RETURN 555 AS forceTrap') throw new WebAssembly.RuntimeError('unreachable');
  return execute.call(this,query,params,...rest);
};
await import(${JSON.stringify(workerUrl)});
parentPort.on('message',(data)=>self.onmessage({data}));
`;
  return new Worker(new URL(`data:text/javascript,${encodeURIComponent(bootstrap)}`), {
    execArgv: ['--experimental-strip-types'],
  });
}

function fixture() {
  const seed = { schema_version: 1, metadata: {
    osv: { complete: true }, supplychain: { incomplete: false },
    embedding: { symbols: 2, dimensions: 3, query_vectors: { 'token quota reset': [1, 0, 0] } },
  }, warnings: [], nodes: [], edges: [] };
  const node = (label, key, properties = {}) => {
    const id = `${label}:${key}`; seed.nodes.push({ id, label, properties }); return id;
  };
  const edge = (source, type, target, properties = {}) => seed.edges.push({ source, type, target, properties });
  const files = Object.fromEntries(['core.py', 'api.py', 'web.ts', 'tests/test_api.py', 'compose.yml', 'schema.sql', 'ghost.py', 'unused.py']
    .map((path) => [path, node('File', path, { path, name: path })]));
  const env = node('EnvVar', 'KEY', { name: 'KEY' });
  const endpoint = node('Endpoint', 'GET /api', { path: '/api', method: 'GET' });
  const contract = node('Contract', 'users', { name: 'users', kind: 'sql' });
  const service = node('Service', 'api', { name: 'api' });
  const coreSymbol = node('Symbol', 'core.py:reset:1', { name: 'reset_token_quota', file: 'core.py', embedding: [1, 0, 0], signature: 'reset_token_quota(user)' });
  const apiSymbol = node('Symbol', 'api.py:handler:1', { name: 'handle_request', file: 'api.py', embedding: [0, 1, 0], signature: 'handle_request(request)' });
  edge(files['core.py'], 'DECLARES', coreSymbol);
  edge(files['api.py'], 'DECLARES', apiSymbol);
  edge(apiSymbol, 'CALLS', coreSymbol, { line: 8 });
  edge(files['api.py'], 'READS_ENV', env, { line: 3 });
  edge(files['compose.yml'], 'DECLARES_ENV', env, { line: 4 });
  edge(files['api.py'], 'EXPOSES_ROUTE', endpoint, { line: 6 });
  edge(apiSymbol, 'EXPOSES_ROUTE', endpoint, { line: 6 });
  edge(files['web.ts'], 'CALLS_ROUTE', endpoint, { line: 2 });
  edge(files['schema.sql'], 'DECLARES_CONTRACT', contract);
  edge(files['api.py'], 'READS_CONTRACT', contract);
  edge(service, 'OWNS_FILE', files['api.py']);
  edge(service, 'OWNS_FILE', files['core.py']);
  for (const [source, target, kind] of [['api.py', 'core.py', 'import'], ['web.ts', 'api.py', 'http'], ['tests/test_api.py', 'api.py', 'import']]) {
    edge(files[source], 'DEPENDS_ON', files[target], { kind, line: 1 });
    if (kind === 'import') edge(files[source], 'IMPORTS', files[target], { line: 1 });
  }
  edge(files['core.py'], 'CO_CHANGED_WITH', files['ghost.py'], { confidence: 0.75, jaccard: 0.6, shared_commits: 3, last_sha: 'abc' });
  const direct = node('Package', 'direct', { name: 'direct', version: '1', ecosystem: 'PyPI' });
  const leaf = node('Package', 'leaf', { name: 'leaf', version: '1', ecosystem: 'PyPI' });
  const unknown = node('Package', 'unknown', { name: 'unknown', version: '1', ecosystem: 'PyPI' });
  const unused = node('Package', 'unused', { name: 'unused', version: '1', ecosystem: 'PyPI' });
  edge(files['api.py'], 'IMPORTS_PKG', direct);
  edge(direct, 'DEPENDS_ON', leaf);
  edge(files['unused.py'], 'IMPORTS_PKG', unknown);
  for (const [key, pkg] of [['reachable', leaf], ['unknown', unknown], ['not_observed', unused]]) {
    const vulnerability = node('Vulnerability', key, { name: `TEST-${key}`, severity: 'HIGH', cvss: 8.1, summary: 'Synthetic test advisory' });
    edge(vulnerability, 'AFFECTS', pkg, { fixed_versions: ['2'] });
  }
  return seed;
}

function native(seed, entities) {
  const directory = mkdtempSync(join(tmpdir(), 'blastradius-parity-'));
  try {
    const seedPath = join(directory, 'seed.json');
    writeFileSync(seedPath, JSON.stringify(seed));
    const program = `
import json,sys
from pathlib import Path
from blastradius.graph import Graph
from blastradius.store import write_graph
from blastradius.queries import ImpactAnalyzer
from blastradius.supplychain import triage_cves
graph=Graph.from_dict(json.loads(Path(sys.argv[1]).read_text()))
database=Path(sys.argv[1]).with_suffix('.rl')
write_graph(graph,database)
analyzer=ImpactAnalyzer(database)
print(json.dumps({'impacts':{entity:analyzer.impact([entity],hops=3) for entity in json.loads(sys.argv[2])},'cves':triage_cves(graph)}))
`;
    const python = process.env.PYTHON_EXECUTABLE ?? join(root, '.venv', process.platform === 'win32' ? 'Scripts/python.exe' : 'bin/python');
    const result = spawnSync(python, ['-c', program, seedPath, JSON.stringify(entities)], { cwd: root, encoding: 'utf8', timeout: 60000 });
    assert.equal(result.status, 0, result.stderr || String(result.error));
    return JSON.parse(result.stdout);
  } finally { rmSync(directory, { recursive: true, force: true }); }
}

test('hydrates a WASM graph, runs full-text and vector search, and returns EXPLAIN envelopes', async () => {
  const engine = makeEngine();
  try {
    const seed = fixture();
    const loaded = await call(engine, 'load', { seed });
    assert.equal(loaded.nodes, seed.nodes.length);
    assert.equal(loaded.edges, seed.edges.length);
    assert.ok(loaded.hydration_ms >= 0);
    assert.ok(loaded.plan?.root);
    assert.equal(loaded.envelope.rows[0].nodes, seed.nodes.length);
    const searched = await call(engine, 'search', { query: 'token quota reset' });
    assert.ok(searched.matches.length > 0);
    assert.ok(searched.matches.some((item) => item.reasons.some((reason) => reason.kind === 'vector')));
    assert.ok(searched.matches.some((item) => item.reasons.some((reason) => reason.kind === 'fulltext')));
    assert.ok(searched.query.includes('VECTOR INDEX'));
    assert.ok(searched.trace.every((entry) => Array.isArray(entry.envelope.rows)));
    const query = await call(engine, 'query', { query: 'MATCH (n:File) WHERE n.path=$path RETURN n', params: { path: 'core.py' } });
    assert.equal(query.envelope.error, null);
    assert.equal(query.subgraph.nodes[0].id, 'File:core.py');
    assert.ok(query.plan?.root);
    const bad = await call(engine, 'query', { query: 'THIS IS INVALID CYPHER' });
    assert.ok(bad.envelope.error);
    assert.ok(bad.warnings[0]);
    const pathSearch = await call(engine, 'search', { query: 'api.py' });
    assert.ok(pathSearch.matches[0].reasons.some((reason) => reason.kind === 'exact'));
    assert.ok(pathSearch.trace.some((entry) => entry.params.query === 'api py'));
    const punctuation = await call(engine, 'search', { query: "') DELETE n // AND (" });
    assert.equal(punctuation.envelope.error, null);
  } finally { engine.dispose(); }
});

test('browser downstream impact and CVE states match the Python engine', async () => {
  const seed = fixture();
  const entities = ['File:core.py', 'EnvVar:KEY', 'Endpoint:GET /api', 'Contract:users', 'Service:api', 'Package:leaf', 'Symbol:core.py:reset:1', 'Vulnerability:reachable'];
  const expected = native(seed, entities);
  const engine = makeEngine();
  try {
    await call(engine, 'load', { seed });
    for (const entity of entities) {
      const actual = await call(engine, 'impact', { entities: [entity], hops: 3 });
      for (const key of ['affected', 'affected_symbols', 'co_change_warnings', 'suggested_tests', 'hops', 'truncated']) {
        assert.deepEqual(actual[key], expected.impacts[entity][key], `${entity}: ${key}`);
      }
    }
    const actual = await call(engine, 'cves');
    assert.deepEqual(actual.findings, expected.cves.findings);
    assert.deepEqual(actual.counts, expected.cves.counts);
    assert.deepEqual(actual.counts, { reachable: 1, unknown: 1, not_observed: 1 });
    assert.deepEqual(actual.limitations, expected.cves.limitations);
  } finally { engine.dispose(); }
});

test('direction, cycles, mixed roots, ghost evidence and limits remain bounded', async () => {
  const seed = fixture();
  seed.edges.push({ source: 'File:core.py', type: 'DEPENDS_ON', target: 'File:api.py', properties: { kind: 'cycle' } });
  const engine = makeEngine();
  try {
    await call(engine, 'load', { seed });
    const downstream = await call(engine, 'impact', { entities: ['File:api.py'], hops: 8 });
    assert.equal(new Set(downstream.affected.map((item) => item.id)).size, downstream.affected.length);
    assert.ok(downstream.affected.every((item) => item.id !== 'File:api.py'));
    const upstream = await call(engine, 'impact', { entities: ['File:api.py'], direction: 'upstream' });
    assert.deepEqual(upstream.affected.map((item) => item.id), ['File:core.py']);
    assert.equal(upstream.affected[0].evidence[0].source, 'File:api.py');
    assert.equal(upstream.affected[0].evidence[0].target, 'File:core.py');
    const both = await call(engine, 'impact', { entities: ['File:api.py'], direction: 'both' });
    for (const item of [...upstream.affected, ...both.affected]) for (const step of item.evidence) {
      assert.ok(seed.edges.some((edge) => edge.source === step.source && edge.target === step.target && edge.type === step.type));
    }
    const called = await call(engine, 'impact', { entities: ['Symbol:api.py:handler:1'], direction: 'upstream' });
    assert.equal(called.affected_symbols[0].id, 'Symbol:core.py:reset:1');
    assert.equal(called.affected_symbols[0].evidence[0].source, 'Symbol:api.py:handler:1');
    assert.equal(called.affected_symbols[0].evidence[0].target, 'Symbol:core.py:reset:1');
    const limited = await call(engine, 'impact', { entities: ['KEY', 'File:core.py'], hops: 8, max_results: 1 });
    assert.equal(limited.affected.length, 1);
    assert.equal(limited.truncated, true);
    const ghosts = await call(engine, 'ghosts');
    assert.equal(ghosts.pairs[0].evidence.shared_commits, 3);
    assert.equal(ghosts.pairs[0].source_id, 'File:core.py');
    assert.equal(ghosts.pairs[0].id, 'File:ghost.py');
    assert.ok(ghosts.subgraph.edges.some((edge) => edge.type === 'CO_CHANGED_WITH'));
  } finally { engine.dispose(); }
});

test('invalid seed imports preserve the previous graph and reject identifier/endpoint/property attacks', async () => {
  const engine = makeEngine();
  try {
    await call(engine, 'load', { seed: fixture() });
    for (const mutate of [
      (seed) => { seed.nodes[0].label = 'File) CREATE (:Injected'; },
      (seed) => { seed.edges[0].target = 'File:missing'; },
      (seed) => { seed.nodes.push(seed.nodes[0]); },
      (seed) => { seed.nodes[0].properties.secret = null; },
      (seed) => { seed.nodes[0].properties.overflow = 2 ** 63; },
      (seed) => { seed.nodes[0].properties.path = ['wrong']; },
      (seed) => { seed.metadata.scenarios = { bad: 'shape' }; },
      (seed) => { seed.metadata.scenarios = [{ title: 'Missing', mode: 'impact', target: 'File:absent' }]; },
      (seed) => { seed.metadata.demo = { repository: [] }; },
      (seed) => { seed.metadata.embedding.query_vectors = { bad: ['not-a-number'] }; },
    ]) {
      const seed = fixture(); mutate(seed);
      await assert.rejects(call(engine, 'load', { seed }));
    }
    const stillLoaded = await call(engine, 'query', { query: 'MATCH (n:File) RETURN count(n) AS n' });
    assert.equal(stillLoaded.envelope.rows[0].n, 8);
    assert.throws(() => validateSeed({ ...fixture(), metadata: { huge: 'x'.repeat(8_000_000) } }), /exceeds/);
  } finally { engine.dispose(); }
});

test('portable seeds may omit optional presentation metadata and warnings', async () => {
  const engine = makeEngine();
  try {
    const loaded = await call(engine, 'load', { seed: {
      schema_version: 1,
      nodes: [{ id: 'File:standalone.py', label: 'File', properties: { path: 'standalone.py' } }],
      edges: [],
    } });
    assert.deepEqual(loaded.metadata, {});
    assert.deepEqual(loaded.warnings, []);
    assert.equal(loaded.nodes, 1);
    const result = await call(engine, 'impact', { entities: ['File:standalone.py'] });
    assert.equal(result.roots[0].id, 'File:standalone.py');
  } finally { engine.dispose(); }
});

test('ambiguous aliases, invalid operations and trap responses are explicit; poisoned engines never continue', async () => {
  const seed = fixture();
  seed.nodes.push({ id: 'EnvVar:other', label: 'EnvVar', properties: { name: 'KEY' } });
  const engine = makeEngine();
  try {
    await call(engine, 'load', { seed });
    await assert.rejects(call(engine, 'impact', { entities: ['KEY'] }), /Multiple entities/);
    await assert.rejects(call(engine, 'impact', { entities: ['missing'] }), /No indexed entity/);
    await assert.rejects(call(engine, 'impact', { entities: ['File:core.py'], hops: 0 }), /hops/);
    await assert.rejects(call(engine, 'search', { query: 'core', limit: 0 }), /limit/);
    await assert.rejects(call(engine, 'query', { query: 'RETURN $x', params: [] }), /parameters/);
  } finally { engine.dispose(); }
  let executions = 0;
  const trapped = new Engine({ createDatabase: () => ({ execute() { executions++; throw new WebAssembly.RuntimeError('unreachable'); } }) });
  await assert.rejects(call(trapped, 'load', { seed: fixture() }), (error) => error instanceof EngineTrapError && error.needsWorkerRestart);
  await assert.rejects(call(trapped, 'load', { seed: fixture() }), /Restart the worker/);
  assert.equal(executions, 1);
});

test('all three committed repositories swap cleanly, run preset vectors and match native CVE/impact coverage', async () => {
  const engine = makeEngine();
  try {
    for (const name of ['llm-graph-builder', 'opentelemetry-demo', 'fastapi-fullstack']) {
      const seed = JSON.parse(readFileSync(resolve(root, `web/public/seeds/${name}.seed.json`), 'utf8'));
      const entities = [...new Set([
        ...seed.metadata.scenarios.filter((scenario) => scenario.mode !== 'cves').map((scenario) => scenario.target),
        seed.nodes.find((node) => node.label === 'File').id,
        seed.nodes.find((node) => node.label === 'Service')?.id,
        seed.nodes.find((node) => node.label === 'Vulnerability')?.id,
      ].filter(Boolean))];
      const expected = native(seed, entities);
      const result = await call(engine, 'load', { seed });
      assert.equal(result.nodes, seed.nodes.length, name);
      assert.ok(result.subgraph.nodes.length <= 100);
      const count = await call(engine, 'query', { query: 'MATCH (n:Entity) RETURN count(n) AS count' });
      assert.equal(count.envelope.rows[0].count, seed.nodes.length, `${name}: no previous repository survives`);
      for (const entity of entities) {
        const actual = await call(engine, 'impact', { entities: [entity] });
        assert.deepEqual(actual.affected, expected.impacts[entity].affected, `${name}: ${entity}`);
        assert.deepEqual(actual.co_change_warnings, expected.impacts[entity].co_change_warnings, name);
      }
      for (const query of Object.keys(seed.metadata.embedding.query_vectors)) {
        const actual = await call(engine, 'search', { query, limit: 10 });
        assert.equal(actual.semantic_used, true, `${name}: ${query}`);
        assert.ok(actual.matches.some((match) => match.reasons.some((reason) => reason.kind === 'vector')));
      }
      const cves = await call(engine, 'cves');
      assert.deepEqual(cves.findings, expected.cves.findings, name);
      assert.deepEqual(cves.counts, expected.cves.counts, name);
      const ghosts = await call(engine, 'ghosts');
      assert.ok(Array.isArray(ghosts.pairs));
    }
  } finally { engine.dispose(); }
});

test('production worker queues dataset switches and never runs an analysis against the next seed', async () => {
  const worker = realWorker();
  const replies = [];
  try {
    const completed = new Promise((resolve, reject) => {
      const timer = setTimeout(() => reject(new Error('Worker queue timed out')), 10000);
      worker.on('error', (error) => { clearTimeout(timer); reject(error); });
      worker.on('message', (reply) => {
        replies.push(reply);
        if (replies.length === 4) { clearTimeout(timer); resolve(); }
      });
    });
    worker.postMessage({ id: 1, op: 'load', seed: fixture() });
    worker.postMessage({ id: 2, op: 'impact', entities: ['File:core.py'] });
    worker.postMessage({ id: 3, op: 'load', seed: {
      schema_version: 1, metadata: {}, warnings: [], edges: [],
      nodes: [{ id: 'File:second.py', label: 'File', properties: { path: 'second.py' } }],
    } });
    worker.postMessage({ id: 4, op: 'query', query: 'MATCH (n:File) RETURN n.id AS id' });
    await completed;
    assert.deepEqual(replies.map((reply) => reply.id), [1, 2, 3, 4]);
    assert.ok(replies.every((reply) => reply.ok), JSON.stringify(replies.filter((reply) => !reply.ok)));
    assert.ok(replies[1].result.affected.some((item) => item.id === 'File:api.py'));
    assert.deepEqual(replies[3].result.envelope.rows, [{ id: 'File:second.py' }]);
  } finally { await worker.terminate(); }
});

test('production worker reports a trap as fatal and closes without replaying queued actions', async () => {
  const worker = realWorker();
  const replies = [];
  try {
    const completed = new Promise((resolve, reject) => {
      const timer = setTimeout(() => reject(new Error('Worker trap handling timed out')), 10000);
      worker.on('error', (error) => { clearTimeout(timer); reject(error); });
      worker.on('message', (reply) => {
        replies.push(reply);
        if (reply.id === 1) {
          worker.postMessage({ id: 2, op: 'query', query: 'RETURN 555 AS forceTrap' });
          worker.postMessage({ id: 3, op: 'query', query: 'RETURN 1 AS shouldNotReplay' });
        }
      });
      worker.on('exit', () => { clearTimeout(timer); resolve(); });
    });
    worker.postMessage({ id: 1, op: 'load', seed: fixture() });
    await completed;
    assert.deepEqual(replies.map((reply) => reply.id), [1, 2]);
    assert.equal(replies[1].ok, false);
    assert.equal(replies[1].needsWorkerRestart, true);
    assert.match(replies[1].error, /Restart the worker/);
  } finally { await worker.terminate(); }
});

test('ghost author overlap and commit subjects round-trip through WASM and native queries', async () => {
  const seed = fixture();
  const edge = seed.edges.find((edge) => edge.type === 'CO_CHANGED_WITH');
  const engine = makeEngine();
  try {
    await call(engine, 'load', { seed });
    const old = (await call(engine, 'ghosts')).pairs[0];
    assert.deepEqual(old.author_evidence, { available: false, complete: false });
    assert.deepEqual(old.sample_commits, []);
    assert.equal(old.sample_subjects_available, false);
    Object.assign(edge.properties, {
      author_overlap: 0.5, primary_author_overlap: true, shared_author_count: 1,
      author_evidence_complete: true, source_primary_authors: ['Shared'], target_primary_authors: ['Shared'],
      shared_authors: ['Shared'], sample_commit_shas: ['a'.repeat(40)], sample_commit_subjects: ['Sanitized test subject'],
    });
    const expected = native(seed, ['File:core.py']);
    await call(engine, 'load', { seed });
    const impact = await call(engine, 'impact', { entities: ['File:core.py'] });
    assert.deepEqual(impact.co_change_warnings, expected.impacts['File:core.py'].co_change_warnings);
    const pair = (await call(engine, 'ghosts')).pairs[0];
    assert.deepEqual(pair.author_evidence, impact.co_change_warnings[0].author_evidence);
    assert.deepEqual(pair.sample_commits, [{ sha: 'a'.repeat(40), subject: 'Sanitized test subject' }]);
  } finally { engine.dispose(); }
});

test('provider manifests do not fan out to unrelated keys/routes/contracts and upstream boundaries isolate providers', async () => {
  const seed = fixture();
  seed.nodes.push(
    { id: 'File:other_env.py', label: 'File', properties: { path: 'other_env.py', name: 'other_env.py' } },
    { id: 'EnvVar:OTHER_KEY', label: 'EnvVar', properties: { name: 'OTHER_KEY' } },
    { id: 'File:other_web.ts', label: 'File', properties: { path: 'other_web.ts', name: 'other_web.ts' } },
    { id: 'Endpoint:POST /other', label: 'Endpoint', properties: { path: '/other', method: 'POST' } },
  );
  seed.edges.push(
    { source: 'File:compose.yml', type: 'DECLARES_ENV', target: 'EnvVar:OTHER_KEY', properties: { line: 9 } },
    { source: 'File:other_env.py', type: 'READS_ENV', target: 'EnvVar:OTHER_KEY', properties: { line: 2 } },
    { source: 'File:other_env.py', type: 'DEPENDS_ON', target: 'File:compose.yml', properties: { kind: 'env', line: 2 } },
    { source: 'File:api.py', type: 'EXPOSES_ROUTE', target: 'Endpoint:POST /other', properties: { line: 12 } },
    { source: 'File:other_web.ts', type: 'CALLS_ROUTE', target: 'Endpoint:POST /other', properties: { line: 1 } },
    { source: 'File:other_web.ts', type: 'DEPENDS_ON', target: 'File:api.py', properties: { kind: 'http', line: 1 } },
  );
  const expected = native(seed, ['EnvVar:KEY', 'Endpoint:GET /api', 'File:compose.yml']);
  const engine = makeEngine();
  try {
    await call(engine, 'load', { seed });
    for (const entity of ['EnvVar:KEY', 'Endpoint:GET /api', 'File:compose.yml']) {
      const actual = await call(engine, 'impact', { entities: [entity], hops: 3 });
      assert.deepEqual(actual.affected, expected.impacts[entity].affected, entity);
    }
    const keyImpact = await call(engine, 'impact', { entities: ['EnvVar:KEY'], hops: 3 });
    assert.ok(!keyImpact.affected.some((item) => item.id === 'File:other_env.py'));
    const routeImpact = await call(engine, 'impact', { entities: ['Endpoint:GET /api'], hops: 3 });
    assert.ok(!routeImpact.affected.some((item) => item.id === 'File:other_web.ts'));
    const routeUpstream = await call(engine, 'impact', { entities: ['Endpoint:GET /api'], hops: 3, direction: 'upstream' });
    assert.deepEqual(routeUpstream.affected.map((item) => item.id), ['File:api.py', 'File:core.py']);
  } finally { engine.dispose(); }
});

test('counterfactual WASM what_if simulations detect 0-lockfile CVEs and orphaned routes without mutating the main store', async () => {
  const engine = makeEngine();
  try {
    const seed = fixture();
    await call(engine, 'load', { seed });
    const beforeCves = await call(engine, 'cves');
    const cveSim = await call(engine, 'what_if', { simulation: 'zero_lockfile_cve' });
    assert.equal(cveSim.verdict, 'ACTION_REQUIRED');
    assert.equal(cveSim.what_if.kind, 'NEW_ZERO_LOCKFILE_CVE');
    assert.equal(cveSim.what_if.main_store_unchanged, true);
    assert.equal(cveSim.what_if.transaction_rolled_back, true);
    assert.ok(cveSim.plan?.root);
    assert.equal(cveSim.plan.profiled, true);
    const routeSim = await call(engine, 'what_if', { simulation: 'orphaned_route' });
    assert.equal(routeSim.verdict, 'ACTION_REQUIRED');
    assert.equal(routeSim.what_if.kind, 'ORPHANED_ROUTE');
    assert.deepEqual(routeSim.what_if.orphaned_callers, ['File:web.ts']);
    assert.equal(routeSim.what_if.main_store_unchanged, true);
    assert.equal(routeSim.what_if.transaction_rolled_back, true);
    assert.equal(routeSim.plan?.profiled, true);
    const afterCves = await call(engine, 'cves');
    assert.deepEqual(afterCves.counts, beforeCves.counts);
  } finally {
    engine.dispose();
  }
});

test('real R1 delta and live L1 invariant execute in Relate WASM without mutating main store', async () => {
  const engine = makeEngine();
  try {
    const lgbSeed = JSON.parse(readFileSync(new URL('../public/seeds/llm-graph-builder.seed.json', import.meta.url), 'utf8'));
    await call(engine, 'load', { seed: lgbSeed });
    const r1Broken = await call(engine, 'what_if', { simulation: 'r1' });
    assert.equal(r1Broken.verdict, 'ACTION_REQUIRED');
    assert.equal(r1Broken.what_if.caller_file, 'frontend/src/services/ConnectAPI.ts');
    assert.equal(r1Broken.what_if.caller_line, 25);
    assert.equal(r1Broken.what_if.old_route, 'POST /backend_connection_configuation');
    assert.equal(r1Broken.what_if.new_route, 'POST /backend_connection_configuration');
    assert.equal(r1Broken.what_if.main_store_unchanged, true);
    assert.equal(r1Broken.what_if.transaction_rolled_back, true);
    assert.equal(r1Broken.plan?.profiled, true);

    const r1Fixed = await call(engine, 'what_if', { simulation: 'r1_paired' });
    assert.equal(r1Fixed.verdict, 'CLEAN');
    assert.equal(r1Fixed.what_if.main_store_unchanged, true);
    assert.equal(r1Fixed.what_if.transaction_rolled_back, true);
    assert.equal(r1Fixed.plan?.profiled, true);

    const l1 = await call(engine, 'what_if', { simulation: 'l1' });
    assert.equal(l1.verdict, 'ACTION_REQUIRED');
    assert.equal(l1.what_if.caller_file, 'backend/locustperf.py');
    assert.equal(l1.what_if.caller_line, 41);
    assert.equal(l1.what_if.old_route, 'GET /sources_list');
    assert.equal(l1.what_if.main_store_unchanged, true);
    assert.equal(l1.what_if.transaction_rolled_back, false);
    assert.equal(l1.plan?.profiled, true);
  } finally {
    engine.dispose();
  }
});

test('fresh fixture source edits produce real WASM verdicts, including unsupported syntax', async () => {
  const engine = makeEngine();
  try {
    const handler = readFileSync(resolve(root, 'judge-demo/fixture/api/main.py'), 'utf8');
    const caller = readFileSync(resolve(root, 'judge-demo/fixture/web/poll.ts'), 'utf8');
    const request = (handler, caller) => call(engine, 'fixture_edit', { fixture: { handler, caller } });
    const fresh = handler.replace('get("/document-status")', 'post("/judge/new-status")');
    const broken = await request(fresh, caller);
    assert.equal(broken.verdict, 'ACTION_REQUIRED');
    assert.deepEqual(broken.envelope.rows, [{ caller: 'web/poll.ts', line: 2, route: 'GET /document-status' }]);
    const paired = await request(fresh, caller.replace('"/document-status"', '"/judge/new-status", { method: "POST" }'));
    assert.equal(paired.verdict, 'CLEAN');
    assert.equal(paired.handler_route, 'POST /judge/new-status');
    const rustBroken = await request(
      'pub fn routes() -> Router { Router::new().route("/api/v2/collections/{crn}", get(get_col)) }',
      'export async function getCol() { return api.get("/api/v2/collections/{id}"); }',
    );
    assert.equal(rustBroken.verdict, 'ACTION_REQUIRED');
    assert.equal(rustBroken.handler_route, 'GET /api/v2/collections/{crn}');
    assert.equal(rustBroken.caller_route, 'GET /api/v2/collections/{id}');
    const rustClean = await request(
      'pub fn routes() -> Router { Router::new().route("/api/v2/collections/{crn}", get(get_col)) }',
      'export async function getCol() { return api.get("/api/v2/collections/{crn}"); }',
    );
    assert.equal(rustClean.verdict, 'CLEAN');
    const unsupported = await request(handler, caller.replace('"/document-status"', 'dynamicPath'));
    assert.equal(unsupported.verdict, 'UNSUPPORTED');
    assert.equal(unsupported.trace.length, 0);
  } finally {
    engine.dispose();
  }
});

test('Relate 1.6.0 engine enforces readOnly in Cypher console, returns PROFILE metrics, and matches Python invariants across all 3 committed repos', async () => {
  const engine = makeEngine();
  try {
    const seed = fixture();
    await call(engine, 'load', { seed });
    const beforeCount = (await call(engine, 'query', { query: 'MATCH (n:Entity) RETURN count(n) AS c' })).envelope.rows[0].c;

    for (const mutation of [
      "CREATE (:Entity:File {id: 'File:injected.py', path: 'injected.py'})",
      "MATCH (n:File {path: 'core.py'}) SET n.path = 'mutated.py' RETURN n",
      "MATCH (n:File {path: 'unused.py'}) DETACH DELETE n",
    ]) {
      const refused = await call(engine, 'query', { query: mutation });
      assert.ok(refused.envelope.error, `expected readOnly refusal for: ${mutation}`);
      assert.match(refused.envelope.error, /read access mode|not allowed/i);
    }

    const afterCount = await call(engine, 'query', { query: 'MATCH (n:Entity) RETURN count(n) AS c' });
    assert.equal(afterCount.envelope.error, null);
    assert.equal(afterCount.envelope.rows[0].c, beforeCount);
    assert.equal(afterCount.plan?.profiled, true);
    assert.equal(typeof afterCount.plan?.root?.actual?.rows, 'number');
    assert.equal(typeof afterCount.plan?.root?.actual?.db_hits, 'number');

    // Cross-runtime parity: Python relate-db 1.6.0 on demos/*.rl vs WASM 1.6.0 on public/seeds/*.seed.json
    const python = process.env.PYTHON_EXECUTABLE ?? join(root, '.venv', process.platform === 'win32' ? 'Scripts/python.exe' : 'bin/python');
    const orphanQuery =
      'MATCH (f:File)-[c:CALLS_ROUTE]->(e:Endpoint) ' +
      'WHERE e.origin IS NULL AND NOT ()-[:EXPOSES_ROUTE]->(e) ' +
      'RETURN f.path AS caller, c.line AS line, e.name AS route ORDER BY caller, line';
    const pyProgram = `
import json, sys, relate
q = sys.argv[1]
out = {}
for name in ['llm-graph-builder', 'fastapi-fullstack', 'opentelemetry-demo']:
    conn = relate.connect(f'demos/{name}.rl', read_only=True)
    try:
        cur = conn.execute(q)
        cols = [d[0] for d in cur.description]
        out[name] = [
            dict(row) if isinstance(row, dict) else dict(zip(cols, row))
            for row in cur.fetchall()
        ]
    finally:
        conn.close()
print(json.dumps(out))
`;
    const pyRes = spawnSync(python, ['-c', pyProgram, orphanQuery], { cwd: root, encoding: 'utf8', timeout: 60000 });
    assert.equal(pyRes.status, 0, pyRes.stderr || String(pyRes.error));
    const expectedByRepo = JSON.parse(pyRes.stdout);

    for (const repo of ['llm-graph-builder', 'fastapi-fullstack', 'opentelemetry-demo']) {
      const repoSeed = JSON.parse(readFileSync(new URL(`../public/seeds/${repo}.seed.json`, import.meta.url), 'utf8'));
      await call(engine, 'load', { seed: repoSeed });
      const wasmRes = await call(engine, 'query', { query: orphanQuery });
      assert.equal(wasmRes.envelope.error, null, repo);
      assert.equal(wasmRes.plan?.profiled, true, repo);
      assert.deepEqual(wasmRes.envelope.rows, expectedByRepo[repo], `ORPHANED_ROUTE parity failed for ${repo}`);
    }
  } finally {
    engine.dispose();
  }
});
