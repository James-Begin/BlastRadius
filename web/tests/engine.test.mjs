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
import { graphLabel } from '../src/graph-labels.ts';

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
RelateDb.prototype.execute=function(query,params){
  if(query==='RETURN 555 AS forceTrap') throw new WebAssembly.RuntimeError('unreachable');
  return execute.call(this,query,params);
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

test('hydrates a real WASM graph, executes full-text/vector and exposes genuine EXPLAIN envelopes', async () => {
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

test('browser downstream impact and CVE states match actual Python/native Relate results', async () => {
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

test('real pipeline preserves five-language contracts, database isolation, migrations and service-scoped environment', async () => {
  const python = process.env.PYTHON_EXECUTABLE ?? join(root, '.venv', process.platform === 'win32' ? 'Scripts/python.exe' : 'bin/python');
  const program = 'import json;from pathlib import Path;from blastradius.pipeline import build_graph;print(json.dumps(build_graph(Path("examples/polyglot-shop"),history=False).to_dict()))';
  const built = spawnSync(python, ['-c', program], {cwd:root,encoding:'utf8',timeout:30000});
  assert.equal(built.status, 0, built.stderr);
  const seed = JSON.parse(built.stdout);
  const orders = seed.edges.find((edge) => edge.source === 'File:orders/schema.sql' && edge.type === 'DECLARES_CONTRACT').target;
  const support = seed.edges.find((edge) => edge.source === 'File:support/schema.sql' && edge.type === 'DECLARES_CONTRACT').target;
  assert.notEqual(orders, support);
  const entities = [orders,support,'File:orders/migration.py','File:orders/schema.sql','Contract:proto:shop.OrderRequest','File:schemas/shop.proto','EnvVar:compose.yaml:orders:FEATURE_ENABLED','File:compose.yaml'];
  const expected = native(seed, entities);
  const engine = makeEngine();
  try {
    await call(engine, 'load', {seed});
    for (const entity of entities) {
      const actual = await call(engine, 'impact', {entities:[entity],hops:3});
      assert.deepEqual(actual.affected, expected.impacts[entity].affected, entity);
      const files = actual.affected.map((row) => row.path);
      if (entity === support) assert.deepEqual(new Set(files), new Set(['support/api.py','support/schema.sql']));
      if (entity.includes('FEATURE_ENABLED')) assert.ok(!files.includes('support/api.py'));
      if (entity === 'File:orders/migration.py') assert.ok(files.includes('web/app.ts'));
      if (entity.startsWith('Contract:proto:')) {
        for (const file of ['orders/api.py','web/api.ts','go/client.go','java/Client.java','csharp/Client.cs']) assert.ok(files.includes(file),file);
        assert.ok(!files.includes('unrelated.py'), 'another message in the same schema must stay separate');
      }
      if (entity === 'File:schemas/shop.proto') assert.ok(files.includes('unrelated.py'));
    }
  } finally { engine.dispose(); }
});

test('specific provider roots do not fan out through unrelated boundary declarations', async () => {
  for (const [label,declares,reads,kind] of [['EnvVar','DECLARES_ENV','READS_ENV','env'],['Endpoint','EXPOSES_ROUTE','CALLS_ROUTE','http'],['Contract','DECLARES_CONTRACT','READS_CONTRACT','contract']]) {
    const seed = {schema_version:1,metadata:{},warnings:[],nodes:[],edges:[]};
    for (const path of ['provider.py','a.py','b.py','imports.py']) seed.nodes.push({id:`File:${path}`,label:'File',properties:{path}});
    for (const name of ['A','B']) {
      seed.nodes.push({id:`${label}:${name}`,label,properties:{name}});
      seed.edges.push({source:'File:provider.py',type:declares,target:`${label}:${name}`,properties:{}});
      seed.edges.push({source:`File:${name.toLowerCase()}.py`,type:reads,target:`${label}:${name}`,properties:{}});
      seed.edges.push({source:`File:${name.toLowerCase()}.py`,type:'DEPENDS_ON',target:'File:provider.py',properties:{kind}});
    }
    seed.edges.push({source:'File:imports.py',type:'DEPENDS_ON',target:'File:provider.py',properties:{kind:'import'}});
    const entities = [`${label}:A`,'File:provider.py'];
    const expected = native(seed,entities);
    const engine = makeEngine();
    try {
      await call(engine,'load',{seed});
      for (const entity of entities) {
        const result = await call(engine,'impact',{entities:[entity],hops:3});
        assert.deepEqual(result.affected,expected.impacts[entity].affected);
        assert.deepEqual(result.params.roots,[entity], 'primary query stays anchored to its roots');
        assert.ok(result.query.includes('$roots'));
        const paths = result.affected.map(row=>row.path);
        assert.equal(paths.includes('b.py'),entity==='File:provider.py');
        assert.ok(paths.includes('a.py') && paths.includes('imports.py'));
      }
    } finally { engine.dispose(); }
  }
});

test('canvas file labels preserve complete basenames', () => {
  for (const name of ['backend/src/auth_middleware.py','src/very/long/directory/name/auth_middleware.py','src/'+ 'x'.repeat(50)+'.py']) {
    assert.ok(graphLabel(name,true).endsWith(name.split('/').at(-1)));
  }
  assert.equal(graphLabel('backend/src/auth_middleware.py',true),'backend/src/auth_middleware.py');
});

test('compacted shared helpers retain function-scoped environment precision', async () => {
  const seed = {schema_version:1,metadata:{},warnings:[],nodes:['shared.py','reader.py','auth.py'].map(path=>({id:'File:'+path,label:'File',properties:{path}})),edges:[]};
  seed.nodes.push({id:'EnvVar:TRACK',label:'EnvVar',properties:{name:'TRACK'}});
  seed.edges.push({source:'File:shared.py',type:'READS_ENV',target:'EnvVar:TRACK',properties:{reader_symbol:'Symbol:omitted'}});
  for (const [file,keys] of [['reader.py',['TRACK']],['auth.py',['OTHER']]]) {
    for (const kind of ['import','call']) seed.edges.push({source:'File:'+file,type:'DEPENDS_ON',target:'File:shared.py',properties:{kind,...(kind==='call'?{env_keys:keys}:{})}});
  }
  const expected=native(seed,['EnvVar:TRACK']); const engine=makeEngine();
  try {
    await call(engine,'load',{seed});
    const result=await call(engine,'impact',{entities:['EnvVar:TRACK']});
    assert.deepEqual(result.affected,expected.impacts['EnvVar:TRACK'].affected);
    assert.deepEqual(new Set(result.affected.map(row=>row.path)),new Set(['shared.py','reader.py']));
  } finally {engine.dispose();}
});

test('large custom results and nested collections have a bounded wire preview and trace', async () => {
  const engine = makeEngine();
  try {
    await call(engine, 'load', { seed: fixture() });
    const result = await call(engine, 'query', { query: 'UNWIND range(1,100000) AS i RETURN i' });
    assert.equal(result.rows_total, 100000);
    assert.equal(result.rows_returned, 500);
    assert.equal(result.envelope.rows.length, 500);
    assert.equal(result.rows_truncated, true);
    assert.ok(result.warnings.some((warning) => warning.includes('preview')));
    assert.ok(JSON.stringify(result).length < 250000, 'trace must not retain the original unbounded rows');
    const nested = await call(engine, 'query', { query: 'RETURN range(1,100000) AS items' });
    assert.equal(nested.rows_total, 1);
    assert.equal(nested.envelope.rows[0].items.length, 100);
    assert.equal(nested.values_truncated, true);
    const count = await call(engine, 'query', { query: 'MATCH (n:File) RETURN count(n) AS count' });
    assert.equal(count.envelope.rows[0].count, 8);
    assert.equal(count.rows_truncated, false);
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
        if (name === 'llm-graph-builder' && entity === 'EnvVar:TRACK_USER_USAGE') {
          assert.ok(!actual.affected.some(row => row.path === 'backend/src/auth_middleware.py'));
          assert.ok(actual.affected.some(row => row.path === 'backend/src/shared/common_fn.py'));
        }
        if (name === 'llm-graph-builder' && entity === 'Endpoint:GET /document_status/{file_name}') {
          assert.ok(actual.affected.some(row => row.path === 'frontend/src/services/PollingAPI.ts'));
        }
        if (name === 'fastapi-fullstack' && entity === 'Contract:sql:item') {
          assert.ok(actual.affected.some(row => row.path === 'backend/app/api/routes/items.py'),
            'SQLModel declarations must continue into API consumers');
        }
      }
      for (const query of Object.keys(seed.metadata.embedding.query_vectors)) {
        const actual = await call(engine, 'search', { query, limit: 10 });
        assert.equal(actual.semantic_used, true, `${name}: ${query}`);
        assert.ok(actual.matches.some((match) => match.reasons.some((reason) => reason.kind === 'vector')));
      }
      const cves = await call(engine, 'cves');
      assert.deepEqual(cves.findings, expected.cves.findings, name);
      assert.deepEqual(cves.counts, expected.cves.counts, name);
      assert.ok(cves.query.includes('EXPOSES_ROUTE'), 'CVE primary is the executed entrypoint frontier');
      const ghosts = await call(engine, 'ghosts');
      assert.ok(ghosts.pairs.length > 0, `${name}: real history survives compaction`);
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

test('ghost author overlap and real subject samples survive WASM/native queries; old seeds stay unavailable', async () => {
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
