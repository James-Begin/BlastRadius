export type Properties = Record<string, unknown>;

export interface GraphNode {
  id: string;
  label: string;
  properties: Properties;
}

export interface GraphEdge {
  source: string;
  type: string;
  target: string;
  properties: Properties;
}

export interface GraphSeed {
  schema_version: 1;
  metadata: Record<string, any>;
  warnings: string[];
  nodes: GraphNode[];
  edges: GraphEdge[];
}

export interface Subgraph {
  nodes: GraphNode[];
  edges: GraphEdge[];
  truncated?: boolean;
}

export interface WireEnvelope {
  preview?: { total_rows?: number; rows_returned?: number; rows_truncated?: boolean; values_truncated?: boolean };
  columns: string[];
  rows: Record<string, any>[];
  stats: Record<string, number>;
  error: string | null;
  plan?: Record<string, any> | null;
  elapsed_ms?: number;
  [key: string]: unknown;
}

export interface QueryTrace {
  query: string;
  params: Properties;
  envelope: WireEnvelope;
}

export interface EngineResult {
  query: string;
  params: Properties;
  envelope: WireEnvelope;
  plan: Record<string, any> | null;
  engine_elapsed_ms: number;
  wall_elapsed_ms: number;
  subgraph: Subgraph;
  trace: QueryTrace[];
  warnings?: string[];
  hydration_ms?: number;
  roots?: Record<string, any>[];
  affected?: Record<string, any>[];
  affected_symbols?: Record<string, any>[];
  co_change_warnings?: Record<string, any>[];
  suggested_tests?: string[];
  hops?: number;
  truncated?: boolean;
  pairs?: Record<string, any>[];
  findings?: Record<string, any>[];
  counts?: Record<string, number>;
  limitations?: string[];
  matches?: Record<string, any>[];
  [key: string]: any;
}

export type Direction = 'downstream' | 'upstream' | 'both';

export interface WorkerRequest {
  id: string | number;
  op: 'load' | 'impact' | 'ghosts' | 'cves' | 'search' | 'query';
  seed?: GraphSeed;
  entities?: string[];
  hops?: number;
  direction?: Direction;
  query?: string;
  params?: Properties;
  limit?: number;
  max_results?: number;
}

export type WorkerReply =
  | { id: string | number; ok: true; result: EngineResult }
  | { id: string | number; ok: false; error: string; needsWorkerRestart?: boolean };

export interface DatabaseLike {
  execute(query: string, params?: string | null): string;
  free?(): void;
}
