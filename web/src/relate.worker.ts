/// <reference lib="webworker" />
import init, { RelateDb } from '@relate/relate-wasm';
import wasmUrl from '@relate/relate-wasm/relate_bg.wasm?url';
import { Engine, EngineTrapError } from './engine.ts';
import type { WorkerReply, WorkerRequest } from './types.ts';

const context = self as DedicatedWorkerGlobalScope;
let initializationFailed = false;
let initializationError: unknown;
const ready = init({ module_or_path: wasmUrl }).catch((error: unknown) => {
  initializationFailed = true;
  initializationError = error;
});
const engine = new Engine({ createDatabase: () => new RelateDb() });
let queue = Promise.resolve();
let fatal = false;

context.onmessage = (event: MessageEvent<WorkerRequest>) => {
  const request = event.data;
  queue = queue.then(async () => {
    if (fatal) return;
    let reply: WorkerReply;
    let initialized = false;
    try {
      await ready;
      if (initializationFailed) throw initializationError;
      initialized = true;
      const result = await engine.handle(request);
      reply = { id: request.id, ok: true, result };
    } catch (error) {
      const needsWorkerRestart = !initialized || error instanceof EngineTrapError;
      fatal = needsWorkerRestart;
      reply = {
        id: request?.id ?? 'invalid-request', ok: false,
        error: error instanceof Error ? error.message : String(error),
        ...(needsWorkerRestart ? { needsWorkerRestart: true } : {}),
      };
    }
    context.postMessage(reply);
    // The bindgen module retains one WASM instance. A real trap needs a new
    // Worker realm; the client recreates it and reloads its cached seed. Never
    // silently replay the failed operation or call reset() on poisoned memory.
    if (fatal) context.close();
  });
};
