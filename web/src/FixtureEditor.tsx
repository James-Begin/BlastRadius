import { useRef, useState } from "react";
import handlerSource from "../../judge-demo/fixture/api/main.py?raw";
import callerSource from "../../judge-demo/fixture/web/poll.ts?raw";

type Fixture = { handler: string; caller: string };
type FixtureVerdict = {
  verdict: string;
  reason?: string;
  caller_route?: string;
  handler_route?: string;
  caller_line?: number;
  handler_line?: number;
  query?: string;
  engine_elapsed_ms?: number;
};

const RUST_AXUM_HANDLER = `use axum::{Router, routing::get};

pub fn routes() -> Router {
    Router::new()
        .route("/api/v2/collections/{crn}", get(get_collection))
}
`;
const RUST_AXUM_CALLER = `export async function getCollectionByCrn(crn: string) {
  return api.get("/api/v2/collections/{id}");
}
`;

export function FixtureEditor({
  run,
}: {
  run: (fixture: Fixture) => Promise<FixtureVerdict>;
}) {
  const dialog = useRef<HTMLDialogElement>(null);
  const [handler, setHandler] = useState(handlerSource);
  const [caller, setCaller] = useState(callerSource);
  const [handlerLabel, setHandlerLabel] = useState("api/main.py");
  const [callerLabel, setCallerLabel] = useState("web/poll.ts");
  const [result, setResult] = useState<FixtureVerdict>();
  const [error, setError] = useState("");
  const [running, setRunning] = useState(false);

  async function check() {
    setResult(undefined);
    setError("");
    setRunning(true);
    try {
      setResult(await run({ handler, caller }));
    } catch (caught) {
      setError(caught instanceof Error ? caught.message : String(caught));
    } finally {
      setRunning(false);
    }
  }

  function resetResult() {
    setResult(undefined);
    setError("");
  }

  function loadPreset(kind: "fastapi" | "rust") {
    if (kind === "fastapi") {
      setHandler(handlerSource);
      setCaller(callerSource);
      setHandlerLabel("api/main.py");
      setCallerLabel("web/poll.ts");
    } else {
      setHandler(RUST_AXUM_HANDLER);
      setCaller(RUST_AXUM_CALLER);
      setHandlerLabel("server.rs");
      setCallerLabel("sdk.gen.ts");
    }
    resetResult();
  }

  return (
    <>
      <button
        type="button"
        className="secondary-button"
        onClick={() => dialog.current?.showModal()}
      >
        Check a fresh source edit
      </button>
      <dialog
        ref={dialog}
        className="fixture-editor"
        aria-labelledby="fixture-title"
      >
        <header>
          <h2 id="fixture-title">Check a fresh source edit</h2>
          <button
            type="button"
            className="secondary-button"
            onClick={() => dialog.current?.close()}
          >
            Close
          </button>
        </header>
        <p>
          Edit or paste a literal route handler (FastAPI, Flask, Express, Rust
          Axum, or Go) and caller (<code>fetch</code> or{" "}
          <code>api/axios/client</code>). Relate WASM builds a fresh in-memory
          graph and runs the <code>ORPHANED_ROUTE</code> Cypher invariant live.
        </p>
        <div className="fixture-presets">
          <span>Load example</span>
          <button
            type="button"
            className="preset-pill"
            onClick={() => loadPreset("fastapi")}
          >
            FastAPI + TS fetch
          </button>
          <button
            type="button"
            className="preset-pill"
            onClick={() => loadPreset("rust")}
          >
            Rust Axum + TS api
          </button>
        </div>
        <div className="fixture-files">
          <label>
            {handlerLabel}
            <textarea
              value={handler}
              disabled={running}
              spellCheck={false}
              onChange={(event) => {
                setHandler(event.target.value);
                resetResult();
              }}
            />
          </label>
          <label>
            {callerLabel}
            <textarea
              value={caller}
              disabled={running}
              spellCheck={false}
              onChange={(event) => {
                setCaller(event.target.value);
                resetResult();
              }}
            />
          </label>
        </div>
        <div className="fixture-actions">
          <button
            type="button"
            className="secondary-button"
            disabled={running}
            onClick={() => void check()}
          >
            {running ? "Checking…" : "Check edits"}
          </button>
          <button
            type="button"
            className="quiet-button"
            disabled={running}
            onClick={() => loadPreset("fastapi")}
          >
            Reset source
          </button>
        </div>
        <div role="status" className="fixture-result">
          {error && <p>Check failed. {error}</p>}
          {result && <strong>{result.verdict}</strong>}
          {result?.verdict === "UNSUPPORTED" && <p>{result.reason}</p>}
          {result?.verdict === "ACTION_REQUIRED" && (
            <p>
              <code>
                {callerLabel}:{result.caller_line ?? 2}
              </code>{" "}
              calls <code>{result.caller_route}</code>.{" "}
              <code>
                {handlerLabel}:{result.handler_line ?? 6}
              </code>{" "}
              exposes <code>{result.handler_route}</code>.
            </p>
          )}
          {result?.verdict === "CLEAN" && (
            <p>
              <code>
                {callerLabel}:{result.caller_line ?? 2}
              </code>{" "}
              and{" "}
              <code>
                {handlerLabel}:{result.handler_line ?? 6}
              </code>{" "}
              agree on <code>{result.handler_route}</code>.
            </p>
          )}
          {result?.query && (
            <pre className="fixture-cypher">
              <code>{result.query}</code>
            </pre>
          )}
        </div>
      </dialog>
    </>
  );
}
