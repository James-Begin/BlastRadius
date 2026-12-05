import { useRef, useState } from "react";
import handlerSource from "../../judge-demo/fixture/api/main.py?raw";
import callerSource from "../../judge-demo/fixture/web/poll.ts?raw";

type Fixture = { handler: string; caller: string };
type FixtureVerdict = {
  verdict: string;
  reason?: string;
  caller_route?: string;
  handler_route?: string;
};

export function FixtureEditor({
  run,
}: {
  run: (fixture: Fixture) => Promise<FixtureVerdict>;
}) {
  const dialog = useRef<HTMLDialogElement>(null);
  const [handler, setHandler] = useState(handlerSource);
  const [caller, setCaller] = useState(callerSource);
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
          Edit the literal route in the Python handler or TypeScript caller.
          Keep the rest of each file as shown. Relate WASM checks the new
          relationships for this two-file fixture.
        </p>
        <div className="fixture-files">
          <label>
            api/main.py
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
            web/poll.ts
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
            onClick={() => {
              setHandler(handlerSource);
              setCaller(callerSource);
              resetResult();
            }}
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
              <code>web/poll.ts:2</code> calls{" "}
              <code>{result.caller_route}</code>. <code>api/main.py:6</code>{" "}
              exposes <code>{result.handler_route}</code>.
            </p>
          )}
          {result?.verdict === "CLEAN" && (
            <p>
              <code>web/poll.ts:2</code> and <code>api/main.py:6</code> agree on{" "}
              <code>{result.handler_route}</code>.
            </p>
          )}
        </div>
      </dialog>
    </>
  );
}
