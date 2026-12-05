// The editor accepts one route literal in each complete fixture file. Anchoring
// both shapes prevents unfamiliar Python or TypeScript from silently passing.
const HANDLER =
  /^from fastapi import FastAPI\n\napp = FastAPI\(\)\n\n\n@app\.(get|post|put|patch|delete)\("([^"\n]+)"\)\ndef document_status\(\):\n    return \{"status": "ready"\}\n?$/;
const CALLER =
  /^export async function pollDocument\(\) \{\n  return fetch\("([^"\n]+)"(?:, \{ method: "(GET|POST|PUT|PATCH|DELETE)" \})?\);\n\}\n?$/;
const LITERAL_PATH = /^\/[A-Za-z0-9_-]+(?:\/[A-Za-z0-9_-]+)*\/?$/;

export function readFixtureRoutes(handler: unknown, caller: unknown) {
  const route =
    typeof handler === "string" && handler.length <= 2048
      ? HANDLER.exec(handler.replaceAll("\r\n", "\n"))
      : null;
  const request =
    typeof caller === "string" && caller.length <= 2048
      ? CALLER.exec(caller.replaceAll("\r\n", "\n"))
      : null;
  if (!route || !LITERAL_PATH.test(route[2])) {
    return {
      unsupported:
        "api/main.py must keep the fixture structure and use a literal path and supported HTTP decorator.",
    } as const;
  }
  if (!request || !LITERAL_PATH.test(request[1])) {
    return {
      unsupported:
        'web/poll.ts must keep the fixture structure and use a literal fetch path. For a non-GET method, use { method: "POST" } with the desired supported method.',
    } as const;
  }
  return {
    handler: route[1].toUpperCase() + " " + route[2],
    caller: (request[2] ?? "GET") + " " + request[1],
  } as const;
}
