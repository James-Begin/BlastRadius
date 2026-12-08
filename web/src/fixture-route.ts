// Accepts one literal HTTP route handler (FastAPI/Flask, Express/Hono, Rust
// Axum, or Go router) and one literal caller (fetch, axios/api/client). Any
// dynamic, interpolated, missing, or multi-route snippet returns UNSUPPORTED so
// unfamiliar code never silently passes.
const LITERAL_PATH = /^\/(?:[A-Za-z0-9._~:@{}-]+(?:\/[A-Za-z0-9._~:@{}-]+)*)?$/;

const HANDLER_PATTERNS: Array<{
  re: RegExp;
  methodGroup: number;
  pathGroup: number;
}> = [
  // Python FastAPI / Starlette / Flask decorators
  {
    re: /@[A-Za-z_]\w*\.(get|post|put|patch|delete)\(\s*["']([^"'\n]+)["']/gi,
    methodGroup: 1,
    pathGroup: 2,
  },
  // Rust Axum .route("/path", get(handler))
  {
    re: /\.route\(\s*"([^"\n]+)"\s*,\s*(?:[A-Za-z_]\w*::)?(get|post|put|patch|delete)\s*\(/gi,
    methodGroup: 2,
    pathGroup: 1,
  },
  // JS/TS Express/Hono or Go router.Get / r.Del
  {
    re: /(?<!@)\b(?:app|router|mux|r)\.(GET|POST|PUT|PATCH|DELETE|DEL|Get|Post|Put|Patch|Delete|Del|get|post|put|patch|delete)\(\s*["']([^"'\n]+)["']/g,
    methodGroup: 1,
    pathGroup: 2,
  },
];

const CALLER_FETCH_CALL = /\bfetch\(\s*([^)\n]+)\)/g;
const CALLER_FETCH_LITERAL =
  /^["']([^"'\n]+)["'](?:\s*,\s*\{\s*[^}]*\bmethod\s*:\s*["'](GET|POST|PUT|PATCH|DELETE)["'][^}]*\})?\s*$/i;
const CALLER_CLIENT_PATTERNS = [
  /\b(?:api|axios|client|http|self\.client)\.(get|post|put|patch|delete)\(\s*["'`]([^"'`\n$]+)["'`]/gi,
];

function lineAt(source: string, index: number): number {
  return source.slice(0, index).split("\n").length;
}

function normalizeMethod(raw: string): string {
  const up = raw.toUpperCase();
  return up === "DEL" ? "DELETE" : up;
}

export function readFixtureRoutes(handler: unknown, caller: unknown) {
  if (
    typeof handler !== "string" ||
    handler.length > 4096 ||
    typeof caller !== "string" ||
    caller.length > 4096
  ) {
    return {
      unsupported: "Handler and caller snippets must be text under 4 KB.",
    } as const;
  }
  const hSrc = handler.replaceAll("\r\n", "\n");
  const cSrc = caller.replaceAll("\r\n", "\n");

  const handlerMatches: Array<{ route: string; line: number }> = [];
  for (const { re, methodGroup, pathGroup } of HANDLER_PATTERNS) {
    re.lastIndex = 0;
    let m: RegExpExecArray | null;
    while ((m = re.exec(hSrc)) !== null) {
      const method = normalizeMethod(m[methodGroup]);
      const path = m[pathGroup];
      if (!LITERAL_PATH.test(path)) {
        return {
          unsupported:
            "Handler path must be a static literal route starting with '/'.",
        } as const;
      }
      handlerMatches.push({
        route: `${method} ${path}`,
        line: lineAt(hSrc, m.index),
      });
    }
  }
  if (handlerMatches.length !== 1) {
    return {
      unsupported:
        "Handler snippet must declare exactly one literal HTTP route (FastAPI/Flask, Express, Rust Axum, or Go router).",
    } as const;
  }

  const callerMatches: Array<{ route: string; line: number }> = [];
  CALLER_FETCH_CALL.lastIndex = 0;
  let fm: RegExpExecArray | null;
  while ((fm = CALLER_FETCH_CALL.exec(cSrc)) !== null) {
    const lit = CALLER_FETCH_LITERAL.exec(fm[1].trim());
    if (!lit || !LITERAL_PATH.test(lit[1])) {
      return {
        unsupported:
          'Caller fetch() must use a static literal path (and optional { method: "POST" }).',
      } as const;
    }
    callerMatches.push({
      route: `${normalizeMethod(lit[2] ?? "GET")} ${lit[1]}`,
      line: lineAt(cSrc, fm.index),
    });
  }
  for (const re of CALLER_CLIENT_PATTERNS) {
    re.lastIndex = 0;
    let cm: RegExpExecArray | null;
    while ((cm = re.exec(cSrc)) !== null) {
      const path = cm[2];
      if (!LITERAL_PATH.test(path)) {
        return {
          unsupported:
            "Caller HTTP path must be a static literal route starting with '/'.",
        } as const;
      }
      callerMatches.push({
        route: `${normalizeMethod(cm[1])} ${path}`,
        line: lineAt(cSrc, cm.index),
      });
    }
  }
  if (callerMatches.length !== 1) {
    return {
      unsupported:
        "Caller snippet must make exactly one literal fetch() or api/axios/client HTTP call.",
    } as const;
  }

  return {
    handler: handlerMatches[0].route,
    caller: callerMatches[0].route,
    handlerLine: handlerMatches[0].line,
    callerLine: callerMatches[0].line,
  } as const;
}
