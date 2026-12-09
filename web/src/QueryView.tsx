import type { ReactNode } from "react";
import "./query-view.css";

const KEYWORDS = new Set(
  "ALL AND AS ASC ASCENDING BY CALL CASE CONSTRAINT CONTAINS CREATE DELETE DESC DESCENDING DETACH DISTINCT DROP ELSE END EXPLAIN FALSE FOR FOREACH FROM IF IN INDEX IS KEY LIMIT MATCH MERGE NODE NONE NOT NULL ON OPTIONAL OR ORDER PROFILE REMOVE REQUIRE RETURN SCORE SEARCH SET SHOW SINGLE SKIP STARTS THEN TRUE UNION UNIQUE UNWIND USING WHEN WHERE WITH XOR YIELD".split(
    " ",
  ),
);
const TOKEN =
  /\/\/[^\n]*|\/\*[\s\S]*?\*\/|'(?:\\.|''|[^'\\])*'|"(?:\\.|""|[^"\\])*"|`(?:``|[^`])*`|\$[A-Za-z_]\w*|\b[A-Za-z_]\w*\b|\b\d+(?:\.\d+)?\b/g;

/** Highlight text only; user-authored Cypher is never interpreted as markup. */
export function CypherPreview({ query }: { query: string }) {
  const pieces: ReactNode[] = [];
  let offset = 0;
  for (const match of query.matchAll(TOKEN)) {
    const start = match.index!;
    if (start > offset) pieces.push(query.slice(offset, start));
    const token = match[0];
    const kind =
      token.startsWith("//") || token.startsWith("/*")
        ? "comment"
        : /^["'`]/.test(token)
          ? "string"
          : token.startsWith("$")
            ? "parameter"
            : KEYWORDS.has(token.toUpperCase())
              ? "keyword"
              : /^\d/.test(token)
                ? "number"
                : "identifier";
    pieces.push(
      <span className={`cypher-${kind}`} key={start}>
        {token}
      </span>,
    );
    offset = start + token.length;
  }
  if (offset < query.length) pieces.push(query.slice(offset));
  return (
    <pre className="cypher-preview">
      <code>{pieces}</code>
    </pre>
  );
}

type Operator = {
  operator?: unknown;
  details?: unknown;
  estimated_rows?: unknown;
  identifiers?: unknown;
  warnings?: unknown;
  actual?: unknown;
  children?: unknown;
};
type PreviewOperator = Omit<Operator, "children"> & {
  children: PreviewOperator[];
  truncated: boolean;
};
const record = (value: unknown): value is Record<string, unknown> =>
  value !== null && typeof value === "object" && !Array.isArray(value);
const text = (value: unknown): string =>
  typeof value === "string" ? value : (JSON.stringify(value) ?? "");

function boundedTree(
  node: Operator,
  depth = 0,
  budget = { remaining: 200 },
): PreviewOperator {
  budget.remaining--;
  const children: PreviewOperator[] = [];
  const source = Array.isArray(node.children)
    ? node.children.filter(record)
    : [];
  for (const child of source) {
    if (depth >= 24 || budget.remaining <= 0) break;
    children.push(boundedTree(child, depth + 1, budget));
  }
  return { ...node, children, truncated: children.length < source.length };
}

function NoticeList({ notices, title }: { notices: unknown; title: string }) {
  if (!Array.isArray(notices) || !notices.length) return null;
  return (
    <div className="operator-notices">
      <h4>{title}</h4>
      <ul>
        {notices.map((notice, index) => (
          <li key={index}>
            {record(notice) ? (
              <>
                {(notice.title || notice.code) && (
                  <strong>{text(notice.title || notice.code)}</strong>
                )}
                <span>
                  {text(notice.description || notice.message || notice)}
                </span>
              </>
            ) : (
              text(notice)
            )}
          </li>
        ))}
      </ul>
    </div>
  );
}

function OperatorBranch({ node }: { node: PreviewOperator }) {
  const children = node.children;
  const identifiers = Array.isArray(node.identifiers) ? node.identifiers : [];
  const actual = record(node.actual) ? node.actual : null;
  const actualRows =
    actual && typeof actual.rows === "number" && Number.isFinite(actual.rows)
      ? actual.rows
      : null;
  const actualDbHits =
    actual &&
    typeof actual.db_hits === "number" &&
    Number.isFinite(actual.db_hits)
      ? actual.db_hits
      : null;
  return (
    <li className="operator-branch">
      <details open>
        <summary>
          <code>
            {typeof node.operator === "string" ? node.operator : "Operator"}
          </code>
          {actualRows !== null && (
            <span className="operator-estimate" title="Observed output rows">
              {actualRows.toLocaleString()} rows
            </span>
          )}
          {actualDbHits !== null && (
            <span className="operator-estimate" title="Observed Relate db hits">
              {actualDbHits.toLocaleString()} db hits
            </span>
          )}
          {actualRows === null &&
            typeof node.estimated_rows === "number" &&
            Number.isFinite(node.estimated_rows) && (
              <span className="operator-estimate" title="Estimated output rows">
                est. {node.estimated_rows.toLocaleString()}
              </span>
            )}
        </summary>
        <div className="operator-body">
          {node.details !== undefined && node.details !== null && (
            <p className="operator-detail">{text(node.details)}</p>
          )}
          {identifiers.length > 0 && (
            <p className="operator-identifiers">
              Identifiers: <code>{identifiers.map(text).join(", ")}</code>
            </p>
          )}
          {node.actual !== undefined && node.actual !== null && (
            <details className="operator-actual">
              <summary>Observed metrics</summary>
              <pre>{JSON.stringify(node.actual, null, 2)}</pre>
            </details>
          )}
          <NoticeList notices={node.warnings} title="Operator warnings" />
          {children.length > 0 && (
            <ol>
              {children.map((child, index) => (
                <OperatorBranch key={index} node={child} />
              ))}
            </ol>
          )}
          {node.truncated && (
            <p className="operator-bound">
              Additional operators omitted from this preview.
            </p>
          )}
        </div>
      </details>
    </li>
  );
}

export function ExplainPlan({
  plan,
  notifications,
}: {
  plan: unknown;
  notifications?: unknown;
}) {
  let parsed = plan;
  if (typeof plan === "string") {
    try {
      parsed = JSON.parse(plan);
    } catch {
      /* Preserve an unexpected native response below. */
    }
  }
  const root = record(parsed) && record(parsed.root) ? parsed.root : null;
  return (
    <div className="explain-view">
      {root ? (
        <>
          <p className="operator-legend">
            {record(parsed) && parsed.profiled
              ? "Profiled operator plan"
              : "Estimated operator plan"}
            <span>Collapse a row to follow one branch.</span>
          </p>
          <ol className="operator-tree" aria-label="Operator tree">
            <OperatorBranch node={boundedTree(root)} />
          </ol>
        </>
      ) : parsed ? (
        <pre>{text(parsed)}</pre>
      ) : (
        <p className="coverage-note">
          No operator plan is available for this statement.
        </p>
      )}
      <NoticeList notices={notifications} title="Engine notifications" />
    </div>
  );
}
