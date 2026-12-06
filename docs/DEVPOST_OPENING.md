Your Python or Rust patch renamed a route. BlastRadius finds the TypeScript caller it broke before you merge.

- [Short demo video](https://www.youtube.com/watch?v=PEq7cq4-CAc)
- [Native demo (`judge-demo-v2`)](https://github.com/James-Begin/BlastRadius/releases/tag/judge-demo-v2) runs the checker on source edits. One command returns `ACTION_REQUIRED` for the route rename and `CLEAN` after updating the caller.
- [Upstream bug report](https://github.com/neo4j-labs/llm-graph-builder/issues/1660) shows a real Locust caller left behind when a route switched from GET to POST.

Relate links handlers, callers, schemas, Compose services, and locked packages in one graph file. BlastRadius runs Cypher invariants against the proposed change inside an uncommitted transaction, reports both file-and-line locations, then rolls back. The demo prints the baseline SHA-256 before and after each check.

[Studio interactive replay](https://james-begin.github.io/BlastRadius/#repo=llm-graph-builder&mode=diff&case=r1) shows the historical route edit. Choose **Check a fresh source edit** in Diff gate to try a new route on the small fixture. [Read the patches, exact Cypher, and CI evidence](https://github.com/James-Begin/BlastRadius/tree/judge-demo-v2/judge-demo).
