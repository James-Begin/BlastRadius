Your Python patch renamed a route. BlastRadius finds the TypeScript caller it broke before you merge.

- [Short demo video](https://www.youtube.com/watch?v=PEq7cq4-CAc)
- [Native demo](https://github.com/James-Begin/BlastRadius/releases/tag/judge-demo-v1) runs the checker on source edits. One command shows `ACTION_REQUIRED` for the route rename and `CLEAN` after updating the caller.
- [Upstream bug report](https://github.com/neo4j-labs/llm-graph-builder/issues/1660) shows a real Locust caller left behind when a route switched from GET to POST.

Relate links the Python handler and TypeScript caller through a shared endpoint. BlastRadius runs a Cypher invariant against the proposed change inside a transaction, reports both file-and-line locations, then rolls back. The demo prints the baseline SHA-256 before and after each check.

[Studio interactive replay](https://james-begin.github.io/BlastRadius/#repo=llm-graph-builder&mode=diff&case=r1) shows the historical route edit. Choose **Check a fresh source edit** in Diff gate to try a new route on the small fixture. [Read the patches, exact Cypher, and CI evidence](https://github.com/James-Begin/BlastRadius/tree/main/judge-demo).
