# Product

<!-- impeccable:product-schema 1 -->

## Platform

web

## Stack

The accepted project plan specifies Vite, React, TypeScript and the Relate WASM engine
in a dedicated Web Worker, with a Python CLI, MCP server and native Relate extension.

## Users

Developers and coding agents assessing the effect of a repository change; hackathon
reviewers exploring reproducible source graphs without installing a database server.

## Product Purpose

Expose import, function-call, HTTP, configuration, contract, dependency and historical
connections, with evidence that helps choose companion changes and relevant tests.

## Operating Context

The supplied plan defines a direct-to-studio experience: repository switcher, four
analysis modes, scenario navigation, graph canvas, evidence inspector and editable
Cypher/EXPLAIN telemetry. Local CLI exports can be loaded in the browser.

## Capabilities and Constraints

Browser analyses run locally in Relate WASM. Native analyses run in embedded Relate.
Environment values and raw source bodies are omitted. Historical association and
unobserved exposure never establish runtime dependence or safety. Performance is
measured, and dataset revision/provenance remains visible.

## Brand Commitments

BlastRadius Studio. The accepted design brief pins a dark developer-tool shell,
cyan code, amber configuration, green boundaries, red advisories and magenta history.
Typography pairs a readable sans UI with monospace code and data.

## Evidence on Hand

The checkout fixture is synthetic. Three real demo repositories are indexed at exact
commits. Advisory results are sourced from OSV and stamped with scan coverage.
No invented CVEs, customer claims or speed/reduction benchmarks are permitted.

## Product Principles

- Show an evidence path for each inferred impact.
- Preserve uncertainty and parsing coverage in every surface.
- Offer a useful focal graph before a full repository overview.
- Reuse canonical graph identities across CLI, agents and browser.
