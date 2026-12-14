# Deep Code Review Notes

## Repository trajectory

The codebase has moved from a streamable HTTP server concept to an embedded-server orchestration model (API server + Web UI client). Documentation previously lagged this shift and referenced old run paths.

## Current architecture (validated)

- Entrypoint: `cmd/fire_starter/main.go`
- Agent loop and model/provider integration: `src/agent/workflow.go`
- Decision matrix and tool contract generation: `src/executor/tool_registry.go`
- Technique dispatch and module execution: `src/executor/real_executor.go`
- Engagement memory and extraction: `src/matrix/knowledge_graph.go`

## Strengths

1. **Solid package-level test coverage**
   - Most matrix/agent/module paths have direct tests.
   - Edge cases are covered for payload normalization, phase gating, and intelligence extraction.

2. **Clear execution decomposition**
   - `tool_registry` handles naming and schema exposure.
   - `real_executor` handles routing and module invocation.
   - `knowledge_graph` centralizes state and extraction.

3. **Deterministic phase controls**
   - Advancement and submission require explicit evidence and phase coverage.
   - Tool scoring applies anti-repeat pressure through a completed-tool penalty.

4. **Resilient extraction layer**
   - The knowledge graph handles valid JSON and malformed text outputs.
   - Concurrent update behavior is tested.

## Gaps and risks

1. **Environment mismatch risk**
   - `go.mod` requires `go 1.26.2`; older local toolchains fail quickly.

2. **Documentation drift (resolved)**
   - Legacy references to `./src/http-server` were outdated and have been removed.

3. **Dispatcher maintenance cost (updated)**
   - Technique dispatch is registry-driven (`GetModuleFactory` in `src/modules/core/registry.go`, called from `src/executor/real_executor.go`). Growth cost now sits in decisions.json/registry alignment rather than executor branches.

4. **Technique naming strictness**
   - Dispatch relies on exact normalized technique strings. Matrix changes used to route silently to default behavior when misaligned; startup catalog-drift validation now fails fast (`src/agent/workflow.go`).

## Deferred design note: narrower auth retry path

The current mitigation rate-limits generic `decision_http_request` reopen events caused only by session churn. This keeps cookie or credential changes from repeatedly surfacing the broad HTTP request tool, while still allowing one authenticated follow-up for a stable target state.

A better refinement is to split generic probing from authenticated retry behavior:

- Keep generic `decision_http_request` gated only by target-local intelligence: phase, open ports, vulnerabilities.
- Add a narrower authenticated retry path, allowed only when session state changes and only for the most recently attempted endpoint or helper context.
- Scope that retry path by normalized URL + method + helper finding, so auth progression can continue without reopening broad request spam.
- Prefer the narrower path inside vulnerability helpers first; helpers already operate on a single finding and endpoint family.
