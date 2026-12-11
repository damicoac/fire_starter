# Building Modules

This guide covers how to add a new built-in Fire Starter module.

## Module architecture

Fire Starter loads executable techniques through the module registry in `src/modules/core/registry.go`. The runtime executor in `src/executor/real_executor.go` looks up a technique by name, builds the module with its factory, executes it, and captures any proof-of-concept evidence recorded through the shared base module.

## Step-by-step workflow

1. Add a technique definition to `src/executor/decisions.json`.
2. Create a Go implementation in `src/modules/core/`.
3. Register the technique with `RegisterModule(...)`.
4. Accept payload input through helpers such as `PayloadString` and `PayloadInt`.
   - `PayloadString` trims whitespace and falls back only when the key is missing, the value is nil, or the trimmed value is empty; non-string values are stringified with `fmt.Sprint` instead of falling back (e.g. `42` → `"42"`).
   - `PayloadInt` accepts `int`/`int64`/`int32`/`uint`/`json.Number`/`float64` (clamped to the int32 range) and numeric strings; anything else falls back.
5. Return structured results from `Execute(ctx)`.
6. Add `_test.go` coverage for the new factory and execution behavior.

## Registry contract

Modules are registered as factories:

```go
type ModuleFactory func(payload map[string]any, onLog func(string)) (ExecutableModule, error)
```

Each module must satisfy:

```go
type ExecutableModule interface {
    Execute(ctx context.Context) (any, error)
    GetUnderlying() any
}
```

```go
// Optional capability interfaces — the executor type-asserts these after
// factory construction:
type SessionAware interface{ SetCookies(cookies string) }        // session cookie injection
type PoCProvider interface{ GetPoCs() []ProofOfConcept }         // PoC harvest
type ThreadConfigurable interface{ SetThreads(count int) }       // parallelism
```

Most modules wrap a concrete struct inside `ModuleWrapper`, which gives the executor a uniform interface.

`RegisterModule` trims and lowercases the technique key and panics on duplicate registration. Lookup is `GetModuleFactory(technique)`, and `RegisteredModuleTechniques()` backs a startup drift check that hard-fails when `decisions.json` and the registry disagree — a new technique must land in both places in the same change.

Simple modules — those that only need a target URL, an optional thread count, and `ModuleWrapper` wrapping — should use the generic `registerSimpleModule[M, R]` shorthand (`src/modules/core/registry.go`) instead of hand-writing a factory: it reads the target from the `url` payload key (falling back to `target`), applies `threads` through `ThreadConfigurable`, and wraps the constructor's module in a `ModuleWrapper`. Modules that report typed results implement `ResultProvider`, whose `ModuleResult` (`status`, `summary`, `findings`, `data`, `pocs`) replaces the legacy `map[string]any` envelope downstream. The manual `RegisterModule` example below remains valid when you need full control over factory behavior.

## Recommended implementation pattern

1. Define a module struct that embeds or exposes `BaseModule` behavior when you need shared helpers such as scoped HTTP clients (see [Scoped HTTP transport](#scoped-http-transport-required)), PoC recording, or cookie injection.
2. Parse payload values in the factory.
3. Return a `ModuleWrapper` whose `ExecuteFunc` calls the concrete implementation.
4. Register the factory from `init()` so it is available at startup.

Example shape:

```go
package core

import "context"

type MyModule struct {
    BaseModule
    Target string
}

func (m *MyModule) Execute(ctx context.Context) (any, error) {
    return map[string]any{
        "status": "ok",
        "target": m.Target,
    }, nil
}

func init() {
    RegisterModule("my_module", func(payload map[string]any, onLog func(string)) (ExecutableModule, error) {
        target := PayloadString(payload, "url", "http://127.0.0.1")
        module := &MyModule{Target: target}
        return ModuleWrapper{
            Module: module,
            ExecuteFunc: func(ctx context.Context) (any, error) {
                return module.Execute(ctx)
            },
        }, nil
    })
}
```

## Scoped HTTP transport (required)

All module HTTP egress must construct clients through `NewHTTPClient(timeout)` or `NewHTTPClientNoRedirect(timeout)` (`src/modules/core/utils.go`). These clients share the package-default transport, configured once by `ConfigureTransport(TransportConfig)`, whose connect-time dial guard enforces target scope on the resolved `host:port` of every actual connection — a hostname that re-resolves to an out-of-scope address between check-time payload inspection and connect time is still caught, closing the DNS-rebinding TOCTOU.

Raw `&http.Client{}`, `http.DefaultClient`, or hand-rolled custom transports bypass scope enforcement entirely and are not acceptable for module traffic.

## Proof-of-concept evidence

If a module confirms a finding, record technical evidence through the base module so the executor can include it in `reproduction_steps`:

```go
m.RecordPoC(req, bodyBytes, "Finding description")
```

`RecordPoC(req, bodyBytes, description)` renders the request as a curl command in the evidence trail. For response-body evidence, use `RecordFullPoC(description, request, response, statusCode)`, which caps the stored response at `MaxPoCResponseBytes` (8 KB).

The knowledge graph and vulnerability logging pipeline first stores module signals as `candidate` records. Helper validation must resolve each candidate before reporting: `confirmed` records become report findings with a separate severity, `informational` records are appended separately, and `disproven` records are retained as tested-but-not-reportable evidence.

## Testing guidance

At minimum, cover:

- Factory construction with representative payloads
- Successful execution path
- Failure path for malformed targets or invalid inputs
- PoC capture behavior when the module records a finding

Run:

```bash
go test ./src/modules/...
go test ./...
```

## Design notes

- Keep modules focused on one technique.
- Prefer structured result objects over large free-form strings.
- Reuse shared helpers from `BaseModule` and `registry.go` instead of re-implementing parsing logic.
- Consider utilizing `assessment_confidence.go` helpers for scoring confidence to eliminate false positives before recording findings. `EvaluateDifferentialEvidence(trueBody, falseBody, baseBody, hasBaseline)` returns an `EvidenceTier` of `EvidenceConfirmed`, `EvidenceStrong`, or `EvidenceWeak`.
