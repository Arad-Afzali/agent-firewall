# AGENTS.md

Guide for anyone working on this repository, people and coding agents alike.
Read it before changing code.

## What this is

`afw`, a firewall for AI agents that use MCP tools. It scans MCP servers,
pins their tool definitions, and runs as a stdio proxy between an MCP client
and each server, blocking poisoned tools, changed tools and data leaks.

| Read | For |
|---|---|
| [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) | The design: packages, types, message flow, invariants. The source of truth |
| [docs/ROADMAP.md](docs/ROADMAP.md) | Tasks to v0.1, each with files and a "done when" |
| [docs/THREAT_MODEL.md](docs/THREAT_MODEL.md) | What it defends against and what it does not |

Working on a roadmap task: read its entry, then only the ARCHITECTURE sections
it names.

## Commands

```sh
go build ./cmd/afw                       # build
go test -race ./...                      # all tests
go test -race ./internal/proxy/ -run TestName -v
gofmt -l .                               # must print nothing
go vet ./...
go test -fuzz=FuzzReader -fuzztime=30s ./internal/jsonrpc/
cd sidecar && pip install -e '.[dev]' && pytest   # Python sidecar
```

CI runs `gofmt`, `go vet` and `go test -race` on every push and pull request.
Go version: the one in `go.mod` (1.22). Do not use language features from
later versions (no range-over-func).

## Layout

```
cmd/afw/              CLI only: flags and wiring, one file per command
internal/jsonrpc/     framing and message type
internal/mcp/         MCP types and stdio client
internal/proxy/       the stdio proxy
internal/pin/         tool hashing and the lock file
internal/detect/      detectors, one file per rule (dNNN_name.go)
internal/mlclient/    client for the Python sidecar
internal/flow/        labels, session store, decisions
internal/policy/      afw.yaml
internal/audit/       audit log
internal/clientcfg/   client config reading and rewriting
internal/scan/        afw scan and its output formats
internal/paths/       XDG paths, atomic writes, locks
internal/testservers/ MCP servers for tests, benign and malicious
sidecar/              Python scoring service
bench/                benchmarks; datasets are downloaded, never committed
scripts/              used by the release build
docs/                 design documents
```

Imports go downward only, as drawn in ARCHITECTURE §4. `cmd/afw` holds no
logic.

## Code rules

- **Standard library first.** A new dependency needs a reason in the pull
  request and a licence compatible with Apache-2.0 (MIT, BSD, Apache-2.0,
  ISC). No GPL or AGPL.
- **The invariants in ARCHITECTURE §16 are hard rules.** In particular: never
  write to stdout outside the proxy pumps; fail closed in enforce mode; never
  log raw arguments or outputs.
- **Errors** are wrapped with context: `fmt.Errorf("pin: read lock: %w", err)`.
  No panics outside `main` and tests.
- **Concurrency:** every goroutine has an owner that waits for it; pass
  `context.Context` first; no global mutable state.
- **Tests** are table-driven and use `t.TempDir()` and `AFW_HOME`, never the
  real home directory. Tests never use the network. Malicious behaviour is
  tested with `internal/testservers`, not with real third-party servers.
- **Comments** explain why, not what. Exported names get a doc comment.
- Keep functions short enough to read on one screen; split files past ~400
  lines.
- Detector rules: one file and one test file per rule, ≥ 3 positive and ≥ 3
  negative cases, IDs `AFW-DNNN` never reused.

## Changing the design

ARCHITECTURE.md is updated in the same pull request as any code that departs
from it. If a task cannot be done as designed, say so in the pull request;
do not quietly change interfaces other packages depend on.

## Commits and pull requests

- One roadmap task per pull request, titled `T07: afw scan lists tools`; tick
  its box in ROADMAP.md.
- Commit messages: imperative subject under 72 characters, a body that says
  why. No trailers (`Co-Authored-By`, `Signed-off-by`, generated-by lines).
- Nothing personal in commits, code, fixtures or test data: no real names
  other than the author's, no emails, addresses, tokens or home paths. Fixture
  paths use `/home/user/...`.
- Never commit datasets, model weights, `bench/data/` or files over 1 MB.

## Releases

1. Tag a commit of `main` whose CI passed: `git tag v0.1.0 && git push origin v0.1.0`.
2. The workflow `release` runs the tests, builds the archives with GoReleaser
   (`.goreleaser.yaml`) and creates a draft release.
3. Download the files of the draft and try them, write the notes, then publish it.
   A published version is never changed; a fix gets a new number.

To build the archives without a tag: `goreleaser release --snapshot --clean`.

## Security

This is a security tool, so its own bugs matter more. Report vulnerabilities
as described in [SECURITY.md](SECURITY.md), never in a public issue.
