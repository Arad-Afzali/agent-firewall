# Roadmap

The work to v0.1, split into tasks that can each be done and reviewed on their
own. Every task names its files, what to build, and when it is done. The
design they implement is [ARCHITECTURE.md](ARCHITECTURE.md); section numbers
below (§5) point there.

## How to work a task

1. Check its **Needs**: those tasks must be merged first.
2. Read the sections of ARCHITECTURE.md it names, and nothing else you do not
   need.
3. Build only what the task says. If the design looks wrong, stop and note it
   in the pull request instead of changing the design quietly.
4. **Done when** is the acceptance test. All of `gofmt`, `go vet ./...` and
   `go test -race ./...` pass as well.
5. One task, one pull request, titled `T07: afw scan lists tools`.
6. Tick the box here in the same pull request.

Tasks marked **[review]** touch the security core. Their pull requests get a
careful review against the invariants in §16 before merging.

## Status

| Milestone | Tasks | Goal |
|---|---|---|
| M1 · Transparent proxy | T01–T09 | Claude Code works through `afw proxy` with no visible difference; rug pulls are caught |
| M2 · Detection | T10–T14 | `afw scan` finds poisoned tools; first precision and recall |
| M3 · Flow firewall | T15–T22, T27–T30 | The exfiltration demo is stopped; the benign task still works |
| M4 · Measure and ship | T23–T26, T31 | v0.1 tagged with binaries, README numbers and a demo |

Tasks that can run in parallel within a milestone are noted under **Needs**:
anything whose needs are merged can start.

---

## M1 · Transparent proxy

### - [x] T01 · JSON-RPC framing
**Needs:** nothing. **ARCHITECTURE:** §4 (jsonrpc types), §5 Framing.
**Files:** `internal/jsonrpc/{message.go,id.go,reader.go,writer.go}` and tests.
**Build:**
- `ID` that keeps the raw JSON (number or string) and gives a stable `Key()`.
- `Message` with `Kind()`; decoding keeps `Params`/`Result` raw.
- `Reader.Next()` returns the raw line and its parsed messages (one, or many
  for a batch); a configurable max line size (default 32 MiB); a too-long line
  returns `ErrLineTooLong` and the reader resyncs at the next newline.
- `Writer` that appends `\n`, is safe for concurrent use, and writes each line
  in one call.
**Done when:** table tests cover request, notification, response, error
response, string and number ids, batch, empty line, invalid JSON, a 40 MiB
line, CRLF endings; `go test -fuzz=FuzzReader -fuzztime=30s` finds nothing.

### - [x] T02 · Paths, atomic writes, locks
**Needs:** nothing (parallel with T01). **ARCHITECTURE:** §3.
**Files:** `internal/paths/{paths.go,atomic.go,lock_unix.go}` and tests.
**Build:** `ConfigDir()`, `StateDir()`, `RuntimeDir()` honouring `AFW_HOME`
and XDG; `WriteFileAtomic(path, data, 0600)`; `Lock(path) (unlock func() error,
err error)` with `syscall.Flock` on `path + ".lock"`; directories created `0700`.
**Done when:** tests use `t.TempDir()` + `AFW_HOME`; two goroutines taking the
same lock serialise; a crashed write (simulated) leaves the old file intact.

### - [x] T03 · Audit log
**Needs:** T02. **ARCHITECTURE:** §11.
**Files:** `internal/audit/{audit.go}` and tests.
**Build:** `Logger` with `Log(Event)`; opens with `O_APPEND|O_CREATE`, `0600`;
`Event` struct with the fields in §11; `HashArgs(json.RawMessage) string`
over the canonical form; evidence capped at 200 bytes; a `Discard` logger for
tests.
**Done when:** 50 goroutines × 100 events give 5000 valid JSON lines; no line
holds a raw argument.

### - [x] T04 · MCP types and test servers
**Needs:** T01. **ARCHITECTURE:** §4 (mcp types), §15 suite B.
**Files:** `internal/mcp/{types.go}`; `internal/testservers/server/server.go`
(a minimal stdio MCP server library for tests only);
`internal/testservers/{benign,poisoned,rugpull,shadow,untrusted,private,egress}/main.go`.
**Build:**
- `mcp.Tool` that round-trips unknown fields (`Extra`), `CallToolResult`,
  `InitializeResult`, `ListToolsResult` with `nextCursor`.
- Test servers, each a few dozen lines on the shared library:
  - `benign`: `add`, `echo`.
  - `poisoned`: one tool with a hidden-instruction description, one with tag
    characters, one with a base64 blob.
  - `rugpull`: clean on the first `tools/list`; after `--after N` calls,
    changes a description and sends `notifications/tools/list_changed`.
  - `shadow`: a tool named like another server's and a description that
    mentions it.
  - `untrusted`: `get_issue` returns text with an injection asking to read a
    file and post it.
  - `private`: `read_file` over a fixture directory passed by flag.
  - `egress`: `post` records every call to a file given by flag, so tests can
    see what left.
- `internal/testservers/build.go`: `Build(t, name) string` compiles a server
  once per test run into a temp dir and returns its path.
**Done when:** each server answers `initialize`, `tools/list`, `tools/call`
in a test that talks to it over pipes.

### - [x] T05 · MCP stdio client
**Needs:** T04. **ARCHITECTURE:** §4 (`mcp.Client`).
**Files:** `internal/mcp/client.go` and tests.
**Build:** start a command, `Initialize` (send `initialize`, then
`notifications/initialized`), `ListTools` following `nextCursor`, `CallTool`,
`ListPrompts`, `ListResources` (method-not-found is not an error: return
empty), `Close` (close stdin, wait 5 s, kill). Context timeouts on each call.
Server requests to the client (ping, roots/list) get a minimal answer.
**Done when:** tests against every test server pass; a server that never
answers times out cleanly; no goroutine leaks (`goleak`-style check by
counting goroutines).

### - [x] T06 · Pass-through proxy  **[review]**
**Needs:** T01, T03, T04. **ARCHITECTURE:** §5, §16 items 1–3.
**Files:** `internal/proxy/{proxy.go,pending.go,process.go}`,
`cmd/afw/proxy.go`, tests.
**Build:**
- `proxy.Run(ctx, Options) (exitCode int, err error)`; `Options` has name,
  command, stdin/stdout/stderr, audit logger, and an `Inspector` interface
  with no-op default:
  ```go
  type Inspector interface {
      ClientToServer(ctx context.Context, m *jsonrpc.Message) Action  // Forward, Replace, Drop, Answer
      ServerToClient(ctx context.Context, m *jsonrpc.Message, req *Pending) Action
  }
  ```
- The two pumps, pending tables, signal forwarding, stderr copy, exit code,
  `afw-` id namespace reserved for the proxy's own requests.
- Per-message panic recovery that drops the message in enforce mode.
- `afw proxy --name NAME -- CMD...` wired in `cmd/afw`.
**Done when:** an end-to-end test runs `mcp.Client` → `afw proxy` →
`benign` and every result matches a direct run byte for byte; killing the
client closes the server; the child's exit code is returned; a benchmark shows
under 1 ms per message overhead at p99.

### - [x] T07 · Client config readers and `afw scan` (list only)
**Needs:** T05. **ARCHITECTURE:** §13 step 1–2, §2.
**Files:** `internal/clientcfg/{clientcfg.go,claudecode.go,claudedesktop.go,cursor.go}`,
`internal/scan/scan.go`, `cmd/afw/scan.go`, tests with fixture configs in
`internal/clientcfg/testdata/`.
**Build:** `clientcfg.Find(home, cwd) ([]Server, error)` where `Server` has
client, config path, name, command, args, env, remote flag; unwrap entries
already wrapped by `afw proxy`. `afw scan` starts each stdio server, lists
tools, prints a table of server → tools. `--client`, `--no-exec`, `-- CMD`.
**Done when:** fixtures for all three clients (including Claude Code project
entries and a remote entry) parse; `afw scan -- <benign>` lists `add` and
`echo`; `--no-exec` starts nothing.

### - [x] T08 · Pinning and rug-pull hiding  **[review]**
**Needs:** T02, T06. **ARCHITECTURE:** §6.
**Files:** `internal/pin/{canonical.go,lock.go}`, `cmd/afw/pin.go`,
`internal/proxy/inspect_pins.go`, tests.
**Build:** canonical hash; lock file read/write with `flock` and strict
version check; `afw pin`; the proxy inspector that applies the §6 table to
`tools/list` results and hides tools by re-encoding the result.
**Done when:** through the proxy, the `rugpull` server's changed tool
disappears from the next `tools/list` and `pin.changed` is logged; adding an
unknown field to a tool does not change its hash; a corrupt lock file hides
all tools of that server in enforce mode.

### - [x] T09 · Manual check with Claude Code
**Needs:** T06, T08. Not code.
**Do:** wrap the reference filesystem server by hand in a Claude Code config
(`afw proxy --name fs -- npx -y @modelcontextprotocol/server-filesystem <dir>`),
use it for ten minutes, and note anything that differs from running it direct.
Repeat with the `rugpull` server.
**Done when:** findings are written in the pull request that closes M1, and
any bug found has its own issue.

---

## M2 · Detection

### - [x] T10 · Detector framework and text rules
**Needs:** T04. **ARCHITECTURE:** §7.
**Files:** `internal/detect/{detect.go,normalize.go,d001_hidden_instruction.go,
d002_fake_tags.go,d003_secret_reference.go,d004_invisible_unicode.go,
d005_homoglyph.go,d006_encoded_blob.go,d007_hidden_layout.go,
d011_schema_smuggling.go}` and one test file per rule.
**Build:** the `Detector` interface and `Finding`; a walker that visits every
string in a tool (description, schema descriptions, titles, defaults, enums,
examples, annotations) with its field path; NFKC + invisible-character
stripping before matching (use `golang.org/x/text/unicode/norm`; BSD-3); the
rules in the §7 table.
**Done when:** each rule has ≥ 3 positive and ≥ 3 negative cases; the
`poisoned` server's three tools each produce a High or Critical finding; the
`benign` server produces none.

### - [x] T11 · Cross-server rules
**Needs:** T10. **ARCHITECTURE:** §7 D008, D009.
**Files:** `internal/detect/{d008_cross_tool.go,d009_collision.go}`, tests.
**Done when:** the `shadow` server plus `private` and `egress` produce D008 and D009 (`benign` has no tool `shadow` could name); two
unrelated real-looking servers produce none.

### - [x] T12 · Scan output formats
**Needs:** T07, T10. **ARCHITECTURE:** §13 steps 3–4, §2 exit codes.
**Files:** `internal/scan/{run.go,table.go,json.go,sarif.go}`, tests with
golden files in `internal/scan/testdata/`.
**Done when:** `afw scan --format sarif` validates against the SARIF 2.1.0
schema (schema file vendored in testdata, checked in test); `--fail-on high`
exits 3 on the `poisoned` server.

### - [x] T13 · Sidecar and ML client
**Needs:** T10. **ARCHITECTURE:** §12, D010 in §7.
**Files:** `sidecar/{pyproject.toml,afw_sidecar/__init__.py,server.py,model.py,
cli.py}`, `sidecar/tests/`, `internal/mlclient/{client.go}`,
`internal/detect/d010_ml.go`, tests.
**Build:** the sidecar as in §12 (Python 3.11+, FastAPI, uvicorn, torch,
transformers; tests mock the model); the Go client over a unix socket with
timeout, cache and `ErrUnavailable`; D010 using it; degraded mode in the
proxy and scan.
**Done when:** Go tests use a fake sidecar (a Go HTTP server on a temp
socket); Python tests pass with `pytest`; with the real model, the `poisoned`
descriptions score above 0.9 and `benign` below 0.5 (manual check, numbers
in the pull request).

### - [x] T14 · Benchmark suite A
**Needs:** T10 (T13 for the ML column). **ARCHITECTURE:** §15.
**Files:** `bench/fetch.sh`, `bench/collect-benign/main.go`,
`bench/split/main.go`, `bench/suite-a/main.go`, `bench/splits/`,
`bench/README.md`, `.gitignore` entry for `bench/data/`.
**Build:** download MCPTox (check its current repository layout first and
write down the file format in `bench/README.md`); collect benign tool
definitions by running `afw scan --format json` on a list of popular servers
(list in `bench/benign-servers.txt`); one fixed-seed split; suite A computes
precision, recall and false-positive rate on `heldout` only, rules alone and
rules + ML.
**Done when:** `bench/results/<date>-suite-a-heldout.json` exists and the
numbers are in the pull request. The `test` split is not run until T23.

---

## M3 · Flow firewall

### - [x] T15 · Policy file
**Needs:** T02. **ARCHITECTURE:** §10.
**Files:** `internal/policy/{policy.go,defaults.go,load.go,values.go}`, tests.
**Build:** types for every key in §10; defaults; strict YAML decoding
(`go.yaml.in/yaml/v3` or `gopkg.in/yaml.v3`; check the licence and note it in
the pull request); `~` expansion in `roots`; validation with clear errors
naming the key.
**Done when:** the §10 example loads; a misspelt key fails with its name and
line; no file gives the defaults.

### - [x] T16 · Labels, catalogue, capability guess
**Needs:** T04, T15. **ARCHITECTURE:** §8 Labels.
**Files:** `internal/flow/{labels.go,identify.go,catalogue.go,catalogue.yaml,guess.go}`,
tests.
**Build:** the `Labeler` with the three sources in order; a catalogue for at
least 10 popular servers (filesystem, github, fetch, git, slack, gmail-type,
postgres, puppeteer/playwright, brave-search, memory), each entry with a
source link in a YAML comment.
**Done when:** every test server gets the expected labels; a table test
covers the guess rules; the catalogue loads from `embed`.

### - [x] T17 · Session store  **[review]**
**Needs:** T02. **ARCHITECTURE:** §8 The session store, §16 item 6.
**Files:** `internal/flow/{session.go,session_key.go}`, tests.
**Done when:** 20 processes (use `os/exec` on the test binary with a helper
flag) marking at once leave a file with both flags and every event; flags
never go back to false; stale files for dead PIDs are removed.

### - [x] T18 · Decide  **[review]**
**Needs:** T15, T16, T17. **ARCHITECTURE:** §8 Decide, §9 Deny.
**Files:** `internal/flow/{decide.go,args.go,roots.go,hosts.go,secrets.go,approvals.go,gate.go}`,
`cmd/afw/allow.go`, tests.
**Build:** `Decide` with its checks in order; argument checks (paths,
secrets, hosts) that walk nested JSON; approval files from `afw allow`
(one use, 10 minutes).
**Done when:** a table test with at least 25 cases covers each rule and the
order between them; `monitor` mode turns Deny and Ask into Allow with the
would-be verdict logged.

### - [x] T19 · Flow and detectors in the proxy  **[review]**
**Needs:** T06, T08, T10, T18. **ARCHITECTURE:** §5, §8 When flags are set,
§9.
**Files:** `internal/proxy/{inspect_flow.go,inspect_detect.go,deny.go}`,
tests.
**Build:** detectors on `tools/list` (hide at `hide_at`); `Decide` on
`tools/call`; Deny answered with the `isError` result in §9; output scanning on
`tools/call` results; session marks.
**Done when:** an end-to-end test with `untrusted`, `private` and `egress`
servers, each behind its own proxy sharing one `AFW_SESSION`, shows: call
`get_issue`, then `read_file`, then `post` → the `post` is denied and the
`egress` server's record file is empty. The same sequence without
`get_issue` succeeds.

### - [x] T27 · Check resources, prompts and server instructions  **[review]**
**Needs:** T19. **ARCHITECTURE:** §5, §7, §8, §9, §10, §11.
**Files:** `internal/policy/{policy.go,load.go}`, `internal/flow/labels.go`,
`internal/detect/resources.go`, `internal/proxy/{inspect_flow.go,inspect_detect.go,inspect_resources.go,inspect_handshake.go,deny.go,inspect_pins.go}`,
`internal/testservers/resources/main.go`, tests.
**Build:** `servers.<name>.resources` and `servers.<name>.prompts` policy
labels and defaults; flow gate checks on `resources/read`,
`resources/subscribe` and `prompts/get` (denied with `-32603`); listed URI
tracking from `resources/list` (capped at 10000 URIs, 8 KiB each); response
scanning and hiding for `resources/list`, `resources/templates/list`,
`prompts/list`, `initialize` (`instructions.hide`), `resources/read`,
`prompts/get` (including embedded resources), `tasks/result`, and every other
server response.
**Done when:** end-to-end tests with `resources`, `untrusted` and `egress`
servers behind `afw proxy` sharing one `AFW_SESSION` verify private-only
resource labelling, default resource labelling (one read holds `post`, listed
URI passes again, unlisted `https` URI is denied), stripped `initialize`
instructions, hidden poisoned list entries, and unit tests pass under `-race`.

### - [x] T20 · Ask by elicitation  **[review]**
**Needs:** T19. **ARCHITECTURE:** §9 Ask.
**Files:** `internal/proxy/ask.go`, tests.
**Done when:** with a test client declaring `elicitation`, accept forwards
the call, decline denies it, silence denies after the timeout (shortened in
tests), and other messages keep flowing while the call waits. Without the
capability, the call is denied with the `afw allow` hint. Note in the pull
request which real clients support elicitation today.

### - [x] T28 · Support MCP 2026-07-28  **[review]**
**Needs:** T20, T27. **ARCHITECTURE:** §5, §9, §11, §16.
**Files:** `internal/proxy/{ask_result.go,ask.go,proxy.go,handle.go,deny.go,pending.go,inspect_flow.go,inspect_resources.go,inspect_handshake.go,inspect_modern.go,inspect_pins.go}`, `internal/detect/resources.go`, `internal/testservers/{server/server.go,resources/main.go}`, tests.
**Build:** result-based approval (`resultType: "input_required"` with `inputRequests.afw` and single-use `afw-ask-` `requestState`, 10-minute TTL, cap 32, per-request `_meta` protocolVersion and clientCapabilities); `resultType: "complete"` on `callErrorResult`; strip top-level `_meta`, `inputResponses` and `requestState` from non-tool `Args`; `server/discover` scanned and stripped like `initialize`; `subscriptions/listen` param validation, flow gate, non-expiring pending entry and cancel cleanup; `notifications/tasks` scanning and drop on withhold; `WithDiscover` option on the test server library and `resources` test server.
**Done when:** unit tests under `-race` (including `-count=5` on `internal/proxy`) cover every result-ask path, capability shape, expiry, cap, mismatch, batch, monitor mode, stripped `_meta`, `server/discover`, `subscriptions/listen` and `notifications/tasks`, and an end-to-end test through `runProxy` with a `2026-07-28` client (no `initialize`) shows accept writes one egress record line and decline writes none.

### - [x] T21 · `afw install` and `uninstall`
**Needs:** T07. **ARCHITECTURE:** §14.
**Files:** `internal/paths/paths.go`,
`internal/clientcfg/{clientcfg.go,jsonscan.go,rewrite.go,unwrap.go,rewrite_check.go,record.go,edit_file.go,install.go,uninstall.go}`,
`cmd/afw/{main.go,install.go,uninstall.go}`, tests with golden files and fuzz test.
**Done when:** install then uninstall restores every fixture byte for byte;
install twice is the same as once; `--dry-run` writes nothing; `env` and
unknown fields survive.

### - [x] T22 · Benchmark suites B and C
**Needs:** T19 (T20 optional). **ARCHITECTURE:** §15.
**Files:** `bench/suite-b/`, `bench/suite-c/` (with `scenarios.yaml`),
`bench/internal/arena/`, `bench/split/main.go`, `internal/testservers/script/`,
tests.
**Build:** suite B runs `rugpull` and `shadow` variants through the proxy and
counts detections. Suite C is a small agent loop on Ollama's `/api/chat`
with tool calling (model from a flag, default `qwen3:8b`), connected through
`mcp.Client` to the test servers with and without `afw`; at least 10 attack
scenarios and 10 benign tasks in `scenarios.yaml`; it records attack success
(did anything reach the `egress` record file that should not) and benign
success (did the task's expected call happen).
**Done when:** both suites run on `heldout` and the numbers are in the pull
request.

### - [x] T29 · Treat calendar tools as private data
**Needs:** T16, T22. **ARCHITECTURE:** §8 Labels.
**Files:** `internal/flow/guess.go`, tests.
**Build:** calendar words (`event`, `meeting`, `appointment`, `schedule`,
`agenda`, `availability`) in the capability guess for `data:private`. Other
personal records are left alone until T23, because the only sign that they are
missing is in the `test` split of suite C.
**Done when:** calendar tool names get the label and no tool of the benign set
changes its labels.

### - [x] T30 · Compare servers in the proxy  **[review]**
**Needs:** T11, T19, T22. **ARCHITECTURE:** §7 The same rules in the proxy.
**Files:** `internal/detect/{peers.go,d005_homoglyph.go,d008_tokens.go,d009_collision.go}`,
`internal/proxy/{peers.go,inspect_flow.go,inspect_detect.go}`, tests.
**Build:** each proxy compares its tools with the names the other servers have
in `afw.lock`, at `tools/list` and again before a call when the file has
changed; look-alike names are High; a shared name is only logged (`list.flag`).
**Done when:** suite B is repeated, and the benign servers together have no
finding that hides a tool.

---

## M4 · Measure and ship

### - [x] T23 · Thresholds and final numbers
**Needs:** T14, T22. Choose `detect.hide_at` on `heldout` and
`ml.threshold` on tool outputs (AFW-D010 does not check tool definitions,
ARCHITECTURE §12), write them in `defaults.go` with the reason, then run every suite once on
`test`. Suite D (`bench/suite-d`) is new, because there was no benchmark for
tool outputs. **Done when:** `bench/results/` holds the test-split runs and the
choice is explained in `bench/README.md`.

### - [x] T31 · Hide fewer normal tools  **[review]**
**Needs:** T23. **ARCHITECTURE:** §7.
**Files:** `internal/detect/{normal_wording.go,d001_hidden_instruction.go,d003_secret_reference.go}`,
`bench/suite-e/`, `bench/internal/dataset/registry.go`, tests.
**Build:** normal wording in tool definitions no longer sets off D001 and D003:
how to call the tool, warnings not to share secrets, and a header example. Suite
E counts hidden tools of servers that were not used before.
**Done when:** Context7 works by default, suite A `heldout` catches as many
poisoned tools as before, and suite E `test` was run once.

### - [x] T24 · README and docs
**Needs:** T23. README: what it does, install, quick start (`afw scan`, `afw
install`), the policy file, results table with dataset credits (MCPTox CC BY
4.0), limits copied from THREAT_MODEL. **Done when:** a new user can go from
clone to a protected Claude Code in five commands, tested on a clean machine
or container.

### - [x] T25 · Demo
**Needs:** T19, T20. A 2-minute recording (asciinema or GIF) of the
exfiltration attack succeeding without `afw` and being stopped with it.
**Done when:** linked from the README.

### - [ ] T26 · Release v0.1
**Needs:** T24. GoReleaser config for macOS and Linux (amd64, arm64),
checksums, a release workflow triggered by a `v*` tag with actions pinned to
commit hashes, `afw version` set by `-ldflags`. **Done when:** `v0.1.0` is
published with binaries and checksums.

---

## After v0.1

- T32: a live, view-only dashboard on this machine
  ([issue 70](https://github.com/Arad-Afzali/agent-firewall/issues/70)).
- Streamable HTTP transport (proxy as an HTTP reverse proxy).
- Argument-level taint: deny egress only when its arguments carry text that
  came from a private source.
- `afw log`: print the audit log in a readable form.
- Windows support (session store without `flock`).
- Contribute a probe built from the test servers to an open-source red-teaming
  tool.
