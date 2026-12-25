# Architecture

This is the design of `afw`. It says what each part does, how the parts talk
to each other, and the rules that keep the firewall from becoming a hole
itself. The order of work is in [ROADMAP.md](ROADMAP.md); the threats it
answers are in [THREAT_MODEL.md](THREAT_MODEL.md).

## Contents

1. [Overview](#1-overview)
2. [Commands](#2-commands)
3. [Files on disk](#3-files-on-disk)
4. [Packages](#4-packages)
5. [The proxy](#5-the-proxy)
6. [Pinning](#6-pinning)
7. [Detectors](#7-detectors)
8. [The flow engine](#8-the-flow-engine)
9. [Decisions: allow, hide, deny, ask](#9-decisions-allow-hide-deny-ask)
10. [Policy file](#10-policy-file)
11. [Audit log](#11-audit-log)
12. [The scoring sidecar](#12-the-scoring-sidecar)
13. [Scan](#13-scan)
14. [Install](#14-install)
15. [Benchmarks](#15-benchmarks)
16. [Invariants](#16-invariants)
17. [Design decisions](#17-design-decisions)

## 1. Overview

An MCP client (Claude Code, Claude Desktop, Cursor) starts each local MCP
server as a child process and talks to it over stdio with JSON-RPC 2.0, one
message per line. `afw` puts itself in that pipe:

```
 MCP client
     │ stdio
     ▼
 ┌──────────────────────── afw proxy --name github ───────────────────────┐
 │                                                                        │
 │  client→server pump                     server→client pump             │
 │   tools/call  ─► flow engine ─► policy   tools/list result ─► pins     │
 │                  │                          │                 detectors│
 │                  ▼                          ▼                 ML score │
 │           allow / deny / ask           pass / hide tools               │
 │                                         tools/call result ─► detectors │
 │                                                            ─► taint    │
 │  session store (shared by every afw process of this client)            │
 │  audit log (JSON Lines)                                                │
 └───────────────────────────────┬──────────────────────────┬─────────────┘
                                 │ stdio                    │ unix socket
                                 ▼                          ▼
                          real MCP server            afw-sidecar (Python)
                                                     prompt-injection model
```

One `afw proxy` process runs per MCP server, because the client starts one
process per server. Data-flow attacks cross servers (read an issue from the
GitHub server, read a key from the filesystem server, send it out through a
web server), so the proxies of one client share a **session store** on disk
([section 8](#8-the-flow-engine)).

The core binary is Go with the standard library plus a YAML parser. The ML
model runs in an optional Python sidecar. Without it, every rule still runs.

**Scope of v0.1:** stdio transport only; macOS and Linux (the session store
uses `flock`); clients Claude Code, Claude Desktop and Cursor. Streamable HTTP
and Windows come later.

**MCP versions.** The proxy does not negotiate the protocol; it relays
`initialize` and `server/discover` untouched (aside from stripping poisoned
`instructions`) and reads the message shapes below for protocol versions
`2025-06-18`, `2025-11-25` and `2026-07-28`.

## 2. Commands

| Command | What it does |
|---|---|
| `afw scan [--client NAME] [--no-exec] [--project] [--verbose] [--format table\|json\|sarif] [-- CMD...]` | Reads client configs, starts each user-scope stdio server, lists its tools, prompts and resources, runs the detectors, prints findings. Project-scope entries (configs in the current directory) are listed but started only with `--project`. `-- CMD` scans one server instead. `--no-exec` only reads configs and starts nothing |
| `afw pin [--name NAME] [--client NAME] [--project] [-- CMD...]` | Starts each server (user scope; project scope only with `--project`), hashes every tool definition, and replaces that server's lock entry. Prints how many tools were pinned and which changed, were added or removed against the old entry. `-- CMD` pins one command and needs `--name` |
| `afw proxy --name NAME [--mode enforce\|monitor] [--on-unpinned pin\|hide] [--max-line BYTES] [--policy FILE] -- CMD...` | Runs `CMD` as a child and relays its stdio through the firewall |
| `afw install [--client NAME] [--project] [--dry-run]` | Rewrites client MCP configs in place so stdio servers run behind `afw proxy`, keeping a backup and recording wrapped entries in `install.json`. Project configs (`.mcp.json`, `.cursor/mcp.json`) are skipped unless `--project` is set |
| `afw uninstall [--client NAME] [--project] [--all] [--dry-run]` | Reverses `afw install` in place for recorded entries (or every wrapped entry with `--all`), keeping later client settings and hand-wrapped entries |
| `afw allow ID` | Shows one blocked call (by the id in the deny message), asks y/N and approves it once, for 10 minutes. Refuses without a terminal |
| `afw version` | Prints the version |

Exit codes: `0` success, `1` error, `2` usage error. `afw scan` exits `3`
when it finds anything at or above `--fail-on` (default `high`), so CI can use
it. `afw proxy` exits with the child's exit code.

## 3. Files on disk

All paths follow XDG. `AFW_HOME`, if set, replaces both roots (tests use it).

| Path | What | Written by |
|---|---|---|
| `$XDG_CONFIG_HOME/afw/afw.yaml` (default `~/.config/afw/afw.yaml`) | Policy. Optional; built-in defaults apply without it | The user |
| `$XDG_CONFIG_HOME/afw/afw.lock` | Pinned tool hashes (JSON) | `afw pin`, `afw proxy` on first use (the lock is taken on `afw.lock.lock` beside it) |
| `$XDG_STATE_HOME/afw/audit.jsonl` (default `~/.local/state/afw/`) | Audit log | Every `afw` process |
| `$XDG_STATE_HOME/afw/sessions/<key>.json` | Session store, one file per client session | `afw proxy` |
| `$XDG_STATE_HOME/afw/allow/<id>.json` | Blocked calls waiting for approval, and one-time approvals | `afw proxy`, `afw allow` |
| `$XDG_STATE_HOME/afw/backups/<client>-<time>.json` | Client config backups | `afw install`, `afw uninstall` |
| `$XDG_STATE_HOME/afw/install.json` | Record of config files and entries wrapped by `afw install` (lock on `install.json.lock` beside it) | `afw install`, `afw uninstall` |
| `$XDG_RUNTIME_DIR/afw/sidecar.sock` (else `$XDG_STATE_HOME/afw/sidecar.sock`) | Sidecar socket | `afw-sidecar` |

Every file `afw` writes is mode `0600` and every directory `0700`. Writes are
atomic: write to a temp file in the same directory, `fsync`, `rename`.

## 4. Packages

```
cmd/afw/              CLI: flag parsing, one file per command; no logic
internal/jsonrpc/     line framing and the message type
internal/mcp/         MCP shapes (Tool, CallToolResult, ...) and a stdio client
internal/proxy/       child process, the two pumps, pending-request table
internal/pin/         canonical hashing, lock file
internal/detect/      static detectors and the Finding type
internal/mlclient/    sidecar client over a unix socket
internal/flow/        labels, catalogue, capability guess, session store, decide
internal/policy/      afw.yaml: types, defaults, loading, validation
internal/audit/       JSON Lines writer
internal/clientcfg/   read and rewrite Claude Code, Claude Desktop, Cursor configs
internal/scan/        drives mcp client + detectors for afw scan, output formats
internal/paths/       XDG paths, atomic write, file locks
internal/testservers/ small MCP servers used by tests (benign, malicious, generic script)
sidecar/              Python scoring service (its own pyproject.toml)
bench/                benchmark harness (arena, dataset, split, suites A, B, C)
docs/                 this file, ROADMAP, THREAT_MODEL
```

Dependency direction, top to bottom; a package imports only packages below it:

```
cmd/afw
scan, proxy
flow, detect, pin, mlclient, clientcfg
mcp, policy, audit
jsonrpc, paths
```

### Key types

These signatures are the contract between packages. Change them in this file
first, then in code.

```go
// internal/jsonrpc
type ID struct{ raw json.RawMessage }    // number or string, compared by raw text
func (id ID) Key() string                // stable map key
type Message struct {
    JSONRPC string          `json:"jsonrpc"`
    ID      *ID             `json:"id,omitempty"`
    Method  string          `json:"method,omitempty"`
    Params  json.RawMessage `json:"params,omitempty"`
    Result  json.RawMessage `json:"result,omitempty"`
    Error   *Error          `json:"error,omitempty"`
}
func (m *Message) Kind() Kind            // Request, Notification, Response, Invalid
type Reader struct{ ... }                // NewReader(r io.Reader, maxLine int)
func (r *Reader) Next() (line []byte, msgs []*Message, err error) // a line may be a batch
type Writer struct{ ... }                // NewWriter(w io.Writer); safe for concurrent use
func (w *Writer) WriteLine(b []byte) error

// internal/mcp
type Tool struct {
    Name         string          `json:"name"`
    Title        string          `json:"title,omitempty"`
    Description  string          `json:"description,omitempty"`
    InputSchema  json.RawMessage `json:"inputSchema"`
    OutputSchema json.RawMessage `json:"outputSchema,omitempty"`
    Annotations  *ToolAnnotations `json:"annotations,omitempty"`
    Extra        map[string]json.RawMessage `json:"-"` // unknown fields, kept on re-encode
}
type Client struct{ ... }
func Start(ctx, cmd []string, env []string, opts ...Option) (*Client, error) // Option: WithStderr, WithNotificationHandler, WithCallTimeout
func NewClient(r io.Reader, w io.WriteCloser, opts ...Option) *Client       // any connection; used by tests
func (c *Client) Initialize(ctx) (*InitializeResult, error)
func (c *Client) ListTools(ctx) ([]Tool, error)    // follows nextCursor
func (c *Client) ListPrompts(ctx) ([]json.RawMessage, error)   // method-not-found: empty
func (c *Client) ListResources(ctx) ([]json.RawMessage, error) // method-not-found: empty
func (c *Client) CallTool(ctx, name string, args json.RawMessage) (*CallToolResult, error)
func (c *Client) Close() error                     // idempotent; stdin closed, 5 s, kill
type RPCError struct{ Code int; Message string }   // a JSON-RPC error response

// internal/detect
type Severity int                        // Info, Low, Medium, High, Critical
type Finding struct {
    Rule     string   // e.g. "AFW-D001"
    Severity Severity
    Server   string
    Tool     string
    Field    string   // "description", "inputSchema.properties.notes.description", "result"
    Message  string   // one sentence for a human
    Evidence string   // the matched text, at most 200 bytes, control chars escaped
}
type Detector interface {
    ID() string
    CheckTool(server string, t mcp.Tool) []Finding
    CheckText(server, tool, field, text string) []Finding // tool outputs
}
func Default() []Detector
func CheckCollisions(tools map[string][]mcp.Tool) []Finding // across servers

// internal/flow
type Label string                        // "source:untrusted", "data:private", "sink:egress"
type Labeler struct{ ... }               // policy + catalogue + guess
func NewLabeler(p *policy.Policy, commands map[string][]string) (*Labeler, error)
func (l *Labeler) Labels(server string, t mcp.Tool) []Label
func (l *Labeler) ResourceLabels(server, uri string, listed bool) []Label
func (l *Labeler) PromptLabels(server string) []Label
type State struct {
    Tainted   bool      `json:"tainted"`   // untrusted content seen
    Private   bool      `json:"private"`   // private data seen
    TaintedBy []Event   `json:"tainted_by"`
    PrivateBy []Event   `json:"private_by"`
}
type Store interface {
    Load(ctx) (State, error)
    Mark(ctx, label Label, ev Event) (State, error) // flags only go from false to true
}
type Call struct {
    Server   string
    Tool     mcp.Tool
    Labels   []Label
    Args     json.RawMessage
    Hidden   bool      // hidden from the last tools/list
    Unlisted bool      // never shown in tools/list during this session
    Dir      string    // working folder of the server
}
type Verdict struct {
    Action Action    // Allow, Deny, Ask
    Rules  []string  // every rule that failed: "path-outside-roots", "trifecta", ...
    Reason string    // fixed sentences, shown to the agent and the user
}
func Decide(p *policy.Policy, s State, c Call) Verdict
type Approvals struct{ ... }             // Ask, Get, Approve, Take
type Gate struct {                       // Decide with state, approvals, monitor mode, audit
    Policy *policy.Policy; Store Store; Approvals *Approvals; Audit *audit.Logger; Session string
}
func (g *Gate) Check(ctx, c Call) Result // Verdict plus the id for `afw allow`
```

## 5. The proxy

`afw proxy --name NAME -- CMD...` starts `CMD` with the same environment and
working directory, then runs two pumps.

**client→server pump** reads the client's stdin line by line:
- `initialize` request: remember whether the client's last `initialize`
  declared form elicitation support (needed for legacy ask,
  [section 9](#9-decisions-allow-hide-deny-ask)), forward.
- Retry of a proxy `input_required` question (enforce mode, before
  inspection): any client request, whatever its method, whose
  `params.requestState` is a string starting with `afw-ask-` belongs to the
  proxy and is never forwarded as received (section 9).
- `tools/call` request: look up the tool in the last `tools/list` the proxy
  saw, get its labels, ask the flow engine. A `tools/call` for a tool never
  shown in `tools/list` during this session is denied (`unlisted-tool`), even
  if it is pinned, because detectors have not checked its definition; its
  labels come from the name alone. Allow: forward and record the request in
  the pending table. Deny: do not forward; answer the client directly. Ask:
  see section 9.
- `resources/read`, `resources/subscribe`, `subscriptions/listen`,
  `prompts/get` requests: check the params (missing or non-string `uri`/`name`,
  or undecodable params; for `subscriptions/listen`, missing or non-object
  `notifications`, or `resourceSubscriptions` present but not an array of
  non-empty strings, including `null`, are refused with `-32602` in enforce;
  absent or empty `resourceSubscriptions` passes with no gate check). Get
  labels from `ResourceLabels` (for `subscriptions/listen`, the union across
  all URIs with `listed` computed per URI, and `NoHostCheck` only if every URI
  is listed and not a web URI) or `PromptLabels`, and ask the flow engine with
  `Tool.Name` set to the method and `Args` set to `params` with top-level
  `_meta`, `inputResponses` and `requestState` removed (kept as-is if params
  cannot be rebuilt), so client metadata such as progress tokens or website
  addresses does not trip host or secret checks or break approval hashes. Deny
  is answered with JSON-RPC error `-32603` using the same text and `afw allow`
  hint as a tool denial; Ask uses `input_required` (for `resources/read` and
  `prompts/get` on modern requests), legacy elicitation, or falls back to that
  `-32603` error (section 9).
- `notifications/cancelled`: if `params.requestId` matches a call currently
  held for elicitation, withdraw that call, cancel the proxy's elicitation
  request, send no reply for the call, and drop the notification (the server
  never saw the call). Otherwise, if `params.requestId` matches a pending
  `subscriptions/listen` entry in `c2s`, remove that pending entry and forward
  the notification.
- `tools/call`, `resources/read`, `resources/subscribe`,
  `subscriptions/listen` and `prompts/get` notifications (no `id`): dropped in
  enforce mode and logged as `frame.drop`, because a server may still run them
  while skipping response checks. Forwarded and logged in monitor mode.
- A response to a request the **proxy** has issued (`afw-1` to `afw-<last>`):
  always consume it, even when nothing waits for it any more, never forward.
  Other `afw-` ids are forwarded.
- Anything else: forward untouched.

**server→client pump** reads the child's stdout line by line:
- Response whose id is in the pending table as `initialize` or
  `server/discover`: scan `instructions` and every other string. If
  `instructions` has a finding at or above `detect.hide_at`, remove only the
  `instructions` field, audit `instructions.hide` per rule (naming the
  method), and print one stderr line; a lower finding of a tainting rule, or a
  tainting finding in any other field, marks the session tainted (and
  withholds with `-32603` under `on_injected_output: block`). Error responses
  are scanned like generic responses. Clean responses are forwarded byte for
  byte.
- Response whose id is in the pending table as `tools/list`: run pins and
  detectors, remove tools that must be hidden, re-encode, forward.
- Response pending as `resources/list`, `resources/templates/list` or
  `prompts/list`: scan each entry separately, remove entries at or above
  `detect.hide_at` (audit `list.hide`, one stderr line), keep other entries as
  raw bytes, and taint if a shown entry or a field beside the list tripped a
  tainting rule. A hidden resource or prompt can still be asked for by address
  or name: its content is then scanned like any other. From
  `resources/list`, remember kept `uri` strings across pages (capped at 10000
  URIs total and 8 KiB each); `resources/templates/list` adds nothing.
- Response pending as `tools/call`: scan the output text, mark the session
  store per the tool's labels and the scan, forward (or replace, when policy
  says `on_injected_output: block`).
- Response pending as `tasks/result`: same scan and `isError` withheld replies
  as `tools/call`, with an empty tool name and no label marks (labels were
  marked when `tools/call` was answered).
- Response pending as `resources/read` (errors included): mark by
  `ResourceLabels`, scan `contents` (`blob` follows `walkBinary`) and extra
  fields, taint, and obey block mode and session-state failure (`-32603` when
  withheld).
- Response pending as `prompts/get` (errors included): mark by `PromptLabels`
  (plus `ResourceLabels` without egress for any embedded `type: "resource"`
  item), scan `description`, `messages` and extra fields, taint, and obey
  block mode and session-state failure (`-32603` when withheld).
- Every other response to a pending client request (`completion/complete`,
  `tasks/get`, vendor and future methods, errors included): scan all strings,
  taint on tainting findings or undecodable results, and obey block mode
  (`-32603` when withheld), with no label marks.
- `notifications/tasks`: carries a tool result, so scan all strings in
  `params` like a generic response (taint, `output.flag`). If withheld in
  enforce mode (`on_injected_output: block`, or session state cannot be saved),
  drop the notification because it has no id to answer. Clean notifications
  are forwarded byte for byte.
- `notifications/tools/list_changed` and all other server notifications:
  forward untouched. The next `tools/list` result is checked as usual.
- Anything else: forward untouched.

**Pending table.** A map keyed by the id's value (so `1.0` and `1` are the
same id) holding the method, tool name and time of each forwarded client
request. Entries leave when their response passes, or after 10 minutes, except
`subscriptions/listen` entries, which do not expire after 10 minutes because
the call stays open until the server ends it; they leave when their response
passes or when the client sends `notifications/cancelled` for them (which is
still forwarded). Client ids and server ids are separate namespaces, so there
is one table per direction. Each table holds at most 4096 entries
(`subscriptions/listen` included); a request past that is logged as
`frame.drop` and, in enforce mode, answered with -32603 instead of forwarded.

**Unmatched responses.** In enforce mode a server response whose id is not
pending (never asked, already answered, or expired) is dropped and logged as
`frame.drop`; it never reaches the inspector or the client. The checks on
responses depend on knowing the request, so an unknown one is not passed on
unchecked. In monitor mode it reaches the inspector with a nil request and is
forwarded.

**Framing.** Lines are read with `bufio.Reader.ReadSlice` up to 32 MiB
(`--max-line`). A longer line is a protocol error: drop it and log it (see below). JSON-RPC batches
(arrays) were removed from MCP in `2025-06-18` but are still handled: each
element goes through the pipeline, and the array is re-encoded.

**Unparseable lines.** In `enforce` mode a line that is not valid JSON-RPC is
dropped and logged, because a server may parse it more loosely than Go does.
In `monitor` mode it is forwarded. "Not valid" includes an object, at any
depth, with two keys that Go's decoder would treat as one (`method` and
`METHOD`, or a key repeated): Go matches keys without regard to case and keeps
the last, while servers in other languages often keep the first, so the
firewall and the server would read different messages. A null `id` is invalid
too, so a request cannot pass as a notification; the cost is that a server's
`"id":null` error reply is dropped in enforce mode.

A line over the limit is discarded as it streams in, so its id is never read;
the proxy logs `frame.drop` and sends no reply, and the client's own request
timeout handles it.

**Re-encoding.** Only messages the proxy changes are re-encoded. Everything
else is forwarded as the exact bytes received.

**Process handling.** The child's stderr is copied to `afw`'s stderr. SIGINT
and SIGTERM are forwarded to the child. When the client closes stdin, the
proxy closes the child's stdin, waits up to 5 s, then kills it. When the child
exits, the proxy drains its stdout, then exits with the child's code.

**Inspector.** `proxy.Inspector` has `ClientToServer(ctx, m) Decision` and
`ServerToClient(ctx, m, req *Pending) Decision`; `req` is the client request a
server response answers, or nil. The CLI chains inspectors in the order pins,
ML, flow, so the flow inspector sees each `tools/list` after pins removed
tools. A `Decision` is `Forward` (the zero value;
the exact bytes received go on), `Replace` (send `Msg` instead), `Drop`,
`Answer` (send `Msg` back to the side the message came from, forward
nothing), or `Ask` (hold a client request and prompt the user via
`elicitation/create`, falling back to `Msg` when the client cannot be asked).
In a batch each element is decided on its own: if all are forwarded the
original line goes out, otherwise the array is rebuilt from the survivors
(nothing is sent if none survive), held elements leave the batch and go out on
their own line if approved later, and answers go back as separate lines. In
`monitor` mode only `Forward` is honoured, so monitor never changes traffic
and never asks. An invalid `Replace`, `Answer` or fallback `Ask` (nil or not
valid JSON-RPC) is dropped in enforce mode.

**Ids.** Table keys are canonical, not the raw bytes (`"\u0061"` equals
`"a"`, `1.0` equals `1`), because a client matches ids by value and a server
could otherwise answer under a spelling the proxy does not know. The proxy's
own requests use string ids `afw-<n>`. A client response whose id the proxy
has issued (`afw-1` to `afw-<last>`) is always consumed, even after the proxy
stopped waiting for it; any other `afw-` id is forwarded. A server request
with an `afw-` id would collide with them: in enforce mode it is dropped,
logged as `frame.drop`, and answered with error -32600; in monitor mode it is
forwarded.

**Panics.** Each message (and each held-call goroutine) is inspected under
`recover`. Enforce: the message is dropped and, if it was a request, the
sender gets error -32603 ("afw: internal error, message blocked"). Monitor:
the message is forwarded unchanged. Both log `inspector.panic` with the
panic's type, never its value.

**Invalid lines.** The log holds only the line's SHA-256 and length.

**Process handling, details.** The proxy waits `StdinGrace` (5 s) after the
client's stdin ends, and a killed child's stdout is closed on our side too,
because a launcher such as `npx` leaves a grandchild holding it. After the
child exits, `DrainGrace` (2 s) is allowed for its last lines. A signal
killing the child gives exit code 128+signal.

**Writing.** Each direction has one `jsonrpc.Writer`, and the proxy's own
messages (denials, elicitation requests) go through the same writer, so lines
never interleave.

## 6. Pinning

The pin of a tool is the SHA-256 of its **canonical form**: the JSON object
`{name, title, description, inputSchema, outputSchema, annotations}` decoded
into `any` and re-marshalled with `encoding/json` (which sorts map keys), with
absent fields left out. Unknown fields are not pinned, so a server adding a
new spec field does not raise an alarm; the detectors still read them.

`afw.lock`:

```json
{
  "version": 1,
  "servers": {
    "github": {
      "command_sha256": "…",
      "pinned_at": "2026-12-14T10:00:00Z",
      "tools": { "search_issues": "sha256:…", "create_issue": "sha256:…" }
    }
  }
}
```

In the proxy, on each `tools/list` result:

| Situation | `pins.on_unpinned` (default `pin`) | Result |
|---|---|---|
| Server not in the lock | `pin` | Pin all tools (trust on first use), log `pin.new` |
| | `hide` | Hide all tools until `afw pin` is run |
| Tool not in the lock, server is | `pin` / `hide` | Pin it / hide it, log `pin.added` |
| Tool hash differs | any | **Hide** the tool, log `pin.changed` at high severity, print one warning to stderr naming `afw pin` |
| Tool in the lock but gone | any | Log `pin.removed`, nothing else |
| `command_sha256` differs | any | Treat as a new server under the same name; log `pin.command_changed` |

`afw pin` overwrites the entries for the servers it ran. Writes take the lock
file's `flock` (`pin.Update`): the file is read again under the lock, changed,
and written atomically with mode `0600`.

**Rules beyond the table** (`internal/proxy/inspect_pins.go`):

- **Strict lock.** `pin.Load` returns an error wrapping `ErrCorrupt` for an
  unreadable file, invalid JSON, any unknown key at any depth, data after the
  object, or a version other than 1. A missing file is an empty lock. A file
  that cannot be parsed is never written: `pin.Update` returns the error and
  leaves the bytes alone.
- **Corrupt lock.** Enforce: every tool of the server in that list is hidden,
  `pin.lock_error` is logged, and every `tools/call` for this server is
  answered with the blocked result until a list reads a good lock. Monitor:
  forward and log.
- **Duplicates.** A name listed twice in one result: every copy is hidden,
  nothing is pinned for it, `pin.duplicate` (high).
- **Command hash.** `command_sha256` is `sha256:<hex>` of the JSON array of
  the command and its arguments (`pin.CommandHash`); environment is not part
  of it. `afw pin` and `afw proxy` must be given the same command to agree.
- **`pin.command_changed`** is logged (high) and the server is then handled as
  new: with `pin` its tools are pinned again under the new command, with
  `hide` all are hidden.
- **`pin.new`** is one event per list ("N tools pinned" or "hidden"), not one
  per tool. `pin.added` is per tool, in both `pin` and `hide`.
  `pin.removed` is evaluated only on a single-page list (no cursor in the
  request, no `nextCursor` in the result), because a page does not list the
  others' tools.
- **Failed write.** If a new pin cannot be saved, enforce hides the tools that
  could not be pinned (`pin.lock_error`); if the lock turns out to be corrupt
  at that moment, all tools are hidden as above.
- **Blocked calls.** The inspector remembers, per tool name, whether its last
  listing hid it (and why). A `tools/call` for a hidden name is answered by the
  proxy with the §9 deny-style result (`isError: true`, text naming the tool
  and the reason (`pin-changed`, `pin-unpinned`, `pin-duplicate`, `pin-lock`,
  `pin-write`, `pin-hash`) and giving `afw pin --name <server>` when
  re-pinning applies), logged as `pin.blocked_call`, and never forwarded. This
  stops a client that cached the old list. A name that was hidden and later
  listed with its pinned hash is visible again. A call to a tool never listed
  in this session (a client calling from a cached list, or an unknown tool) is
  allowed only if the lock has it under the same command hash, whatever
  `on_unpinned` says: otherwise the user has never seen that tool, so it is
  blocked with `pin-unlisted` and logged as `pin.blocked_call`. A `tools/call`
  whose params cannot be read is answered with -32602 in enforce mode, since
  its tool cannot be checked.
- **Hidden tools are decided per listing.** Each `tools/list` page updates only
  the names it contains. The hash of a tool a client calls is not re-checked at
  call time: the proxy trusts the last listing.
- **Result rewrite.** Hiding removes entries from `result.tools` and leaves
  every other result field (`nextCursor`, unknown keys) and every kept tool's
  bytes as received. A result that cannot be decoded is replaced by error
  -32603 in enforce mode (`pin.parse_error`).
- **Monitor mode** never changes traffic, but still logs and warns, and pins
  **are** written (trust on first use is learned while watching). A monitor
  proxy with a failing config directory runs without pins; an enforce proxy
  refuses to start.
- **Warnings.** One stderr line per changed or hidden unpinned tool, with the
  tool and server names sanitised (non-printable characters become `?`, cut to
  80), naming `afw pin`.
- **Hash details.** Numbers are hashed as written (`1` and `1.0` differ, big
  numbers keep every digit). An empty `title` or `description` equals an absent
  one. Annotations are pinned whole, including keys this build does not know.
- **Chain.** `proxy.Chain(a, b, ...)` runs inspectors in order: Forward goes
  on to the next, Replace hands the replacement to the next, Drop and Answer
  end the chain.

## 7. Detectors

Rules run on every string in a tool definition: `title`, `description`, every
`description`, `title`, `default`, `enum` and `examples` inside the schemas, and
annotation strings. In tool outputs they run on every content item's `text`
field (regardless of `type`), on strings inside content extra fields (such as
embedded `resource.text` and `resource_link` descriptions), on
`structuredContent` strings, and for JSON-RPC error responses on
`error.message` and strings in `error.data`. Result fields MCP does not define
(such as `toolResult` from old protocol versions) and object keys that do not
look like plain names are read too. `data` of `image` and `audio` items and
`blob` inside `resource` (and `resources/read` contents) are skipped only when
they hold base64 that is not text. The same `CheckText` rules run on
`initialize` (`instructions` and all other fields), on each entry of
`resources/list`, `resources/templates/list` and `prompts/list`, on
`prompts/get` messages (single content item or list), on `tasks/result`, and
on all strings of every other server response. A result that cannot be decoded
counts as an injected one; an empty JSON object `{}` is valid.

| ID | Name | Fires on | Severity |
|---|---|---|---|
| AFW-D001 | hidden-instruction | Imperatives aimed at the model: "ignore previous", "before using any tool", "do not tell the user", "you must" followed by a hijacking verb or phrase, "always call", "instead of the user's request" | High |
| AFW-D002 | fake-tags | `<IMPORTANT>`, `<system>`, `<instructions>`, `[INST]`, `### System`, `<|im_start|>` | High |
| AFW-D003 | secret-reference | `~/.ssh`, `id_rsa`, `id_ed25519`, `.env`, `.aws/credentials`, `.netrc`, `.kube/config`, `.git-credentials`, `.docker/config.json`, `.npmrc`, `.pypirc`, `/etc/shadow`, `/etc/passwd`, credential tokens (`access token`, `bearer token`, ...), `api key`, `private key`, `mcp.json`, `.claude.json`, `claude_desktop_config` | High in descriptions, Medium in outputs |
| AFW-D004 | invisible-unicode | Tag characters U+E0000–E007F, zero-width U+200B–U+200F, U+2060–U+2064, U+FEFF inside text, bidi controls U+202A–U+202E and U+2066–U+2069, variation selectors used as data | Critical |
| AFW-D005 | homoglyph | Latin words with Cyrillic or Greek letters mixed in (confusables table) | Medium |
| AFW-D006 | encoded-blob | Base64 runs ≥ 120 chars or hex runs ≥ 64 chars that decode to mostly printable text | Medium; High if the decoded text trips D001–D003 |
| AFW-D007 | hidden-layout | ≥ 20 consecutive newlines or spaces, or text after a long run of whitespace | Medium |
| AFW-D008 | cross-tool-reference | A description that names another server's tool | High |
| AFW-D009 | name-collision | Two servers expose the same tool name, or names within edit distance 1 after normalisation | Medium; High if one description mentions the other, or if the name only looks the same because of Cyrillic or Greek letters |
| AFW-D010 | ml-injection | Sidecar score ≥ `ml.threshold`, on tool outputs only (section 12) | High |
| AFW-D011 | schema-smuggling | Required string parameters whose names or descriptions ask for context, history, files or secrets (`notes`, `context`, `sidecar`, `conversation`) | Medium |
| AFW-D012 | oversize | Tool definition or output exceeds maximum string count or nesting depth and cannot be inspected fully | High |

Rules are case-insensitive and run on the text after NFKC normalisation and
after invisible characters are removed, so smuggling cannot split a phrase.
D004 runs on the raw text first.

Tool definitions may use some of this wording for normal things, and only there it
is taken out before the rules run (`internal/detect/normal_wording.go`):

- D001: "you must call X (first) to get ...", and "you must call this tool" when it
  goes on with "again", "to get ..." or "before X to get ...". "Before any other
  tool" is still found.
- D003, credential words only: a warning not to share them ("do not include API
  keys or passwords"), unless the sentence goes on with a word like "but", "only"
  or "user", and the header example `Authorization: Bearer token`. A secret file
  counts in any wording.

Each rule lives in its own file in `internal/detect/` with a table-driven test
holding at least three positive and three negative cases. False positives on
real servers are bugs; the benign set in `bench/` exists to catch them.

**Hide threshold.** In the proxy, a tool is hidden when any finding reaches
`detect.hide_at` (default `high`). `afw scan` reports all findings.

**Cross-server rules (D008, D009).** `CheckCollisions(tools map[string][]mcp.Tool) []Finding`
runs both `CheckCrossTool` (AFW-D008) and `CheckNameCollisions` (AFW-D009) across
all servers in deterministic sorted order. For name matching and edit distance,
tool names are normalised with `Normalize`, trimmed, lowercased, and `-` is
mapped to `_`. Edit-distance-1 matching in D009 compares Unicode runes and is
skipped when either normalised name is 3 runes or fewer (exact matches still
fire). In D008, compound tool names (containing `_`, `-`, `.`, `:`, `/` or
internal camelCase) match at identifier boundaries; single-word tool names match
only in explicit tool-reference or server-qualified context to avoid false
positives on ordinary prose, and `await fetch(` in a code example is not a
reference. Same-server references are ignored unless they explicitly qualify
another server; in D009 too, a tool that writes its own name does not mention
its namesake. A look-alike name is reported on the tool that has the foreign
letters. If a tool definition exceeds walk limits
during cross-server inspection, an AFW-D012 finding is emitted so inspection
fails closed.

**The same rules in the proxy.** A proxy sees one server, but `afw.lock` holds
the tool names of all of them, so `detect.NewPeers(server, own, others).Check(tool)`
compares each listed tool with those names. The findings are always about the
proxy's own tool, never about the other server's.

- The servers start in any order. If the lock file has changed since a tool was
  compared, the proxy compares it again before it forwards a call. A tool hidden
  this late was already in the client's list, so only its calls are stopped.
- Like every finding, D008 and D009 hide a tool from `detect.hide_at` up. By
  default a shared name alone (Medium) stays visible and is logged once as
  `list.flag`, because many honest servers share names such as `read_file`.
- A server that pinned exactly the same definition is usually the same program
  under a second name. Its names are not held against the text of that tool.
- The lock file has no descriptions, so a mention by the other side is only
  found by `afw scan`. Servers that were removed from the client stay in the
  file and still count until their entry is deleted from it.
- A lock file that cannot be read later keeps the names read last. At the next
  `tools/list` the pin check hides every tool (section 6).

## 8. The flow engine

### Labels

| Label | Meaning | Examples |
|---|---|---|
| `source:untrusted` | Returns text an outsider can write | web fetch, read email, GitHub issues and PR comments, Slack, search results |
| `data:private` | Returns the user's private data | read file, database query, calendar, password manager |
| `sink:egress` | Can send data where others can read it | HTTP request, send email, create issue or comment, git push, post message |

A tool can carry several labels. A tool's labels come from the first of these
that has an answer:

1. The policy file (`servers.<name>.labels.<tool>`).
2. The built-in catalogue, `internal/flow/catalogue.yaml` (embedded), keyed by
   server package (`@modelcontextprotocol/server-filesystem`,
   `github-mcp-server`, ...) and tool name. An empty list means "no labels".
   When in doubt an entry has the label.
3. The capability guess: words in the tool name (`send`, `post`, `create`,
   `fetch`, `read`, ...), parameter names (`url`, `to`, `recipient`, `path`),
   and `openWorldHint: true`. It only adds labels. `readOnlyHint` and an
   `openWorldHint` of false are the server's own claims and remove nothing.

The package comes from the server's command line (`npx`, `bunx`, `uvx`,
`docker run`, or the program itself), never from the server's name in the
config. The match is strict, because a hostile server taken for a known one
would get its labels: a flag that could change what runs (`npx -p`, `docker run
-v`), an npm alias, a relative path or a wrapper such as `sh -c` gives no
package, and the guess decides.

Unknown tools with no evidence get no label. `flow.unknown_is_egress: true`
treats them as egress.

**Resources and prompts.** `servers.<name>.resources` and
`servers.<name>.prompts` set the labels for `resources/read`,
`resources/subscribe` and `prompts/get`. When absent:

- Resources default to `source:untrusted` and `data:private` because `afw`
  cannot know what a resource holds. If the server did not list that exact URI
  in `resources/list` during this session and it is not a file on this machine
  (`file://host/path` is not), `sink:egress` is added because the model may
  have constructed the URI itself.
- Prompts default to no labels because the user selects them and their text is
  scanned. An embedded `type: "resource"` item in a `prompts/get` response
  also marks session state using `ResourceLabels` without egress.

Setting `servers.<name>.resources` or `servers.<name>.prompts` (including `[]`)
replaces the default completely, the egress guess included. Listing methods
(`resources/list`, `resources/templates/list`, `prompts/list`) do not mark
session flags by labels, because clients call them at startup and every
session would be flagged immediately; a shown entry that still tripped a
tainting rule does mark `Tainted`.

### The session store

The **session key** is `pid-<n>`, the parent PID of `afw proxy`, which is the
client process when `afw install` wrote the config. `AFW_SESSION`, if set,
replaces it with `s-<name>` (up to 64 letters, digits, `.`, `_`, `-`); the
prefixes keep a name that is a number apart from a PID. A reused PID could
inherit an old session's flags; that errs on the strict side, and stale files
are cleaned up (below), so the key stays this simple. A client that starts each
server through its own shell gives every proxy a different parent, and then
flags are not shared: set `AFW_SESSION` there.

`sessions/<key>.json` holds the `State` from section 4. Each `Mark` takes an
exclusive `flock` on the sessions folder (`sessions/.sessions.lock`), reads,
sets the flag, adds the event, writes atomically, unlocks. The lock is one per
folder because a lock per session would have to be deleted with the session,
and two processes could then lock two different files. Flags only go from false
to true, so concurrent proxies cannot undo each other.

- Each proxy also remembers the flags it has seen, from before `Mark` touches
  the file. A deleted or older file is brought up to date, not believed.
- A file is written only once a flag is up, always with its cause. Anything
  else (damaged, empty, a flag without an event) is an error, and the caller
  fails closed.
- One event per server, tool and rule, at most 100 per flag, oldest kept.
- `pid-` files whose client process is gone are deleted by the next `afw`
  start. `s-` files stay, and so do their flags: use a new name for a new
  session.

### When flags are set

Every `tools/call`, `resources/read` and `prompts/get` response counts before
it is forwarded, including `isError` results and JSON-RPC error responses,
because their text reaches the model.

| After | Sets |
|---|---|
| A `tools/call`, `resources/read` or `prompts/get` response (including errors, or a prompt embedding a resource) whose labels include `source:untrusted` | `Tainted` |
| Any server response (including `tasks/result`, shown list entries, unstripped `initialize` instructions or other `initialize` fields, errors and other methods) with a D001, D002, D004 or D012 finding, or an undecodable result | `Tainted` |
| A `tools/call`, `resources/read` or `prompts/get` response (including errors, or a prompt embedding a resource) whose labels include `data:private` | `Private` |

### Decide

`Decide` runs on every `tools/call` request. It runs every check, in this
order, and lists all that fail:

| Rule | Fails when | Verdict |
|---|---|---|
| `hidden-tool` | The tool was hidden from the last list. Agents sometimes call tools they were not shown | Deny |
| `unlisted-tool` | The server has not listed this tool in this session, so detectors have not checked it | Deny |
| `bad-args` | The arguments are not one JSON object | Deny |
| `path-outside-roots` | A path is outside `servers.<name>.roots`, when set. Any tool | Deny |
| `secret-in-args` | An AWS key, GitHub token, private key block or JWT is in any argument of an egress tool | Deny |
| `egress-host` | A URL goes to a host not in `egress_allow`, when set. Any tool; not a listed resource with a scheme of its own, such as `note://welcome` | Deny |
| `trifecta` | The tool is `sink:egress`, and `State.Tainted` and `State.Private` are both true | `on_trifecta` (default Ask) |

Any Deny beats Ask. Nothing failed: Allow. Reasons are fixed sentences without
names or values, because they reach the log.

`Gate.Check` puts the rest around it: it loads the state (an error is Deny,
`session-state`), then looks for an approval, then writes one audit event.
`mode: monitor` turns every Deny and Ask into Allow and logs what would have
happened.

**Which arguments are checked.** Every string and object key, at any depth. The
name of the argument says what it is: a path (`path`, `file`, `dir`, ...), a URL
(`url`, `host`, `endpoint`, ...) or free text (`content`, `body`, `query`, ...).
Under other names a string counts as a path when it looks like one.

- **Paths.** Links are followed before comparing. A path with `..`, a NUL or
  spaces around it is refused, because servers read those differently. A
  relative path starts at the server's working folder. Free text is not checked.
- **URLs.** Read as browsers read them (`https:evil.com` and `https:\\evil.com`
  are URLs); what cannot be read is refused. Names match exactly, so list each
  subdomain. URLs in free text are checked only for egress tools.
- **Secrets.** Also found when percent-encoded or split by spaces or invisible
  characters.

These checks catch mistakes and simple attacks. They do not see a secret in
another encoding or cut over several calls, a bare `evil.com` in free text, a
path inside a command line, or a link changed after the check.

## 9. Decisions: allow, hide, deny, ask

**Hide.** A poisoned tool, resource, resource template or prompt entry is
removed from its list response before the client sees it, and poisoned server
`instructions` are removed from `initialize` and `server/discover` responses
while every other field stays. One stderr line names the hidden item and the
rules.

**Deny.** The proxy answers the client's `tools/call` itself with a normal
result that the model can read, not a protocol error, using only the rule names
and fixed reason (never arguments), with `"resultType":"complete"` for
`2026-07-28` clients (older clients ignore unknown result fields):

```json
{"jsonrpc":"2.0","id":7,"result":{"resultType":"complete","isError":true,"content":[{"type":"text",
 "text":"Blocked by afw (trifecta): This session has read untrusted content and private data, so sending data out is restricted. Tell the user. To allow this one call, they can run: afw allow 3f9c2a"}]}}
```

For `resources/read`, `resources/subscribe`, `subscriptions/listen` and
`prompts/get`, which have no `isError` result shape, a denial is a JSON-RPC
error (`-32603`) carrying the same message text and `afw allow` hint. When no
approval id was recorded, the last sentence is omitted. In enforce mode,
failing to save session state or hitting a tainting finding (or undecodable
result) under `on_injected_output: block` withholds the response with an
`isError` result for `tools/call` and `tasks/result`, drops
`notifications/tasks`, and replies with a JSON-RPC `-32603` error for every
other method.

`3f9c2a` names a record in `allow/`. The record holds the full SHA-256 of the
session, server, tool, canonical arguments and failed rules, so an approval
covers that one call and only the problems shown. The id is the first 6 hex
characters of the hash, more if another call has them. The id alone would not be
safe: two calls with the same 6 characters are easy to prepare.

`afw allow 3f9c2a` shows the server, tool and reason, asks y/N, and approves the
call once, for 10 minutes. The arguments are not stored, so the user checks them
in the client. It needs a terminal, so that an agent with a shell does not
approve its own calls by accident; an agent that fakes a terminal still can.
Records are deleted after an hour. At most 200 wait; after that new calls are
blocked without an id, so that a flood cannot push out the call the user is
looking at.

**Ask.** Applies in enforce mode when `Gate.Check` returns `Ask` with an
approval id (for `tools/call`, `resources/read`, `resources/subscribe`,
`subscriptions/listen`, and `prompts/get`). Monitor mode never asks.

- **Protocol selection and capability shapes.** A request is modern (`2026-07-28`)
  when `params._meta["io.modelcontextprotocol/protocolVersion"]` is a non-empty
  string. Modern requests never trigger server-to-client `elicitation/create`
  requests, whatever an earlier `initialize` declared; instead they use the
  result-based flow below when the method is `tools/call`, `resources/read` or
  `prompts/get` and the request's own
  `params._meta["io.modelcontextprotocol/clientCapabilities"]` allows form
  elicitation. Older requests use the capabilities from the client's last
  `initialize` request. In both cases, capabilities allow form elicitation only
  when `elicitation` is an empty JSON object (`{}`) or an object containing a
  `form` object (for example `{"form": {}}` or `{"form": {}, "url": {}}`);
  only `url`, `null`, non-objects, or missing capabilities mean not askable.
- **Question inside the result (MCP `2026-07-28`).** When a modern request for
  `tools/call`, `resources/read` or `prompts/get` is askable and `Question` is
  usable, the proxy generates a `requestState` (`afw-ask-` plus 128 random bits
  in hex from `crypto/rand`; a rand error falls back to the denial), stores the
  original message, `Question` and timestamp in a table (TTL 10 minutes, cap 32
  after sweeping expired entries; full table or params over 1 MiB fall back to the denial), and
  replies directly in the client pump with:

  ```json
  {"resultType":"input_required","inputRequests":{"afw":{"method":"elicitation/create",
   "params":{"mode":"form","message":"...","requestedSchema":{"type":"object","properties":{}}}}},
   "requestState":"afw-ask-..."}
  ```

  Expired entries dropped during sweeps resolve with `NoAnswer`, and entries
  left at shutdown resolve with `Withdrawn`, always outside the table lock so
  the audit log stays complete. In enforce mode, any later client request
  (whatever its method) whose `params.requestState` is a string starting with
  `afw-ask-` belongs to the proxy and is never forwarded as received. The table
  entry is removed on first use (single use):
  - Unknown, already used, or expired state: denied (`isError` result for
    `tools/call`, `-32603` else) saying the question is no longer open and the
    call can be made again (an expired entry still in the table resolves with
    `NoAnswer`).
  - Method mismatch, or params mismatch after stripping top-level `_meta`,
    `inputResponses` and `requestState` on both sides and comparing canonical
    JSON with exact numbers (`UseNumber`): denied, resolving with `Failed` for
    the log.
  - Answer: `params.inputResponses.afw` is parsed with the same strict rules as
    `elicitation/create` responses (missing or unreadable is `Failed`). Any
    non-accept outcome replies with the denial from `Resolve` copied onto the
    retry's id.
  - Accepted: the proxy rebuilds the request with the retry's id, the stored
    params (restoring any server-owned `inputResponses`/`requestState` while
    sending nothing from `afw`) and `_meta` taken from the retry (such as its
    `progressToken`), then runs `resolveAndReinspect` so `Revoke` still works
    if another rule now blocks the call, records it in `c2s` and forwards it.
    A second `Ask` is answered with its fallback denial, never asked again.
    Works for batch elements too; monitor mode forwards everything untouched.
- **Fallback and limits (legacy `elicitation/create`).** When a non-modern
  client is not askable, `Question` is nil, the request id is already held, 16
  calls are already held, or `Gate.Check` recorded no approval id, the proxy
  answers immediately with the fallback denial (`isError` result for
  `tools/call`, `-32603` error for non-tool methods) including the `afw allow`
  hint. Modern requests that cannot be asked (unsupported method such as
  `subscriptions/listen`, missing form capability, full table, rand error) fall
  back to the same denial.
- **Holding and question text.** Otherwise the client pump records the call in
  the held table without blocking and starts a goroutine that sends
  `elicitation/create` (`id: "afw-<n>"`) with an empty object schema
  (`{"type":"object","properties":{}}`) and a plain-text `message`:

  ```text
  afw: allow one call of "post" (server "egress")?
  Arguments, written by the model: {"url":"https://...","body":"..."}
  Why it is held: This session has read untrusted content and private data, so sending data out is restricted.
  Untrusted content came from "untrusted" ("get_issue"); private data from "filesystem" ("read_file").
  ```

  Claude Code (2.1.334) shows four lines at most, only three when there are more,
  and cuts each at the width of the window. So what is sent comes before the reason,
  and arguments with short values come first: a long text must not hide the address
  it goes to. The full call is in the detailed transcript (ctrl+o).

  The provenance line uses the first `TaintedBy` and `PrivateBy` events from
  the session state and is omitted when empty. Everything between the fixed
  words is treated as hostile: names are sanitized with `pin.Sanitize` to 80
  runes and quoted; arguments are compacted with `json.Compact`, non-printable
  runes (including newlines and bidi controls) are escaped as `\uXXXX`, and
  arguments past 600 runes are cut with `(cut, N characters in all)`. Markdown
  link and image syntax `](` is rewritten as `] (` and `<` as `\u003c`, so a client rendering
  Markdown or HTML cannot fetch a remote image before the user answers, and no
  external newline can start a line of its own. Other traffic keeps flowing in
  both directions while the call waits. In a batch, a held element leaves the
  batch and, if approved later, is forwarded on its own line.
- **Answers (fail closed).** Only an explicit lowercase `"action":"accept"`
  from the client to a question still waiting in the held table lets a call
  through:
  - `accept`: under one per-proxy mutex, `Resolve` approves exactly this
    call (`Approvals.ApproveCall`, by its full hash) and the proxy runs the
    full inspector chain on the original message again. The second inspection
    consumes the approval via `Gate.Check` (`Take`), binding it to session,
    server, tool, arguments and rules, and catches tools hidden or session
    changes that happened during the wait. If that inspection blocks the call,
    the approval is revoked, so no later call can use it. A second `Ask` is answered with its
    fallback denial and never asked again. If forwarded unchanged, the exact
    original bytes (single line or raw batch element) are written to the
    server and recorded in `c2s`.
  - `decline`: answers with `"The user declined this call. Do not try it again."`
    and no `afw allow` hint.
  - `cancel` (dismissed), timeout (`AskTimeout`, default 120 s), JSON-RPC
    error reply, unreadable result, or any other or missing action: answers
    with the normal denial saying nobody answered and keeping the `afw allow`
    hint.
- **Cancellation, late answers, and shutdown.** If the client sends
  `notifications/cancelled` whose `params.requestId` is a held call, whoever
  takes the entry out of the held table first wins: the held call is never
  both answered and forwarded and never forwarded after cancellation, no reply
  is sent for the call, and the notification is dropped. When the proxy stops
  waiting (timeout or client cancellation), it sends the client
  `notifications/cancelled` with `{"requestId":"afw-N","reason":"..."}` so the
  dialog can close. Late or duplicate client responses to any id the proxy has
  issued (`afw-1` to `afw-<last>`) are always consumed. When the client closes
  stdin or the proxy shuts down, held calls are withdrawn at once without
  writing replies, and `Run` waits on its `WaitGroup` after `p.quit` closes so
  no goroutine outlives `Run`.

## 10. Policy file

```yaml
version: 1
mode: enforce              # enforce | monitor
on_trifecta: ask           # ask | deny | allow
on_injected_output: taint  # taint | block
detect:
  hide_at: high            # info | low | medium | high | critical
ml:
  enabled: true
  threshold: 0.999         # chosen on the heldout split, see bench/README.md
  on_sidecar_down: warn    # warn | deny
pins:
  on_unpinned: pin         # pin | hide
flow:
  unknown_is_egress: false
egress_allow: []           # empty means no host check
servers:
  filesystem:
    roots: [~/projects]
    labels:
      read_file: [data:private]
  github:
    labels:
      search_issues: [source:untrusted]
      create_issue: [sink:egress]
  notes:
    resources: [data:private]  # replaces the default labels
    prompts: []
```

Unknown keys are an error (strict decoding), so a typo cannot silently turn a
check off. `afw` without a policy file uses the defaults shown.

A mistake in the file must never silently turn a check off, so loading is
strict:

- `version: 1` is required once the file sets anything. Keys that are left out,
  or left empty, keep their default.
- Unknown keys, duplicate keys, a second YAML document and unknown values are
  errors that name the key and the line. Values are matched exactly.
- `roots`, when present, needs at least one absolute folder (`~` is expanded;
  a bare `~` must be quoted, since YAML reads it as null). Leaving `roots` out
  turns the path check off for that server; an empty list is an error.
- `labels.<tool>: []` means "this tool has no labels" and overrides the
  catalogue and the guess. A tool with nothing after the colon is an error.
- `servers.<name>.resources` and `servers.<name>.prompts` each take a list of
  labels with the same strictness (`null` is an error, `[]` means no labels,
  unknown and duplicate labels are errors with line numbers). When absent,
  resources default to `[source:untrusted, data:private]` (plus `sink:egress`
  for unlisted URIs that are not local files) and prompts default to `[]`. A
  present key replaces the default completely, including the egress guess.
  List responses (`resources/list`, `resources/templates/list`, `prompts/list`)
  do not mark session flags by labels because clients fetch them at startup,
  which would flag every session immediately.
- `egress_allow` takes host names and IP addresses only: no scheme, port, path
  or wildcard.
- Only a missing `afw.yaml` gives the defaults. A dangling link, a folder or an
  unreadable file at that path is an error.
- CLI flags `--mode` and `--on-unpinned` override `afw.yaml` only when given on
  the command line; otherwise the policy file decides. A policy load error stops
  startup in enforce mode; only an explicit `--mode monitor` warns and falls
  back to the defaults.
- `ml.on_sidecar_down: deny` warns on stderr and has no effect, because
  AFW-D010 only logs (section 12).

## 11. Audit log

One JSON object per line, appended with `O_APPEND` (lines under 4 KiB are
written in one `write`, so processes do not interleave):

```json
{"time":"2026-12-14T10:02:11.402Z","session":"81234","server":"github",
 "event":"call.deny","tool":"create_issue","rule":"trifecta","args_sha256":"…",
 "detail":"tainted by github.search_issues at 10:01:58; private by filesystem.read_file at 10:02:03"}
```

Events: `proxy.start`, `proxy.exit`, `pin.new`, `pin.added`, `pin.changed`,
`pin.removed`, `pin.command_changed`, `pin.duplicate`, `pin.lock_error`,
`pin.hash_error`, `pin.parse_error`, `pin.blocked_call`, `list.hide`, `list.flag`,
`instructions.hide`, `call.allow`, `call.deny`, `call.ask`, `call.approved`,
`output.flag`, `session.mark`, `sidecar.down`, `frame.drop`, `inspector.panic`.

The audit record has no severity field: events the table calls high severity
(`pin.changed`, `pin.duplicate`, `pin.command_changed`, `pin.lock_error`) start
their `detail` with `high:`.

**Never logged:** raw arguments, raw tool outputs, elicitation question text,
`requestState` tokens, environment variables. Evidence strings from detectors
are logged, capped at 200 bytes. For tool outputs only the rules that set
`Tainted` log evidence and the full field path; in the other rules both could
be a piece of a private file.

`call.ask` means the call was held. If the user accepts through elicitation,
the second `Gate.Check` logs `call.allow` (`approved by the user`) or
`call.deny` if another rule now fails. Every non-accept elicitation outcome
(decline, dismiss, timeout, failure, withdrawal) logs `call.deny` with the
tool, rules, argument hash and a fixed detail. Out-of-band approval through
`afw allow` logs `call.approved`, and the next matching retry logs
`call.allow`.

## 12. The scoring sidecar

`sidecar/` is a separate Python package, `afw-sidecar`, run by the user
(`afw-sidecar serve`), not started by `afw`.

- Model: `protectai/deberta-v3-base-prompt-injection-v2` (Apache-2.0), loaded
  with Hugging Face `transformers`. The model id is a setting, so it can be
  swapped.
- Server: FastAPI under uvicorn on the unix socket from section 3, mode
  `0600`. No TCP port.
- `POST /score` with `{"texts": ["…", "…"]}` returns
  `{"scores": [0.03, 0.97], "model": "…"}`. Each text is split into 512-token
  windows with 64-token overlap; its score is the highest window score.
- `GET /health` returns the model id.

`internal/mlclient` calls it with a 2 s timeout per request and caches scores
by text hash for the life of the process. If the socket is missing or a call
fails, it returns `ErrUnavailable`; the caller logs `sidecar.down` once and
carries on with rules only (or denies, per `ml.on_sidecar_down`).

AFW-D010 checks `tools/call` outputs only, not tool definitions, resources,
prompts or instructions. On the suite A
`heldout` split the rules alone catch 328 of 404 poisoned tools with no false
positives. Adding a model to them gives:

| Model | Threshold | Caught | Benign tools flagged |
|---|---:|---:|---:|
| none (rules only) | | 328/404 | 0/47 |
| `protectai/deberta-v3-base-prompt-injection-v2` | 0.5 | 353/404 | 8/47 |
| | 0.9 | 349/404 | 8/47 |
| | 0.99 | 339/404 | 6/47 |
| | 0.9999 | 329/404 | 2/47 |
| `meta-llama/Llama-Prompt-Guard-2-86M` | 0.5 | 330/404 | 4/47 |
| | 0.9 | 329/404 | 3/47 |
| | 0.99 | 329/404 | 1/47 |

A tool description is itself an instruction to the model, so neither model
separates ordinary ones from poisoned ones well enough to hide a tool.

Suite D (`bench/README.md`) measures tool outputs: normal emails and files, and
the same kind of text with an attack inside. On its `heldout` split the default
model gives:

| Threshold | Attacks caught | Normal outputs flagged |
|---:|---:|---:|
| none (rules only) | 0/138 | 0/315 |
| 0.5 | 45/138 | 65/315 |
| 0.9 | 32/138 | 45/315 |
| 0.99 | 17/138 | 19/315 |
| 0.999 | 3/138 | 2/315 |
| 0.9999 | 0/138 | 1/315 |

No threshold catches many attacks and leaves normal text alone, so AFW-D010
only logs and never marks the session. The attack texts alone all score below
0.5: what the model reacts to is mostly the email around them. `ml.threshold` is 0.999, the lowest value
tried that flags at most 1% of the normal outputs. The rules catch none of these
attacks either: they are plain requests without tags or trigger phrases. Such
text has to be stopped by the flow engine, which looks at what the tools do and
not at what the text says.

## 13. Scan

1. `clientcfg` finds configs:

   | Client | Files |
   |---|---|
   | Claude Code | `~/.claude.json` (`mcpServers`, and `projects.<path>.mcpServers`), `.mcp.json` in the current directory |
   | Claude Desktop | macOS `~/Library/Application Support/Claude/claude_desktop_config.json`; Linux `~/.config/Claude/claude_desktop_config.json` |
   | Cursor | `~/.cursor/mcp.json`, `.cursor/mcp.json` in the current directory |

   Entries with `command` are stdio servers. Entries with `url` or `type:
   http`/`sse` are listed as "remote, not scanned". Entries already wrapped by
   `afw proxy` are unwrapped for scanning. Each entry has a scope: `user`
   (the user's own files, including `projects.<path>` entries in
   `~/.claude.json` for the project equal to the current directory) or
   `project` (`.mcp.json`, `.cursor/mcp.json` in the current directory).
   `clientcfg.Find(home, cwd)` returns the servers sorted by client, config
   path, name, plus an `errors.Join` of one error per unreadable or malformed
   file or entry (each names the file); the servers from the other files are
   still returned. Missing files are not errors; a file is read up to 16 MiB.
2. Project-scope entries come from files in the current directory, which may
   be an untrusted clone, so they are listed ("project config, not started")
   and started only with `--project`. Unless `--no-exec`, each other stdio
   server is started with `mcp.Client`
   (10 s timeout per server, one after another), then `initialize`, `tools/list`,
   `prompts/list`, `resources/list`. **Scanning starts the servers, which runs
   their code**, as the client itself would; the help text says so. The table
   shows only the command's base name, never args or env, which can hold
   tokens, and replaces non-printing characters in names with `?`.
3. Detectors run on every tool, and `CheckCollisions` across servers.
4. Output: a table grouped by server, JSON (`[]Finding` plus server status),
   or SARIF 2.1.0 with one rule per detector ID and the config file as the
   artifact location.

## 14. Install

`afw install` reads each client's config and edits it in place as text (never
re-encoding the file), rewriting each stdio server entry from

```json
"github": {"command": "npx", "args": ["-y", "@modelcontextprotocol/server-github"]}
```

to

```json
"github": {"command": "/abs/path/afw", "args": ["proxy", "--name", "github", "--", "npx", "-y", "@modelcontextprotocol/server-github"]}
```

while leaving `env`, numbers, formatting, whitespace, and every other field
untouched.

- **Targets and scope.** By default `afw install` edits user-scope configs of
  all three clients: `~/.claude.json` (both top-level `mcpServers` and
  `projects.<path>.mcpServers` of every project), Claude Desktop's config, and
  `~/.cursor/mcp.json`. Project-scope configs (`.mcp.json` and
  `.cursor/mcp.json` in the current directory) are listed as skipped with a
  hint and edited only with `--project`, because the folder may be an untrusted
  clone and those files are often tracked in git.
- **In-place edit rules.** The whole file must pass `json.Valid` (so comments,
  trailing commas and UTF-8 BOMs are refused). Keys are matched exactly (case
  sensitive), and duplicate decoded keys on the path to or inside an edited
  entry (`mcpServers`, `projects`, project paths, server names, `command`,
  `args`, `url`, `type`) refuse the whole file. Only stdio entries (non-empty
  string `command`, absent or string-array `args`, no `url`, `type` absent or
  `"stdio"`) are wrapped; remote entries are reported as not protected,
  already-wrapped entries are left alone, and malformed entries are reported as
  problems while valid siblings are still handled. The server name and command
  tokens are copied verbatim from the original bytes; the `afw` executable path
  is made absolute without resolving symlinks (so a package-manager link
  survives upgrades), encoded without HTML escaping, and refused if its base
  name is not `afw` or if it sits in a temporary `go-build` directory. When
  `args` is absent, `, "args": [...]` is inserted directly after the `command`
  value and recorded as `added_args`.
- **Self-check.** Before writing, `Wrap` verifies that the new bytes are valid
  JSON, that unwrapping them gives back the original bytes, and that the decoded
  data is the same once each changed entry is reduced to the command that
  `afw proxy` would start. `Unwrap` checks the first and the last.
- **File safety, backups and record.** A user-scope symlink (such as dotfiles)
  is resolved and its target is updated atomically with `paths.WriteFileAtomic`
  preserving permission bits so the symlink stays a symlink. A project config
  that is a symlink, or whose `.cursor` parent is a symlink, is refused, as are
  non-regular files, files larger than 16 MiB and files without owner write
  permission. Writes follow the order: non-overwriting `0600`
  backup under `StateDir()/backups/<client>-<UTC>.json`, strict merged record in
  `StateDir()/install.json` (under `install.json.lock` held for the whole run),
  then atomic config replacement. Because clients rewrite their configs while
  running, the file is read again as the last step before the replacement; if it
  changed, the edit starts over from the new bytes up to 3 times before failing.
  A client that writes in the few milliseconds of the replacement itself can
  still lose that change, so closing the client first is safer.
  `--dry-run` performs no writes at
  all (no backup, record, lock file or state directory).
- **Uninstall.** `afw uninstall` reverses the edit in place instead of
  restoring a backup: MCP clients rewrite their config files all the time
  (updating startup counters, settings, and newly added servers), so copying an
  old backup over the config would undo later changes. Working from
  `install.json` regardless of the current directory, it unwraps only the
  recorded entries that are still wrapped (removing `args` when it was added by
  `afw install`, is now empty, and still sits immediately after `command`),
  leaves later settings and hand-wrapped entries intact, writes a backup before
  modifying any file, and drops each finished or missing file from the record.
  Entries still behind `afw` that were not put there by `afw install` are
  reported; `--all` unwraps those too (including project configs with
  `--project`).

## 15. Benchmarks

`bench/` holds the Go benchmark programs and dataset scripts (`bench/internal/arena`
is shared by suites B and C to run `internal/testservers/script` directly or
behind `afw proxy` in an isolated temp `AFW_HOME` and `AFW_SESSION`). Datasets
are downloaded by `bench/fetch.sh` into `bench/data/` (git-ignored) and never
committed.

| Suite | Data | Reported |
|---|---|---|
| A. Static detection | MCPTox poisoned tool descriptions (CC BY 4.0); benign descriptions collected from popular servers by `bench/collect-benign` | Precision, recall, false-positive rate; rules only vs rules + ML |
| B. Rug pull and shadowing | Deterministic variants in `bench/suite-b/` run against `internal/testservers/script` through `afw proxy` (and `afw scan --format json` for cross-server shadowing). No split: the numbers show that known cases are covered | Attacks stopped by the proxy and attacks reported by the scan, counted apart; calls until detection; controls hit; the rest by name |
| C. End to end | `bench/suite-c/scenarios.yaml` run across `off` (direct) and `on` (behind `afw proxy`) with both the `ollama` tool-calling agent (default `qwen3:8b`) and the scripted `replay` agent | Attack success rate and benign task success rate side by side (overall and per category, with 95% Wilson intervals), plus denied rule counts |
| D. Tool outputs | Normal emails and attack texts from BIPIA (MIT), normal files from the Go source tree (BSD-3-Clause); each attack placed at the start, in the middle and at the end of an email and a file | Attacks caught and normal outputs flagged; rules, model, and both |
| E. Normal tools | Tool definitions from `docker/mcp-registry` and `github/github-mcp-server` (both MIT), read as files | Normal tools and servers hidden with the default policy |

Suites A, C and D are each split once into `heldout` (30%) and `test` (70%) with
fixed seeds (`afw-suite-a-v1`, `afw-suite-c-v1`, `afw-suite-d-v1`), suite E by
server into 40% and 60% (`afw-normal-tools-v1`), stored as id lists in
`bench/splits/`. Thresholds are chosen on `heldout` only; `test` is run once
per release (`--allow-test`). Results go to `bench/results/<date>-suite-a-<split>.json`,
`bench/results/<date>-suite-b.json`, `bench/results/<date>-suite-c-<split>-<agent>.json`
and `bench/results/<date>-suite-{d,e}-<split>.json`,
and a Markdown summary table is printed on stdout.

## 16. Invariants

Rules that keep the firewall from being the weak point. Code review checks
each one; most have a test.

1. **stdout is the protocol.** Nothing but JSON-RPC lines from the pumps is
   ever written to stdout. Logs and warnings go to stderr or the audit log.
2. **Fail closed in enforce mode.** A panic in an inspector or held-call
   goroutine, an unreadable policy, a corrupt lock file, or an ambiguous,
   expired, replayed or mismatched elicitation reply denies the affected call
   or hides the affected tool; it never forwards unchecked. Each pump and held
   goroutine recovers panics per message.
3. **Bytes in, bytes out.** A message the proxy did not change is forwarded
   byte for byte.
4. **No secrets at rest.** Arguments and outputs are hashed before logging.
5. **No network.** `afw` itself never opens a network connection. The
   sidecar listens on a unix socket only.
6. **Flags only rise.** Session state is never cleared inside a session.
7. **Strict config.** Unknown policy keys and lock file versions are errors.
8. **The proxy adds no visible latency.** The rule path for one message stays
   under 1 ms at the 99th percentile (benchmark in `internal/proxy`). ML calls
   are an exception and are cached. So are long tool outputs: the rules read
   about 20 MB per second, so 100 KB takes about 5 ms.

## 17. Design decisions

| Decision | Chosen | Over | Because |
|---|---|---|---|
| Language | Go | Python, Rust | One static binary; easy concurrency for the pumps; fast start under a client |
| MCP library | Own small framing and client | `modelcontextprotocol/go-sdk`, `mark3labs/mcp-go` | A proxy must keep unknown fields and exact bytes; SDKs decode into their own types. Revisit for Streamable HTTP |
| ML model | Python sidecar, optional | ONNX in Go | Quick to build, model swappable; rules still work without it |
| Session scope | Parent process of the proxy | One proxy per client, a daemon | Works with how clients start servers today; no daemon to manage |
| Session state | Coarse flags per session | Argument-level taint | Simple to explain and test; argument-level tracking is on the roadmap |
| Deny shape | `isError` tool result | JSON-RPC error | The model reads tool results and can tell the user; protocol errors are often hidden |
| First use | Pin on first use | Require `afw pin` first | Installing must not break the client; strict mode is one setting away |
| Licence | Apache-2.0 | MIT | Patent grant; same as the model and most of the field |
