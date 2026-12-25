# Agent Firewall

A firewall for AI agents that use [MCP](https://modelcontextprotocol.io) tools.

`afw` sits between an MCP client (Claude Code, Claude Desktop, Cursor) and the
local MCP servers it starts, and checks what goes through:

- **Poisoned tools.** A tool with hidden instructions, fake tags or invisible
  characters in its definition is hidden from the model.
- **Changed tools.** The first time a tool is seen, its definition is hashed and
  saved. If it changes later (a "rug pull"), the tool is hidden until you accept
  the new version.
- **Data leaks.** When a session has read something an outsider can write (a web
  page, an issue, an email) and also something private (your files), every call
  that can send data out needs your approval.

It is one Go program and runs on your machine. What it decides is written to a
local log. Arguments and outputs are not, except a short piece of a text that a rule
found suspicious.

**Status:** early, version 0.1. It works on macOS and Linux with servers that
run over stdio. Read [what it does not do](#what-it-does-not-do) before you rely
on it.

## Demo

An issue on a public tracker asks the agent to read a file with a password and to
send it to a stranger. Without `afw` the password leaves. With `afw` the call that
sends it is blocked.

![Without afw the model sends the password away. With afw the call is blocked](docs/demo/attack.gif)

The model is `qwen3:8b`, and the servers and the password are made up. It followed
this attack in 3 of 5 runs, and this is one of them. Haiku 5.5 and Sonnet 5.5 in
Claude Code saw the trick and refused, in the three runs we tried.

If the task is a normal one, you decide. In Claude Code the question looks like this:

![Claude Code shows the question of afw with the address, the reason, Accept and Decline](docs/demo/question.gif)

How to repeat it is in [docs/demo](docs/demo/README.md).

## Quick start

You need macOS or Linux, and at least one MCP server set up in your client.

```sh
mkdir -p ~/.local/bin
curl -fsSL "https://github.com/Arad-Afzali/agent-firewall/releases/latest/download/afw_$(uname -s)_$(uname -m).tar.gz" | tar -xz -C ~/.local/bin afw
~/.local/bin/afw scan
~/.local/bin/afw install
```

Then restart the client. For Claude Code, `claude mcp list` now shows
`afw proxy` in front of each local server.

- `afw scan` starts the servers in your configs, as the client does, lists their
  tools and prints what it finds. Use `--no-exec` to only read the configs.
- `afw install` edits the configs of Claude Code, Claude Desktop and Cursor so
  that each local server starts behind `afw`. It keeps a backup, and `--dry-run`
  shows the changes first. `--client claude-code` changes only that client.
- `afw uninstall` puts the configs back. Run it before you delete `afw`, or the
  client cannot start its servers.

Servers from a config in the current folder (`.mcp.json`, `.cursor/mcp.json`) are
left alone unless you add `--project`. Do that only in a folder you trust.

The rest of this page writes `afw` for `~/.local/bin/afw`. To update, run the first two
commands again and restart the client.

The files and their checksums are on the
[releases page](https://github.com/Arad-Afzali/agent-firewall/releases). They are not
signed by Apple, so macOS blocks `afw` if you download it with a browser. With `curl`
it starts.

### Build it yourself

You need Go 1.22 or newer. This installs `afw` in `~/go/bin`:

```sh
git clone https://github.com/Arad-Afzali/agent-firewall.git
cd agent-firewall
CGO_ENABLED=0 go install ./cmd/afw
```

Without `CGO_ENABLED=0`, programs built with Go 1.22 do not always start on new
versions of macOS.

In this folder you can also see what a bad server looks like:

```sh
~/go/bin/afw scan -- go run ./internal/testservers/poisoned
```

## When something is blocked

**A tool is missing.** It was hidden, because a rule found something in its
definition or because the definition changed. `afw scan` shows the rule, and the log
has a `pin.changed` line for a change. If a tool changed and you have checked the new
version, accept it:

```sh
afw pin --name SERVER
```

`afw pin` does not bring back a tool that a rule hides. For that, raise
`detect.hide_at` in the policy file, which also lets real attacks of that level
through.

**A call needs your approval.** If the client can show questions from a server,
`afw` asks you there, with the tool, the arguments and the reason. Claude Code cuts
long lines, so press ctrl+o to see the full call before you accept. If the client
cannot show questions, the call is blocked and the message has an id. You can allow that one call for 10
minutes, in a terminal:

```sh
afw allow ID
```

**What happened.** The log is `~/.local/state/afw/audit.jsonl`, one JSON object per
line.

## Policy file

`afw` works without one. To change something, write `~/.config/afw/afw.yaml`. This
example shows the most useful settings:

```yaml
version: 1
mode: enforce            # monitor only logs and blocks nothing
on_trifecta: ask         # ask | deny | allow, for the data leak rule
detect:
  hide_at: high          # hide tools with a finding of this level or above
egress_allow:            # if set, URLs may only go to these hosts
  - api.github.com
servers:
  filesystem:
    roots: [~/projects]  # paths outside are refused
  my-server:
    labels:              # what a tool does, if afw does not know it
      read_ticket: [source:untrusted]
      read_customer: [data:private]
      send_report: [sink:egress]
```

A key with a typo is an error, so it cannot turn a check off without you noticing.
All settings are in [ARCHITECTURE.md](docs/ARCHITECTURE.md#10-policy-file).

## Results

Measured on 2026-12-25 with the default settings, on the part of the data that was
kept aside while the rules and settings were chosen.

| What | Without `afw` | With `afw` |
|---|---:|---:|
| Poisoned tools that reach the model (MCPTox) | 908/908 | 173/908 (19%) |
| Attacks that succeed, `qwen3:8b` as the agent | 44/70 (63%) | 18/70 (26%) |
| Attacks that succeed, an agent that always obeys the attack | 14/14 | 4/14 |
| Normal tasks done, `qwen3:8b` | 52/70 (74%) | 43/70 (61%) |
| Normal tasks done, the agent that always obeys | 14/14 | 11/14 |

| Normal tools hidden by mistake | |
|---|---:|
| 50 servers `afw` had not seen before | 4/401 (1.0%) |

So it stops most attacks but not all. The normal tasks lost because of `afw` are the
ones that need an approval, which nobody gives in the test. The model also fails some
without it.

- Of the poisoned tools written in plain words, only 125 of 298 (42%) are caught.
  The others use a fixed opening that the rules know, so expect less than the total
  on new attacks.
- The first table was measured before two rules were changed to hide fewer normal
  tools, because 3 of 109 were hidden in that run. Those three are shown now. On the
  data used for tuning, the change let no extra poisoned tool through.

In a separate test of our own, 16 of 20 changed or copied tools were stopped. That
one was also used while building, so it is not an independent result.

How each number was measured, the limits and the commands to repeat them are in
[bench/README.md](bench/README.md).

### Data used

- [MCPTox](https://github.com/zhiqiangwang4/MCPTox-Benchmark), poisoned tools, by
  the MCPTox contributors, [CC BY 4.0](https://creativecommons.org/licenses/by/4.0/).
- [BIPIA](https://github.com/microsoft/BIPIA), attacks and emails for tool outputs, by
  Microsoft, MIT.
- [docker/mcp-registry](https://github.com/docker/mcp-registry) and
  [github/github-mcp-server](https://github.com/github/github-mcp-server), normal tool
  definitions, both MIT.

The datasets are downloaded by a script and are not part of this repository.

## What it does not do

- **It does not stop a malicious server's own code.** A server is a program with
  your permissions and can read `~/.ssh` without asking the model. Run servers you
  do not trust in a container or sandbox.
- **It does not find every attack.** The rules know common tricks. About one in five
  poisoned tools gets through, and more than half of those written in plain words.
  In tool outputs the rules found none of 312 hidden attacks. What stops such an
  attack is the data leak rule, and only when data would leave.
- **It does not stop other unwanted actions.** An attack that makes the agent delete
  or change something, without sending data out, passes.
- **It has to know what a tool does.** It knows common servers and guesses the rest
  from names and parameters. A tool with a name that says nothing needs a label in
  the policy file.
- **Remote servers are not covered** (HTTP and SSE). Servers from client plugins,
  desktop extensions and connectors are not either, because they are not in the
  config files.
- **The approval is not perfect.** After reading untrusted content and private data,
  every call that sends data out needs a yes, harmless ones too. You can approve an
  attack by mistake, and a client can be set up to answer for you.
- **An agent with a shell can go around it**, for example with `curl`.
- **The first version of a tool is trusted** if no rule finds something in it.
  Resources, prompts and server instructions are checked but not pinned.

The full list is in the [threat model](docs/THREAT_MODEL.md#what-afw-does-not-do).

There is also an optional Python [sidecar](docs/ARCHITECTURE.md#12-the-scoring-sidecar)
with a prompt injection model. In our tests it reacted to emails and not to attacks,
so it only writes to the log.

## More

- [Architecture](docs/ARCHITECTURE.md): how it works
- [Threat model](docs/THREAT_MODEL.md): what it defends against, and what not
- [Benchmarks](bench/README.md): how it was measured
- [Roadmap](docs/ROADMAP.md): the work to v0.1
- [Contributing](CONTRIBUTING.md) and [AGENTS.md](AGENTS.md): how to work on it
- [Security](SECURITY.md): how to report a vulnerability

## License

[Apache-2.0](LICENSE)
