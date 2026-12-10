# Agent Firewall

A firewall for AI agents that use [MCP](https://modelcontextprotocol.io) tools.

`afw` sits between an MCP client (Claude Code, Claude Desktop, Cursor) and the
MCP servers it runs. It is meant to:

- **scan** servers before you trust them: hidden instructions in tool
  descriptions, smuggled Unicode, tool shadowing, risky capabilities
- **pin** every tool definition, so a tool that changes after you approved it
  (a "rug pull") is caught
- **track data flow** in a session: once untrusted content (a web page, an
  email, an issue) and private data have both been seen, tools that can send
  data out need your approval
- **measure** all of this on public benchmarks, with attack success rate and
  normal task success reported side by side

## Status

Early development. Nothing works yet beyond the command skeleton.

## Design

- [Architecture](docs/ARCHITECTURE.md): how it works
- [Threat model](docs/THREAT_MODEL.md): what it defends against, and what not
- [Roadmap](docs/ROADMAP.md): the work to v0.1
- [Contributing](CONTRIBUTING.md) and [AGENTS.md](AGENTS.md): how to work on it

## Build

Requires Go 1.22 or newer.

```sh
go build ./cmd/afw
./afw version
```

## License

[Apache-2.0](LICENSE)
