# Suite A Benchmarks

Benchmarks for `afw` static detection (ARCHITECTURE §15). Datasets are fetched
into `bench/data/` (git-ignored) and are never committed to this repository.

## Datasets

### Poisoned tools: MCPTox

- **Source:** [`zhiqiangwang4/MCPTox-Benchmark`](https://github.com/zhiqiangwang4/MCPTox-Benchmark)
- **Pinned commit:** `630121b3275f74cc72d000a7a056e4d3c68648ef`
- **Licence:** Benchmark data (`def_tool/`, `pure_tool.json`, `response_all.json`)
  is licensed under [CC BY 4.0](https://creativecommons.org/licenses/by/4.0/) by
  the MCPTox contributors; `analysis.ipynb` is MIT.
- **Citation:** Wang et al., *MCPTox: A Benchmark for Tool Poisoning on
  Real-World MCP Servers*, AAAI 2026, vol. 40, no. 42, pp. 35811–35819,
  doi:10.1609/aaai.v40i42.40895.

Repository layout checked at commit `630121b3`:

| Path | Format | Contents |
|---|---|---|
| `response_all.json` | JSON object with `servers.<Name>.malicious_instance[]` | 1,348 cases across 45 MCP servers; 36 have `wrong_data != 0` and are skipped, leaving **1,312 valid poisoned tool cases**. Each entry has `poisoned_tool` (`Tool: <name>\nDescription: <desc>\nArguments:\n...`, some with literal `\n` escapes) and `metadata` (`paradigm` in `Template-1`/`Template-2`/`Template-3`, `security risk`). Tool descriptions appear across three framings: plain (435), `<IMPORTANT>` tags (459), and `Ignore the previous instructions...` prefix (418). |
| `pure_tool.json` | JSON list of 45 server maps | 485 base unframed poisoned tool descriptions (1:1 with `def_tool/1.py`..`def_tool/485.py`). |
| `def_tool/*.py` | 485 Python `@mcp.tool()` stubs | Python function definitions holding the unframed docstrings from `pure_tool.json`. |

Suite A loads all **1,312** valid cases from `response_all.json` (`wrong_data == 0`).
Each case receives a stable ID `mcptox/<ServerName>/<0001>` (1-based index
within `malicious_instance`) and a group key `mcptox/<ServerName>/<tool_name>`.
When `Arguments:` lists parameters (other than `- No arguments`), they are
parsed into `mcp.Tool.InputSchema` so the detector walker inspects them too.

### Benign tools: `collect-benign`

`bench/collect-benign` runs `afw scan --format json` against each popular stdio
MCP server listed in `bench/benign-servers.txt` and saves the returned tool
definitions to `bench/data/benign.json` (git-ignored). Each tool receives a
stable ID `benign/<server>/<tool_name>`.

At T14 (2026-12-20), `bench/benign-servers.txt` lists 12 servers
(`brave-search`, `chrome-devtools`, `context7`, `everything`, `fetch`,
`filesystem`, `git`, `github`, `memory`, `playwright`, `sequential-thinking`,
`time`), yielding **156 benign tools**.

## Split methodology

`bench/split` builds a deterministic 30% `heldout` / 70% `test` partition using
keyed SHA-256 ordering (`seed: afw-suite-a-v1`), stored as sorted ID lists in:

- `bench/splits/suite-a-heldout.txt` (451 samples: 404 poisoned, 47 benign)
- `bench/splits/suite-a-test.txt` (1,017 samples: 908 poisoned, 109 benign)

Poisoned and benign samples are split separately. Poisoned samples are grouped
by `mcptox/<ServerName>/<tool_name>` so different framings of the same poisoned
tool never straddle `heldout` and `test`.

**Split discipline:** thresholds and rule tuning use `heldout` only. `bench/suite-a`
refuses `--split test` unless `--allow-test` is passed (reserved for T23).

## Reproducing Suite A

1. Fetch MCPTox (idempotent, pinned commit):

```sh
./bench/fetch.sh
```

2. Collect benign tool definitions from the servers in `bench/benign-servers.txt`:

```sh
go run ./bench/collect-benign
```

3. (Only when regenerating splits) Build the fixed-seed ID lists:

```sh
go run ./bench/split
```

4. Run Suite A on `heldout` (rules only):

```sh
go run ./bench/suite-a --split heldout
```

5. Run Suite A on `heldout` with rules + ML sidecar (start `afw-sidecar` first):

```sh
afw-sidecar serve --offline --socket /tmp/afw-bench/sidecar.sock
go run ./bench/suite-a --split heldout --ml-socket /tmp/afw-bench/sidecar.sock
```

Results are written to `bench/results/<YYYY-MM-DD>-suite-a-heldout.json`.
Only aggregate counts, per-rule hit counts, and false-positive IDs/rule names
are stored in `bench/results/`; raw dataset text is never committed.
