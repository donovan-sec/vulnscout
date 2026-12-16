# VulnScout

An offensive-security toolkit for active web app and network pentesting, built for bug bounty work. VulnScout is the umbrella project — it merges a proven autonomous exploitation engine with two purpose-built companion tools covering recon and submission, so a target can move end to end from discovery to a filed report without switching tools.

## Structure

| Directory | What it is | Role |
|---|---|---|
| `core/` | [Strix](https://github.com/usestrix/strix), vendored here | The exploitation engine. Graph-of-agents architecture that chains vulnerabilities and validates every finding by producing a working proof-of-concept exploit before reporting it — no finding ships without proof. Sandboxed via Docker. Entry point: `core/.venv/bin/strix`. |
| `recon/` | [mailrecon](https://github.com/donovan-sec/mailrecon) | Passive-by-default email-authentication and subdomain-takeover recon. Finds the DNS/DMARC/SPF failures and dangling CNAMEs almost nobody checks, before `core/` ever touches the target. Entry point: `recon/src/cli.ts`. |
| `submit/` | [h1-brain](https://github.com/PatrikFehrenbach/h1-brain), vendored here | HackerOne-integrated MCP server. Pulls program scope and past findings into a briefing. Public disclosed-report search reads a local SQLite file created on first use (`submit/disclosed_reports.db`), which is not shipped in this repo. Entry point: `submit/server.py`. |
| `legacy/` | Retired original VulnScout | The original Python/Claude-agentic-loop scanner this project started as. Kept for reference and history, not under active development. See `legacy/README.md` for its own docs. |
| `pipeline/` | Original work | Scripts bridging `recon/` → `core/` → `submit/` into one workflow, plus a content-discovery pass via [cariddi](https://github.com/edoardottt/cariddi) (external, pinned, GPL-3.0 — see below). See `pipeline/README.md`. |

## Getting started

```bash
./install.sh
```

Sets up an isolated Python 3.12 venv for `core/` and `submit/`, installs `recon/`'s bun dependencies, installs a pinned [cariddi](https://github.com/edoardottt/cariddi) binary via Go, and scaffolds a root `.env` from `.env.example`. Fill in your keys before running `core/` or `submit/` — see `.env.example` for what's required. Each subdirectory also has its own README with usage instructions specific to that piece.

## License

Original work in this repository (`pipeline/` and the repo-level files) is MIT, copyright 2026 Donovan Farrell. See [LICENSE](LICENSE).

`core/` is vendored Strix and stays Apache 2.0 (`core/LICENSE`). `recon/` is MIT, copyright 2026 Donovan Farrell (`recon/LICENSE`). `submit/` is MIT, copyright 2026 Patrik Grobshäuser (`submit/LICENSE`).

`pipeline/crawl-targets.ts` invokes [cariddi](https://github.com/edoardottt/cariddi) (GPL-3.0) as an external pinned binary via subprocess. No cariddi source is vendored or linked into this repo. See `pipeline/README.md` for the pinned version and how to bump it.

## Legal

Only use against targets you own or have explicit written authorization to test.
