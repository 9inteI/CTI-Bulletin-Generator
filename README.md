# cti-bulletin-generator

Automated **daily cyber threat intelligence bulletin** generator — the kind an
in-house CTI analyst delivers to stakeholders every morning. It collects open
threat-intel feeds, extracts IOCs, maps techniques to MITRE ATT&CK, and uses
an LLM to draft an executive-ready bulletin with facts and analytical
judgement kept clearly separated (SATs style).

> 📄 See a real sample: [`examples/2026-07-07/bulletin.md`](examples/2026-07-07/bulletin.md) —
> actual pipeline output from live feeds, generated locally with Ollama (`llama3.2`).

## Screenshots

**`--dry-run` mode** — full pipeline (feeds → dedupe → IOCs → ATT&CK) without any LLM/API key:

![Dry-run output](docs/img/dry-run.png)

**Generated HTML bulletin** — real run against live feeds using a local Ollama model:

![Generated HTML bulletin](docs/img/bulletin-html.png)

## Pipeline

```
RSS/Atom feeds ──► dedupe + 24h filter ──► IOC extraction (regex)
                                       ──► MITRE ATT&CK mapping (keyword table)
                                       ──► LLM narrative (OpenAI or local Ollama)
                                       ──► output/YYYY-MM-DD/bulletin.{md,html}
```

1. **Collect** — configurable RSS/Atom feeds (`config.yaml`). Ships with 21
   curated sources: government CERTs (CISA, INCIBE-CERT), news outlets (The
   Hacker News, BleepingComputer, Dark Reading, SecurityWeek, The Record,
   Infosecurity Magazine, GBHackers), vendor threat research (Unit 42, Cisco
   Talos, Check Point Research, Securelist, WeLiveSecurity, CrowdStrike,
   Microsoft Security, Proofpoint, Recorded Future) and analyst blogs (SANS
   ISC, Krebs on Security, Schneier on Security).
2. **Deduplicate & filter** — by link and normalized title, keeping only the
   last 24 hours (configurable).
3. **Extract IOCs** — IPv4/IPv6, domains, URLs, MD5/SHA1/SHA256, CVE IDs.
   Handles defanged notation (`hxxp://`, `evil[.]com`) and filters benign
   feed infrastructure.
4. **Map to MITRE ATT&CK** — keyword → technique lookup table shipped as JSON
   ([`src/cti_bulletin/data/attack_keywords.json`](src/cti_bulletin/data/attack_keywords.json)).
5. **Draft the bulletin** — the LLM (local Ollama by default, OpenAI optional)
   writes: a TL;DR for leadership, a facts
   section, an analyst assessment with estimative language and confidence
   levels, and a technical section for defenders. The **"IOCs to Block"
   appendix is generated deterministically from the extracted data — never by
   the LLM** — so blocklists cannot be hallucinated.
6. **Output** — Markdown + standalone HTML in `output/YYYY-MM-DD/`.

## Installation

Requires Python ≥ 3.11.

```bash
git clone git@github.com:9inteI/CTI-Bulletin-Generator.git
cd CTI-Bulletin-Generator
python3 -m venv .venv && source .venv/bin/activate
pip install -e ".[dev]"
```

## Usage

```bash
# Full run — uses local Ollama by default, no API key needed
cti-bulletin

# Test the whole pipeline WITHOUT any API key: prints articles, IOCs, ATT&CK
cti-bulletin --dry-run

# Options
cti-bulletin --config other.yaml --lookback 48 --verbose
```

### LLM configuration

No keys are ever stored in files — everything comes from the environment:

| Variable | Purpose |
|---|---|
| `CTI_LLM_PROVIDER` | Force provider: `ollama` or `openai` |
| `OLLAMA_MODEL` | Override the local model name |
| `OLLAMA_BASE_URL` | Ollama endpoint (default `http://localhost:11434`) |
| `OPENAI_API_KEY` | OpenAI (or compatible) API key |
| `OPENAI_BASE_URL` | Override the OpenAI-compatible endpoint |

Behavior:

- Provider defaults to **local Ollama** (`llm.provider` in `config.yaml`), so
  the tool works fully offline with no API key:

```bash
ollama pull llama3.2
cti-bulletin
```

- To use OpenAI instead: `CTI_LLM_PROVIDER=openai OPENAI_API_KEY=sk-… cti-bulletin`.
  If the key is missing, it automatically falls back to Ollama.

Models and endpoints are configured in `config.yaml`; prompt templates live
in [`prompts/`](prompts/) (`system.md` sets the analyst persona and SATs
rules, `bulletin.md` is the Jinja2 user-prompt template).

## Configuration (`config.yaml`)

```yaml
feeds:
  - name: CISA Advisories
    url: https://www.cisa.gov/cybersecurity-advisories/all.xml
  - name: The Hacker News
    url: https://feeds.feedburner.com/TheHackersNews
  - name: BleepingComputer
    url: https://www.bleepingcomputer.com/feed/

lookback_hours: 24

llm:
  provider: ollama        # local by default; or "openai"
  ollama:
    model: llama3.2
  openai:
    model: gpt-4o-mini

output_dir: output
```

Add any RSS/Atom feed by appending to `feeds:`.

## Analytical design (SATs)

The prompt templates enforce Structured Analytic Techniques conventions:

- **Facts** ("Key Developments") only restate what sources reported, with
  attribution.
- **Judgement** ("Analyst Assessment") uses estimative language — *"we assess
  with moderate confidence…"* — and is physically separated from the facts.
- The LLM is forbidden from inventing IOCs, CVEs or attribution; the IOC
  appendix is built programmatically from the regex extractor output and
  published defanged.

## Testing

```bash
pytest            # 26 tests covering the IOC extractor
```

The `--dry-run` mode exercises the entire pipeline except the LLM call, so
CI and local testing need no API key and no network beyond the feeds.

## Project layout

```
├── config.yaml                 # feeds + LLM + output settings
├── prompts/                    # LLM prompt templates (system + Jinja2 user)
├── src/cti_bulletin/
│   ├── feeds.py                # fetch, dedupe, 24h filter
│   ├── ioc_extractor.py        # regex IOC extraction + refanging
│   ├── attack_mapper.py        # keyword → ATT&CK technique mapping
│   ├── llm.py                  # OpenAI / Ollama abstraction
│   ├── bulletin.py             # prompt build, rendering, IOC appendix
│   ├── cli.py                  # entry point (--dry-run, --lookback, …)
│   └── data/attack_keywords.json
├── tests/test_ioc_extractor.py
└── examples/2026-07-07/        # sample generated bulletin (md + html)
```

## License

[MIT](LICENSE)
