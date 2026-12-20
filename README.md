# MAPSEC: Multi-Agentic Platform for CyberSecurity

MAPSEC investigates a security alert the way a SOC team would. A **supervisor** passes the case through five specialist LLM agents built with LangGraph:

1. **Triage** decides how serious the alert is.
2. **IOC Enrichment** looks up each indicator of compromise (IOC), such as an IP address, domain or file hash, in threat intelligence.
3. **Threat Hunter** searches the logs for related activity.
4. **Correlation** works out whether this is part of a campaign and who might be behind it.
5. **Reporting** writes the incident report.

Each agent calls real tools: MISP, OpenSearch, VirusTotal, AbuseIPDB, Shodan and MITRE ATT&CK, plus a ChromaDB knowledge base for retrieval-augmented generation (RAG). The result is an incident report, a MISP event, and a knowledge base that grows with every case.

![soc_agent workflow](images/7.SOCAgentWorkflow.png)

## How it works

1. You run `investigate` on an alert JSON file. The alert becomes the shared state, `SOCState`.
2. The **Supervisor** picks the next agent. By default it follows the order Triage → Enrichment → Hunt → Correlation → Reporting. An LLM review can send the case back a step:
   - **new IOCs found:** run enrichment again
   - **critical finding:** run the hunt again
3. Each agent is a ReAct loop (think, call a tool, observe). It writes its results into `SOCState` and hands control back to the Supervisor.
4. When every stage is done, or after 15 rounds (`MAX_ITERATIONS`), the graph ends. Reporting has then printed the report, published a MISP event, and stored the report in ChromaDB for future cases.
5. A checkpointer saves each case under a `thread_id` (the "Investigation" ID that is printed). `chat` uses it for follow-up questions.

| Agent | What it does | Main tools |
|---|---|---|
| Triage | Extracts IOCs, scores severity, maps the alert to MITRE ATT&CK, picks a playbook | MISP, MITRE, ChromaDB `soc_playbooks` |
| IOC Enrichment | Gives each IOC a verdict (malicious or not) and a confidence score | VirusTotal, AbuseIPDB, Shodan, MISP, ChromaDB `ioc_context` |
| Threat Hunter | Searches the logs, finds top talkers and builds the threat context | OpenSearch, MISP galaxies, MITRE |
| Correlation | Decides campaign or one-off, attributes the attack, builds a timeline, measures how far it spread | OpenSearch, MISP, ChromaDB `past_incidents` / `threat_actors` |
| Reporting | Writes the report and creates a MISP event with tags | MISP, ChromaDB `past_incidents` |

## Repository layout

```
soc_agent/            the multi-agent system
  main.py             CLI: investigate | chat | ingest
  graph/              LangGraph: graph_builder, supervisor, shared state
  agents/             triage, ioc_enrichment, threat_hunter, correlation, reporting
  tools/              MISP, OpenSearch, external enrichment, MITRE, IOC utilities
  vector_store/       ChromaDB store, embeddings, ingestion, retrievers
  playbooks/          4 response playbooks (YAML)
  data/               MITRE ATT&CK v14, threat-actor profiles, chroma_db/
alerts/               sample alerts: phishing, lateral movement, DNS exfiltration
misp-mcp-server/      MCP server for MISP (also used by the agents' MISP tools)
docker-compose.yml    MISP + OpenSearch + Dashboards stack
nginx/                optional HTTPS reverse proxy (misp.local, opensearch.local)
scripts/              helper scripts for MISP / OpenSearch
images/               architecture and workflow diagrams
Documentation_Report.MD / .pdf   full project report
```

## Quick start

**Requirements:**
- Python 3.10 or newer
- Docker with Compose v2
- An API key for one LLM provider: Anthropic (default), OpenAI or Google

**1. Start the data stack:** MISP, OpenSearch and Dashboards.

```bash
docker compose up -d
```

| Service | Address |
|---|---|
| MISP | https://localhost:8443 |
| OpenSearch | http://localhost:9200 |
| OpenSearch Dashboards | http://localhost:5601 |

For HTTPS hostnames such as `https://misp.local`, follow [SETUP.md](SETUP.md).

**2. Install the agent.**

```bash
python3 -m venv venv && source venv/bin/activate
pip install -r requirements.txt
cp .env.example .env
```

Then fill in `.env`:

| Setting | Variables |
|---|---|
| LLM | `LLM_PROVIDER`, `LLM_MODEL` and the matching API key |
| MISP | `MISP_URL`, `MISP_API_KEY`. Get the key in the MISP UI under *Admin → My Profile → Auth Keys*. |
| OpenSearch | `OPENSEARCH_URL`, plus its username and password |
| Optional enrichment | `VIRUSTOTAL_API_KEY`, `ABUSEIPDB_API_KEY`, `SHODAN_API_KEY`. The free tiers are enough; any lookup without a key is skipped. |

**3. Load the knowledge base.** This only needs doing once: it loads the playbooks and threat-actor profiles into ChromaDB.

```bash
python -m soc_agent.main ingest
```

**4. Investigate an alert.**

```bash
python -m soc_agent.main investigate alerts/phishing_alert.json --verbose
```

`--verbose` shows each agent's step as it runs. At the end, the incident report is printed in the terminal.

**5. Ask follow-up questions.** Use the ID printed as `Investigation: <id>`.

```bash
python -m soc_agent.main chat <id>
```

> **Note:** the checkpointer is currently LangGraph's in-memory `MemorySaver`, so a case only exists inside the process that ran it. A separate `chat` run will report "No investigation found". To keep cases between runs, pass a persistent checkpointer (for example `SqliteSaver`) to `build_soc_graph()` in `soc_agent/main.py`.

## Commands

| Command | Purpose |
|---|---|
| `investigate <alert.json> [-v] [-t <thread_id>]` | Run a full investigation. `-t` resumes an existing one. |
| `chat <thread_id>` | Ask follow-up questions about a finished investigation |
| `ingest` | Load the playbooks and threat-actor profiles into ChromaDB |

## Write your own alert

An alert is a JSON object with:

| Field | Meaning |
|---|---|
| `id` | Your identifier for the alert. A random one is used if it is missing. |
| `source` | Where it came from: `opensearch`, `misp` or `manual` (the default) |
| `timestamp` | When it happened |
| `description` | A short summary |
| `data` | The event details. If it is missing, the whole file is used. |

The three files in [alerts/](alerts) are working examples.

## More

- [Documentation_Report.MD](Documentation_Report.MD): the full design, agent prompts, evaluation, and security considerations.
- [SETUP.md](SETUP.md): local HTTPS with nginx, and the MISP base-URL fix.
- [scripts/README.md](scripts/README.md): helper scripts for querying MISP and OpenSearch.
- [misp-mcp-server/README.md](misp-mcp-server/README.md): using MISP from Claude Desktop through MCP (see `claude_desktop_config.json`).
