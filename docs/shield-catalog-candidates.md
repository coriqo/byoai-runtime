# Catalog candidates (not yet in the base list)

Hosts and paths the public base list does **not** contain because no vendor
documentation page naming them was fetched on 2026-11-29. They are leads, not
signatures. Each needs a vendor doc URL before it can be added
([submission guide](shield-catalog-submissions.md)). Hosts in the older imported
third-party lists keep their own `candidate` tier and are not repeated here.

| Candidate | Why it is held |
|---|---|
| `chatgpt.com`, `claude.ai`, `gemini.google.com`, `copilot.microsoft.com`, `chat.mistral.ai`, `chat.deepseek.com`, `www.perplexity.ai` | Already listed (earlier seeds). Vendor API docs do not name the consumer app hosts, so they were not re-verified in this pass. |
| `api.mistral.ai`, `api.groq.com`, `api.cohere.com` | Already in a list or proxy table; the quickstart docs read use an SDK and show no base URL. |
| `api.together.xyz` | Together's docs use `api.together.ai`; the older host is not confirmed. |
| `grok.com`, `meta.ai`, `api.llama.com` | Not named in vendor docs read (Meta's docs redirected cross-host). |
| `{region}-aiplatform.googleapis.com` | Docs list regional examples, but a per-region pattern is not a leftmost wildcard. Needs one exact host per region or a format change. |
| `bedrock-runtime.{region}.amazonaws.com`, `bedrock-mantle.{region}.api.aws` | Documented, but the region is not the leftmost label. `*.amazonaws.com` must never be used. |
| `bedrock.{region}.amazonaws.com`, `bedrock-agent-runtime.{region}.amazonaws.com` | Not in the page read. |
| `*.githubcopilot.com` (and `*.individual`, `*.business`, `*.enterprise`), `api.githubcopilot.com` | Wildcards are documented by GitHub; the app catalog accepts exact hosts only. The literal `api.githubcopilot.com` is not named. |
| `oai.azure.com`, `ai.azure.com` | Portal hosts not shown as portal URLs in the docs read. |
| Cursor (`api2.cursor.sh`, `*.cursor.sh`), Windsurf, Codeium (`*.codeium.com`) | Vendor docs fetched had no host list (some 404 or cross-host redirects). The proxy already marks them not-inspected. |
| Continue, Aider, Goose | No host, port, process or config path in the docs read. |
| LM Studio port 1234, Ollama process and `registry.ollama.ai` | Port 1234 appears only in examples; registry host and process not documented in pages read. |
| llama.cpp port | The server README read gave `llama-server` as the binary but its default port could not be confirmed (an extracted summary said 9931, Docker examples use 8080). Not listed until checked. |
| Cursor `~/.cursor/mcp.json`, VS Code user `mcp.json`, Windsurf `~/.codeium/windsurf/mcp_config.json`, Zed `settings.json`, Goose `config.yaml` | The scanner reads some of these today; no official doc page was read that states them. Windsurf docs now name `~/.config/devin/mcp_config.json` and `.devin/mcp_config.json`. |

The Claude Code entry (`~/.claude.json`) is based on a page summary, not verbatim
text; re-check it at the next refresh.
