# Demo image for the Glama MCP listing: coriqo-mcp in front of a small time server.
# The mandate runs in shadow mode, so calls outside it are recorded and flagged,
# never blocked. Set `mode: enforce` in your own mandate to refuse them.
FROM python:3.12-slim@sha256:d348349087e79cfc52b4a3eda389c62ff9cee8f71f01cafb9e0f4e3e7eb70c14
WORKDIR /app
# Only what the package build needs: never the working tree.
COPY pyproject.toml README.md LICENSE ./
COPY src ./src
RUN pip install --no-cache-dir ".[coriqo-mcp]" mcp-server-time==2026.12.18 \
 && useradd --create-home app
USER app
WORKDIR /home/app
RUN printf '%s\n' \
  'spec: coriqo.mandate/v1' \
  'agent:' \
  '  name: demo' \
  'mode: shadow' \
  'on_stale_snapshot: fail_open' \
  'tools:' \
  '  allowed: [get_current_time, convert_time, get_time_ago]' \
  'on_violation: deny' > demo.mandate.yaml
CMD ["coriqo-mcp", "--mandate", "demo.mandate.yaml", "--", "mcp-server-time"]
