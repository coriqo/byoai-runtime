FROM python:3.12-slim
WORKDIR /app
COPY . .
RUN pip install --no-cache-dir ".[coriqo-mcp]" mcp-server-time==2026.12.18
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
