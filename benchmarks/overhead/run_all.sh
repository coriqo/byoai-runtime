#!/usr/bin/env bash
# One command: build the interpreters, install the wheel under test, run the
# whole benchmark, write benchmarks/results/<date>-<label>/.
#
#   benchmarks/overhead/run_all.sh path/to/byoai_runtime-X.Y.Z-py3-none-any.whl [label] [run.py options...]
#
# Needs: python3 >= 3.9 and network access to PyPI (cryptography, pyyaml,
# uvicorn, httpx) and, for Python 3.11/3.12/3.13, uv (installed from PyPI into
# a scratch venv if it is missing). Nothing is installed outside $BENCH_HOME.
# The results directory is the only thing you need to keep.
set -euo pipefail

WHEEL="$(cd "$(dirname "${1:?wheel path required}")" && pwd)/$(basename "$1")"
LABEL="${2:-$(hostname -s)}"
[ $# -ge 2 ] && shift 2 || shift 1
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
BENCH_HOME="${BENCH_HOME:-/tmp/byoai-bench-$USER}"
mkdir -p "$BENCH_HOME"

if command -v uv >/dev/null 2>&1; then
  UV=uv
else
  python3 -m venv "$BENCH_HOME/uvvenv"
  "$BENCH_HOME/uvvenv/bin/pip" install -q uv
  UV="$BENCH_HOME/uvvenv/bin/uv"
fi

PYARGS=()
for v in 3.11 3.12 3.13; do
  "$UV" venv -q --python "$v" "$BENCH_HOME/venv$v"
  "$UV" pip install -q --python "$BENCH_HOME/venv$v/bin/python" "$WHEEL[coriqo-mcp,recorder]"
  "$BENCH_HOME/venv$v/bin/python" -c "import byoai,sys;print('python',sys.version.split()[0],'byoai',byoai.__version__)" >&2
  [ "$v" != "3.11" ] && PYARGS+=(--py "$v=$BENCH_HOME/venv$v/bin/python")
done

# --work-dir defaults to the system temp dir. Put it on the disk you want to
# measure (the ledger's disk in your deployment) by passing --work-dir.
exec python3 "$HERE/run.py" all \
  --python "$BENCH_HOME/venv3.11/bin/python" "${PYARGS[@]}" \
  --wheel "$WHEEL" --label "$LABEL" "$@"
