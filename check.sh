#!/usr/bin/env bash
set -euo pipefail
paths=(src tests site)
uv run ruff check "${paths[@]}"
uv run ruff format --check "${paths[@]}"
uv run ty check "${paths[@]}"
uv run pytest -q "${paths[@]}"
