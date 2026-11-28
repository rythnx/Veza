#!/usr/bin/env bash
# ==============================================================================
# VEZA — Compatibility Runner Wrapper
# Forwards to the unified ./veza root runner
# ==============================================================================
REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
exec "${REPO_ROOT}/veza" start "$@"
