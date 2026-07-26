#!/usr/bin/env bash
#
# End-to-end pipeline. Runs from any working directory on any machine:
# every path is resolved relative to this script, never to $PWD and never
# to an absolute path baked in at authoring time.
#
#   ./run_all.sh            full pipeline (generator -> report + deck)
#   ./run_all.sh --no-docs  skip the PDF/PPTX build (needs chrome/libreoffice)
#
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
cd "$ROOT"

VENV="$ROOT/.venv"
PY="$VENV/bin/python"
BUILD_DOCS=1
[[ "${1:-}" == "--no-docs" ]] && BUILD_DOCS=0

step() { printf '\n\033[1;34m=== %s ===\033[0m\n' "$1"; }

# ---------------------------------------------------------------- environment
if [[ ! -x "$PY" ]]; then
  step "Creating virtual environment"
  python3 -m venv "$VENV"
  "$VENV/bin/pip" install --quiet --upgrade pip
  "$VENV/bin/pip" install --quiet -r "$ROOT/requirements.txt"
else
  echo "Using existing virtual environment at .venv"
fi

cd "$ROOT/code"

# ------------------------------------------------------------------- pipeline
step "1/6  Generating synthetic access logs"
"$PY" data_generator.py

step "2/6  Causal feature engineering (includes the non-leakage gate)"
"$PY" features.py

step "3/6  Detection: rule engine + Isolation Forest"
"$PY" detection_model.py

step "4/6  Attack-type classification"
"$PY" classify_anomaly.py

step "5/6  Explanations: rule reasons + SHAP"
"$PY" explainability.py

step "6/6  Building the analyst dashboard"
"$PY" build_dashboard.py

if [[ $BUILD_DOCS -eq 1 ]]; then
  if command -v google-chrome >/dev/null 2>&1; then
    step "Building the technical report (PDF)"
    "$PY" build_report.py
  else
    echo "SKIP report PDF: google-chrome not found"
  fi
  if command -v libreoffice >/dev/null 2>&1; then
    step "Building the slide deck (PPTX + PDF)"
    "$PY" build_deck.py
  else
    echo "SKIP deck PDF: libreoffice not found (pptx still builds)"
    "$PY" -c "import build_deck; build_deck.build().save('../report/presentation.pptx')"
  fi
fi

printf '\n\033[1;32m=== Done ===\033[0m\n'
echo "Open the dashboard:  $ROOT/dashboard/index.html"
echo "Read the report:     $ROOT/report/report.pdf"
