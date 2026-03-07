#!/usr/bin/env bash
# =============================================================================
# IDS Dashboard — start everything in one command
# Opens: http://localhost:5173
# =============================================================================
set -e

RED='\033[0;31m'; GREEN='\033[0;32m'; YELLOW='\033[1;33m'
CYAN='\033[0;36m'; BOLD='\033[1m'; NC='\033[0m'

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

banner() {
  echo ""
  echo -e "${CYAN}${BOLD}══════════════════════════════════════════${NC}"
  echo -e "${CYAN}${BOLD}  $1${NC}"
  echo -e "${CYAN}${BOLD}══════════════════════════════════════════${NC}"
  echo ""
}

banner "IDS Dashboard — Starting up"

# ── 1. Kill stale port-forwards ───────────────────────────────────────────────
echo -e "${YELLOW}▶ Clearing stale port-forwards...${NC}"
pkill -f "kubectl port-forward" 2>/dev/null || true
sleep 1

# ── 2. Start port-forwards ────────────────────────────────────────────────────
echo -e "${YELLOW}▶ Starting port-forwards...${NC}"
kubectl port-forward -n ids-system svc/ids-ml-service      8098:8000  >/dev/null 2>&1 &
kubectl port-forward -n ids-system svc/ids-response-engine 9099:9000  >/dev/null 2>&1 &
kubectl port-forward -n ids-system svc/elasticsearch       9200:9200  >/dev/null 2>&1 &
kubectl port-forward -n ids-system svc/grafana             3001:3000  >/dev/null 2>&1 &
kubectl port-forward -n ids-system svc/kibana              5602:5601  >/dev/null 2>&1 &
sleep 3
echo -e "${GREEN}✔ Port-forwards active${NC}"

# ── 3. Python API backend ──────────────────────────────────────────────────────
echo -e "${YELLOW}▶ Starting Python API backend (:8080)...${NC}"
cd "$SCRIPT_DIR/api"

if ! python -c "import fastapi, uvicorn, httpx" 2>/dev/null; then
  echo -e "${YELLOW}  Installing Python dependencies...${NC}"
  pip install -r requirements.txt -q
fi

uvicorn server:app --host 0.0.0.0 --port 8080 --log-level warning >/dev/null 2>&1 &
BACKEND_PID=$!
sleep 2
echo -e "${GREEN}✔ API backend running (pid $BACKEND_PID)${NC}"

# ── 4. React frontend ─────────────────────────────────────────────────────────
echo -e "${YELLOW}▶ Starting Vite dev server (:5173)...${NC}"
cd "$SCRIPT_DIR"

if [ ! -d node_modules ]; then
  echo -e "${YELLOW}  Installing npm dependencies (first run)...${NC}"
  npm install
fi

echo ""
echo -e "${GREEN}${BOLD}  Dashboard →  http://localhost:5173${NC}"
echo -e "${GREEN}  Grafana   →  http://localhost:3001${NC}"
echo -e "${GREEN}  Kibana    →  http://localhost:5602${NC}"
echo ""

npx vite --port 5173
