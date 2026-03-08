#!/usr/bin/env bash
# =============================================================================
# SCENARIO 6 — ML: Network Probe (Port Scan)
# Simulates: attacker scans the network to find open ports and services
# Layer:      ML classifier (FT-Transformer)
# NSL-KDD:    portsweep attack signature (median feature profile)
# Label:      probe  |  Confidence: ~99%
# Response:   LOG (reconnaissance only — monitor, don't act yet)
# =============================================================================

RED='\033[0;31m'; GREEN='\033[0;32m'; YELLOW='\033[1;33m'
CYAN='\033[0;36m'; BOLD='\033[1m'; NC='\033[0m'

ML_URL="http://localhost:8098"
ENGINE_URL="http://localhost:9099"

echo -e "\n${CYAN}${BOLD}══════════════════════════════════════════${NC}"
echo -e "${CYAN}${BOLD}  SCENARIO 6 — ML: Network Probe (Scan)${NC}"
echo -e "${CYAN}${BOLD}══════════════════════════════════════════${NC}"
echo ""
echo -e "${BOLD}Real-world meaning:${NC}"
echo -e "  Before attacking a target, hackers scan the network to"
echo -e "  map what services are running and on which ports."
echo -e "  A port sweep hits many different services rapidly —"
echo -e "  it's the digital equivalent of trying every door"
echo -e "  in a building to see which ones are unlocked."
echo ""
echo -e "${BOLD}Detection layer:${NC}  ML classifier (network traffic features)"
echo -e "${BOLD}Signature:${NC}        RSTR flag, rerror_rate=1.0, dst_host_rerror=0.9"
echo -e "${BOLD}Expected label:${NC}   ${YELLOW}probe${NC} (~99% confidence)"
echo -e "${BOLD}Expected response:${NC} LOG — reconnaissance only, human reviews"
echo ""
echo -e "Step 1: Sending portsweep traffic features to ML model..."
sleep 2

RESULT=$(curl -s -X POST "$ML_URL/classify" \
  -H "Content-Type: application/json" \
  -d '{"features":{"duration":0,"protocol_type":"tcp","service":"private","flag":"RSTR","src_bytes":0,"dst_bytes":0,"land":0,"wrong_fragment":0,"urgent":0,"hot":0,"num_failed_logins":0,"logged_in":0,"num_compromised":0,"root_shell":0,"su_attempted":0,"num_root":0,"num_file_creations":0,"num_shells":0,"num_access_files":0,"num_outbound_cmds":0,"is_host_login":0,"is_guest_login":0,"count":2,"srv_count":1,"serror_rate":0.0,"srv_serror_rate":0.0,"rerror_rate":1.0,"srv_rerror_rate":1.0,"same_srv_rate":1.0,"diff_srv_rate":0.0,"srv_diff_host_rate":0.0,"dst_host_count":255,"dst_host_srv_count":1,"dst_host_same_srv_rate":0.01,"dst_host_diff_srv_rate":0.54,"dst_host_same_src_port_rate":0.0,"dst_host_srv_diff_host_rate":0.0,"dst_host_serror_rate":0.0,"dst_host_srv_serror_rate":0.0,"dst_host_rerror_rate":0.90,"dst_host_srv_rerror_rate":1.0},"src_ip":"10.0.0.55","dst_ip":"10.0.0.0","dst_port":0,"container_id":"scanner-pod"}')

LABEL=$(echo $RESULT | python -c "import sys,json; d=json.load(sys.stdin); print(d['label'])" 2>/dev/null)
CONF_RAW=$(echo $RESULT | python -c "import sys,json; d=json.load(sys.stdin); print(d['confidence'])" 2>/dev/null)
CONF_PCT=$(echo $RESULT | python -c "import sys,json; d=json.load(sys.stdin); print(f\"{d['confidence']*100:.2f}%\")" 2>/dev/null)

echo -e "\n  ${BOLD}ML Result:${NC}"
echo -e "  Label:      ${YELLOW}$LABEL${NC}"
echo -e "  Confidence: ${BOLD}$CONF_PCT${NC}"
echo ""

echo -e "Step 2: Forwarding to response engine..."
sleep 1
curl -s -X POST "$ENGINE_URL/webhook/ml" \
  -H "Content-Type: application/json" \
  -d "{\"ml_label\":\"$LABEL\",\"ml_confidence\":$CONF_RAW,\"container_id\":\"scanner-pod\",\"namespace\":\"ids-system\",\"source\":\"ml\"}" > /dev/null

sleep 2
echo -e "\n${GREEN}✔ Done. Check:${NC}"
echo -e "  • Grafana  → ML Anomalies went up, Actions may NOT (LOG = no action)"
echo -e "  • Kibana   → action: LOG — system is watching but not acting yet"
echo -e "  ${YELLOW}Note: probe gets LOG because it's just reconnaissance.${NC}"
echo -e "  ${YELLOW}A human analyst should review and decide next steps.${NC}"
echo ""
