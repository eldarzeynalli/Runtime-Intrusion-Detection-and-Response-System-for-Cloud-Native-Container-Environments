#!/usr/bin/env bash
# =============================================================================
# SCENARIO 5 — ML: Denial of Service (Neptune SYN Flood)
# Simulates: attacker floods target with SYN packets, exhausting connections
# Layer:      ML classifier (FT-Transformer)
# NSL-KDD:    neptune attack signature
# Label:      dos  |  Confidence: ~100%
# Response:   ISOLATE
# =============================================================================

RED='\033[0;31m'; GREEN='\033[0;32m'; YELLOW='\033[1;33m'
CYAN='\033[0;36m'; BOLD='\033[1m'; NC='\033[0m'

ML_URL="http://localhost:8098"
ENGINE_URL="http://localhost:9099"

echo -e "\n${CYAN}${BOLD}══════════════════════════════════════════${NC}"
echo -e "${CYAN}${BOLD}  SCENARIO 5 — ML: DoS Attack (SYN Flood)${NC}"
echo -e "${CYAN}${BOLD}══════════════════════════════════════════${NC}"
echo ""
echo -e "${BOLD}Real-world meaning:${NC}"
echo -e "  A Neptune SYN flood sends thousands of TCP SYN packets"
echo -e "  to a target, never completing the handshake. The target's"
echo -e "  connection table fills up and it can no longer accept"
echo -e "  legitimate connections — effectively taking it offline."
echo ""
echo -e "${BOLD}Detection layer:${NC}  ML classifier (network traffic features)"
echo -e "${BOLD}Signature:${NC}        511 connections, serror_rate=1.0, dst_bytes=0"
echo -e "${BOLD}Expected label:${NC}   ${RED}dos${NC} (~100% confidence)"
echo -e "${BOLD}Expected response:${NC} ISOLATE"
echo ""
echo -e "Step 1: Sending traffic features to ML model..."
sleep 2

RESULT=$(curl -s -X POST "$ML_URL/classify" \
  -H "Content-Type: application/json" \
  -d '{"features":{"duration":0,"protocol_type":"tcp","service":"private","flag":"S0","src_bytes":0,"dst_bytes":0,"land":0,"wrong_fragment":0,"urgent":0,"hot":0,"num_failed_logins":0,"logged_in":0,"num_compromised":0,"root_shell":0,"su_attempted":0,"num_root":0,"num_file_creations":0,"num_shells":0,"num_access_files":0,"num_outbound_cmds":0,"is_host_login":0,"is_guest_login":0,"count":511,"srv_count":511,"serror_rate":1.0,"srv_serror_rate":1.0,"rerror_rate":0.0,"srv_rerror_rate":0.0,"same_srv_rate":1.0,"diff_srv_rate":0.0,"srv_diff_host_rate":0.0,"dst_host_count":255,"dst_host_srv_count":255,"dst_host_same_srv_rate":1.0,"dst_host_diff_srv_rate":0.0,"dst_host_same_src_port_rate":0.0,"dst_host_srv_diff_host_rate":0.0,"dst_host_serror_rate":1.0,"dst_host_srv_serror_rate":1.0,"dst_host_rerror_rate":0.0,"dst_host_srv_rerror_rate":0.0},"src_ip":"10.0.0.99","dst_ip":"10.0.0.1","dst_port":80,"container_id":"victim-pod"}')

LABEL=$(echo $RESULT | python -c "import sys,json; d=json.load(sys.stdin); print(d['label'])" 2>/dev/null)
CONF_RAW=$(echo $RESULT | python -c "import sys,json; d=json.load(sys.stdin); print(d['confidence'])" 2>/dev/null)
CONF_PCT=$(echo $RESULT | python -c "import sys,json; d=json.load(sys.stdin); print(f\"{d['confidence']*100:.4f}%\")" 2>/dev/null)

echo -e "\n  ${BOLD}ML Result:${NC}"
echo -e "  Label:      ${RED}$LABEL${NC}"
echo -e "  Confidence: ${BOLD}$CONF_PCT${NC}"
echo ""

echo -e "Step 2: Forwarding to response engine..."
sleep 1
curl -s -X POST "$ENGINE_URL/webhook/ml" \
  -H "Content-Type: application/json" \
  -d "{\"ml_label\":\"$LABEL\",\"ml_confidence\":$CONF_RAW,\"container_id\":\"victim-pod\",\"namespace\":\"ids-system\",\"source\":\"ml\"}" > /dev/null

sleep 2
echo -e "\n${GREEN}✔ Done. Check:${NC}"
echo -e "  • Grafana  → ML Anomalies + Actions both went up"
echo -e "  • Kibana   → action: ISOLATE, reason: ML classifier: denial-of-service"
echo ""
