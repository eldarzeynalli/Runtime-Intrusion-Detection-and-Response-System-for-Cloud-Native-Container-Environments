#!/usr/bin/env bash
# =============================================================================
# SCENARIO 8 — ML: User-to-Root Attack (U2R)
# Simulates: attacker escalates from normal user to root inside the system
# Layer:      ML classifier (FT-Transformer)
# NSL-KDD:    buffer_overflow signature (median feature profile)
# Label:      u2r  |  Confidence: ~100%
# Response:   KILL (highest priority — immediate termination)
# =============================================================================

RED='\033[0;31m'; GREEN='\033[0;32m'; YELLOW='\033[1;33m'
CYAN='\033[0;36m'; BOLD='\033[1m'; NC='\033[0m'

ML_URL="http://localhost:8098"
ENGINE_URL="http://localhost:9099"

echo -e "\n${CYAN}${BOLD}══════════════════════════════════════════${NC}"
echo -e "${CYAN}${BOLD}  SCENARIO 8 — ML: Privilege Escalation${NC}"
echo -e "${RED}${BOLD}  ⚡ U2R — KILL response${NC}"
echo -e "${CYAN}${BOLD}══════════════════════════════════════════${NC}"
echo ""
echo -e "${BOLD}Real-world meaning:${NC}"
echo -e "  The attacker already has limited access but wants root."
echo -e "  They exploit a buffer overflow or kernel vulnerability to"
echo -e "  escalate privileges. Once they have root, they can do"
echo -e "  anything: install rootkits, exfiltrate all data, destroy"
echo -e "  the system, pivot to other containers."
echo ""
echo -e "${BOLD}Detection layer:${NC}  ML classifier"
echo -e "${BOLD}Signature:${NC}        root_shell=1, logged_in=1, hot=3, telnet session"
echo -e "${BOLD}Expected label:${NC}   ${RED}u2r${NC} (~100% confidence)"
echo -e "${BOLD}Expected response:${NC} KILL — most dangerous attack, immediate termination"
echo ""
echo -e "${BOLD}ML model note:${NC}    Only 52 real U2R samples in training data (0.04%)."
echo -e "                  SMOTE generated 5,000 synthetic samples."
echo -e "                  FT-Transformer achieves 38.8% recall on U2R —"
echo -e "                  +9 percentage points over XGBoost baseline."
echo ""
echo -e "Step 1: Sending U2R traffic features to ML model..."
sleep 2

RESULT=$(curl -s -X POST "$ML_URL/classify" \
  -H "Content-Type: application/json" \
  -d '{"features":{"duration":51,"protocol_type":"tcp","service":"telnet","flag":"SF","src_bytes":1563,"dst_bytes":3816,"land":0,"wrong_fragment":0,"urgent":0,"hot":3,"num_failed_logins":0,"logged_in":1,"num_compromised":1,"root_shell":1,"su_attempted":0,"num_root":0,"num_file_creations":0,"num_shells":0,"num_access_files":0,"num_outbound_cmds":0,"is_host_login":0,"is_guest_login":0,"count":1,"srv_count":1,"serror_rate":0.0,"srv_serror_rate":0.0,"rerror_rate":0.0,"srv_rerror_rate":0.0,"same_srv_rate":1.0,"diff_srv_rate":0.0,"srv_diff_host_rate":0.0,"dst_host_count":2,"dst_host_srv_count":3,"dst_host_same_srv_rate":1.0,"dst_host_diff_srv_rate":0.0,"dst_host_same_src_port_rate":1.0,"dst_host_srv_diff_host_rate":0.0,"dst_host_serror_rate":0.0,"dst_host_srv_serror_rate":0.0,"dst_host_rerror_rate":0.0,"dst_host_srv_rerror_rate":0.0},"src_ip":"10.0.0.77","dst_ip":"10.0.0.10","dst_port":23,"container_id":"root-pod"}')

LABEL=$(echo $RESULT | python -c "import sys,json; d=json.load(sys.stdin); print(d['label'])" 2>/dev/null)
CONF_RAW=$(echo $RESULT | python -c "import sys,json; d=json.load(sys.stdin); print(d['confidence'])" 2>/dev/null)
CONF_PCT=$(echo $RESULT | python -c "import sys,json; d=json.load(sys.stdin); print(f\"{d['confidence']*100:.2f}%\")" 2>/dev/null)
PROBS=$(echo $RESULT | python -c "import sys,json; d=json.load(sys.stdin); [print(f'    {k}: {v*100:.2f}%') for k,v in d['probabilities'].items()]" 2>/dev/null)

echo -e "\n  ${BOLD}ML Result:${NC}"
echo -e "  Label:      ${RED}$LABEL${NC}"
echo -e "  Confidence: ${BOLD}$CONF_PCT${NC}"
echo -e "\n  ${BOLD}All class probabilities:${NC}"
echo "$PROBS"
echo ""

echo -e "Step 2: Forwarding to response engine..."
sleep 1
curl -s -X POST "$ENGINE_URL/webhook/ml" \
  -H "Content-Type: application/json" \
  -d "{\"ml_label\":\"$LABEL\",\"ml_confidence\":$CONF_RAW,\"container_id\":\"root-pod\",\"namespace\":\"ids-system\",\"source\":\"ml\"}" > /dev/null

sleep 2
echo -e "\n${GREEN}✔ Done. Check:${NC}"
echo -e "  • Grafana  → ML Anomalies + Actions went up"
echo -e "  • Kibana   → action: KILL, reason: ML classifier: privilege escalation"
echo ""
