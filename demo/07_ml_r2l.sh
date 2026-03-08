#!/usr/bin/env bash
# =============================================================================
# SCENARIO 7 — ML: Remote-to-Local Attack (R2L)
# Simulates: attacker gains unauthorised remote access to local machine
# Layer:      ML classifier (FT-Transformer)
# NSL-KDD:    guess_passwd signature (median feature profile)
# Label:      r2l  |  Confidence: ~99%
# Response:   KILL (pod deleted immediately)
# =============================================================================

RED='\033[0;31m'; GREEN='\033[0;32m'; YELLOW='\033[1;33m'
CYAN='\033[0;36m'; BOLD='\033[1m'; NC='\033[0m'

ML_URL="http://localhost:8098"
ENGINE_URL="http://localhost:9099"

echo -e "\n${CYAN}${BOLD}══════════════════════════════════════════${NC}"
echo -e "${CYAN}${BOLD}  SCENARIO 7 — ML: Remote-to-Local (R2L)${NC}"
echo -e "${CYAN}${BOLD}══════════════════════════════════════════${NC}"
echo ""
echo -e "${BOLD}Real-world meaning:${NC}"
echo -e "  An attacker on the internet exploits a vulnerability"
echo -e "  (e.g. FTP write access, IMAP exploit, password guessing)"
echo -e "  to gain a local shell on the target machine."
echo -e "  This is the 'initial access' phase of an attack."
echo ""
echo -e "${BOLD}Detection layer:${NC}  ML classifier"
echo -e "${BOLD}Signature:${NC}        Failed logins, telnet, rerror_rate=1.0, small bytes"
echo -e "${BOLD}Expected label:${NC}   ${RED}r2l${NC} (~99% confidence)"
echo -e "${BOLD}Expected response:${NC} KILL — unauthorised access confirmed, terminate"
echo ""
echo -e "Step 1: Sending R2L traffic features to ML model..."
sleep 2

RESULT=$(curl -s -X POST "$ML_URL/classify" \
  -H "Content-Type: application/json" \
  -d '{"features":{"duration":0,"protocol_type":"tcp","service":"telnet","flag":"SF","src_bytes":126,"dst_bytes":179,"land":0,"wrong_fragment":0,"urgent":0,"hot":1,"num_failed_logins":1,"logged_in":0,"num_compromised":0,"root_shell":0,"su_attempted":0,"num_root":0,"num_file_creations":0,"num_shells":0,"num_access_files":0,"num_outbound_cmds":0,"is_host_login":0,"is_guest_login":0,"count":2,"srv_count":2,"serror_rate":0.0,"srv_serror_rate":0.0,"rerror_rate":1.0,"srv_rerror_rate":1.0,"same_srv_rate":1.0,"diff_srv_rate":0.0,"srv_diff_host_rate":0.0,"dst_host_count":26,"dst_host_srv_count":26,"dst_host_same_srv_rate":1.0,"dst_host_diff_srv_rate":0.0,"dst_host_same_src_port_rate":0.0,"dst_host_srv_diff_host_rate":0.0,"dst_host_serror_rate":0.06,"dst_host_srv_serror_rate":0.0,"dst_host_rerror_rate":0.94,"dst_host_srv_rerror_rate":1.0},"src_ip":"192.168.1.200","dst_ip":"10.0.0.5","dst_port":23,"container_id":"ftp-service-pod"}')

LABEL=$(echo $RESULT | python -c "import sys,json; d=json.load(sys.stdin); print(d['label'])" 2>/dev/null)
CONF_RAW=$(echo $RESULT | python -c "import sys,json; d=json.load(sys.stdin); print(d['confidence'])" 2>/dev/null)
CONF_PCT=$(echo $RESULT | python -c "import sys,json; d=json.load(sys.stdin); print(f\"{d['confidence']*100:.2f}%\")" 2>/dev/null)

echo -e "\n  ${BOLD}ML Result:${NC}"
echo -e "  Label:      ${RED}$LABEL${NC}"
echo -e "  Confidence: ${BOLD}$CONF_PCT${NC}"
echo ""

echo -e "Step 2: Forwarding to response engine..."
sleep 1
curl -s -X POST "$ENGINE_URL/webhook/ml" \
  -H "Content-Type: application/json" \
  -d "{\"ml_label\":\"$LABEL\",\"ml_confidence\":$CONF_RAW,\"container_id\":\"ftp-service-pod\",\"namespace\":\"ids-system\",\"source\":\"ml\"}" > /dev/null

sleep 2
echo -e "\n${GREEN}✔ Done. Check:${NC}"
echo -e "  • Grafana  → ML Anomalies + Actions went up"
echo -e "  • Kibana   → action: KILL, reason: ML classifier: remote-to-local"
echo -e "  ${YELLOW}Note: This demo uses a guess_passwd pattern (known subtype).${NC}"
echo -e "  ${YELLOW}On the full test set, R2L recall is ~20% because the test${NC}"
echo -e "  ${YELLOW}set contains novel attack subtypes not seen during training.${NC}"
echo ""
