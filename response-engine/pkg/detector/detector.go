// response-engine/pkg/detector/detector.go
//
// Alert evaluator: receives a raw alert (from Falco webhook or ML service),
// applies policy rules, and returns a ResponseDecision.

package detector

import (
	"encoding/json"
	"fmt"
	"os"
	"strings"

	"go.uber.org/zap"
	"gopkg.in/yaml.v3"
)

// ---------------------------------------------------------------------------
// Alert types (input)
// ---------------------------------------------------------------------------

// Alert is the canonical internal alert struct, normalised from both
// Falco webhook payloads and ML service responses.
type Alert struct {
	Source      string            `json:"source"`       // "falco" | "ml"
	Rule        string            `json:"rule"`         // Falco rule name or "ml-classifier"
	Priority    string            `json:"priority"`     // EMERGENCY|CRITICAL|ERROR|WARNING|...
	Output      string            `json:"output"`       // human-readable description
	Namespace   string            `json:"namespace"`
	PodName     string            `json:"pod_name"`
	NodeName    string            `json:"node_name"`
	ContainerID string            `json:"container_id"`
	Labels      map[string]string `json:"labels"`
	// ML-specific fields (zero-valued for Falco alerts)
	MLLabel      string  `json:"ml_label"`      // "normal"|"dos"|"probe"|"r2l"|"u2r"
	MLConfidence float64 `json:"ml_confidence"` // [0, 1]
}

// FalcoWebhookPayload is the raw JSON body sent by Falco's webhook output.
type FalcoWebhookPayload struct {
	Rule     string                 `json:"rule"`
	Output   string                 `json:"output"`
	Priority string                 `json:"priority"`
	Fields   map[string]interface{} `json:"output_fields"`
	Tags     []string               `json:"tags"`
}

// NormaliseFalcoPayload converts a raw Falco webhook payload to an Alert.
func NormaliseFalcoPayload(raw []byte) (Alert, error) {
	var p FalcoWebhookPayload
	if err := json.Unmarshal(raw, &p); err != nil {
		return Alert{}, fmt.Errorf("unmarshal falco payload: %w", err)
	}

	a := Alert{
		Source:   "falco",
		Rule:     p.Rule,
		Priority: p.Priority,
		Output:   p.Output,
	}
	if v, ok := p.Fields["k8s.ns.name"].(string); ok {
		a.Namespace = v
	}
	if v, ok := p.Fields["k8s.pod.name"].(string); ok {
		a.PodName = v
	}
	if v, ok := p.Fields["k8s.node.name"].(string); ok {
		a.NodeName = v
	}
	if v, ok := p.Fields["container.id"].(string); ok {
		a.ContainerID = v
	}
	return a, nil
}

// ---------------------------------------------------------------------------
// Response decision (output)
// ---------------------------------------------------------------------------

// Action enumerates possible automated responses.
type Action string

const (
	ActionLog     Action = "LOG"      // audit only, no pod impact
	ActionIsolate Action = "ISOLATE"  // apply deny-all NetworkPolicy
	ActionKill    Action = "KILL"     // delete / evict the pod
	ActionCordon  Action = "CORDON"   // cordon node + evict
)

// ResponseDecision is returned by the evaluator.
type ResponseDecision struct {
	Alert  Alert
	Action Action
	Reason string
}

// ---------------------------------------------------------------------------
// Policy config (YAML file)
// ---------------------------------------------------------------------------

type PolicyRule struct {
	// Match criteria (all non-empty fields must match)
	FalcoRule    string `yaml:"falco_rule"`     // substring match
	Priority     string `yaml:"priority"`       // exact match
	MLLabel      string `yaml:"ml_label"`       // "dos"|"probe"|"r2l"|"u2r"
	MLMinConf    float64 `yaml:"ml_min_conf"`   // minimum ML confidence

	// Action to take when matched
	Action string `yaml:"action"`
	Reason string `yaml:"reason"`
}

type PolicyConfig struct {
	Rules []PolicyRule `yaml:"rules"`
}

// ---------------------------------------------------------------------------
// Evaluator
// ---------------------------------------------------------------------------

type Evaluator struct {
	policy PolicyConfig
	log    *zap.SugaredLogger
}

func NewEvaluator(configPath string, log *zap.SugaredLogger) *Evaluator {
	e := &Evaluator{log: log}

	data, err := os.ReadFile(configPath)
	if err != nil {
		log.Warnw("Policy config not found — using built-in defaults", "path", configPath)
		e.policy = defaultPolicy()
		return e
	}
	if err := yaml.Unmarshal(data, &e.policy); err != nil {
		log.Errorw("Failed to parse policy config — using defaults", "error", err)
		e.policy = defaultPolicy()
	}
	log.Infow("Loaded policy", "rules", len(e.policy.Rules))
	return e
}

// Evaluate applies policy rules to an alert and returns the appropriate decision.
func (ev *Evaluator) Evaluate(a Alert) ResponseDecision {
	for _, rule := range ev.policy.Rules {
		if !ev.matches(a, rule) {
			continue
		}
		ev.log.Infow("Policy rule matched",
			"rule", rule.FalcoRule, "action", rule.Action,
			"pod", a.PodName, "ns", a.Namespace)
		return ResponseDecision{
			Alert:  a,
			Action: Action(strings.ToUpper(rule.Action)),
			Reason: rule.Reason,
		}
	}
	// Default: log only
	return ResponseDecision{Alert: a, Action: ActionLog, Reason: "no matching policy rule"}
}

func (ev *Evaluator) matches(a Alert, r PolicyRule) bool {
	if r.FalcoRule != "" && !strings.Contains(a.Rule, r.FalcoRule) {
		return false
	}
	if r.Priority != "" && !strings.EqualFold(a.Priority, r.Priority) {
		return false
	}
	if r.MLLabel != "" && !strings.EqualFold(a.MLLabel, r.MLLabel) {
		return false
	}
	if r.MLMinConf > 0 && a.MLConfidence < r.MLMinConf {
		return false
	}
	return true
}

// ---------------------------------------------------------------------------
// Default policy (used when no config file is present)
// ---------------------------------------------------------------------------

func defaultPolicy() PolicyConfig {
	return PolicyConfig{Rules: []PolicyRule{
		// --- Falco severity-based rules ---
		{
			Priority: "EMERGENCY",
			Action:   string(ActionKill),
			Reason:   "Emergency-priority Falco alert — kill pod immediately",
		},
		{
			Priority: "CRITICAL",
			Action:   string(ActionIsolate),
			Reason:   "Critical-priority Falco alert — isolate pod",
		},
		// --- NSL-KDD ML label rules ---
		// U2R: privilege escalation — highest risk, kill immediately
		{
			MLLabel:   "u2r",
			MLMinConf: 0.70,
			Action:    string(ActionKill),
			Reason:    "ML classifier: user-to-root privilege escalation detected",
		},
		// R2L: unauthorised remote access — kill pod
		{
			MLLabel:   "r2l",
			MLMinConf: 0.70,
			Action:    string(ActionKill),
			Reason:    "ML classifier: remote-to-local unauthorised access detected",
		},
		// DoS: deny-of-service — isolate to cut network but preserve evidence
		{
			MLLabel:   "dos",
			MLMinConf: 0.80,
			Action:    string(ActionIsolate),
			Reason:    "ML classifier: denial-of-service attack detected",
		},
		// Probe: reconnaissance — log and monitor; not yet destructive
		{
			MLLabel:   "probe",
			MLMinConf: 0.80,
			Action:    string(ActionLog),
			Reason:    "ML classifier: network probe/scan detected — monitoring",
		},
	}}
}
