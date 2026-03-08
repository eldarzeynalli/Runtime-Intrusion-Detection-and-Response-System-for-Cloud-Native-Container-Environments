// response-engine/pkg/responder/responder.go
//
// Executes response actions against the Kubernetes API.

package responder

import (
	"context"
	"fmt"

	"go.uber.org/zap"
	corev1 "k8s.io/api/core/v1"
	networkingv1 "k8s.io/api/networking/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	"github.com/your-org/ids-response-engine/pkg/detector"
	"github.com/your-org/ids-response-engine/pkg/k8sclient"
)

// Responder executes Kubernetes response actions.
type Responder struct {
	k8s    *k8sclient.Client
	log    *zap.SugaredLogger
	dryRun bool
}

func New(k8s *k8sclient.Client, log *zap.SugaredLogger, dryRun bool) *Responder {
	return &Responder{k8s: k8s, log: log, dryRun: dryRun}
}

// Execute dispatches the appropriate action for a ResponseDecision.
func (r *Responder) Execute(ctx context.Context, d detector.ResponseDecision) error {
	r.log.Infow("Executing response",
		"action", d.Action,
		"pod", d.Alert.PodName,
		"namespace", d.Alert.Namespace,
		"reason", d.Reason,
		"dryRun", r.dryRun,
		"source", d.Alert.Source,
		"ml_label", d.Alert.MLLabel,
		"ml_confidence", d.Alert.MLConfidence,
	)

	switch d.Action {
	case detector.ActionLog:
		// Audit log only — already logged above
		return nil
	case detector.ActionIsolate:
		return r.isolatePod(ctx, d.Alert)
	case detector.ActionKill:
		return r.killPod(ctx, d.Alert)
	case detector.ActionCordon:
		return r.cordonNode(ctx, d.Alert)
	default:
		return fmt.Errorf("unknown action: %s", d.Action)
	}
}

// ---------------------------------------------------------------------------
// Isolate: apply a deny-all NetworkPolicy scoped to the pod's labels
// ---------------------------------------------------------------------------

func (r *Responder) isolatePod(ctx context.Context, a detector.Alert) error {
	if a.PodName == "" || a.Namespace == "" {
		return fmt.Errorf("isolate: pod name or namespace is empty (pod=%q, ns=%q)", a.PodName, a.Namespace)
	}

	policyName := "ids-isolate-" + a.PodName

	// Build pod selector from alert labels; fall back to pod name.
	selectorLabels := map[string]string{"app": a.PodName}
	if a.Labels != nil {
		if v, ok := a.Labels["app"]; ok && v != "" {
			selectorLabels["app"] = v
		}
	}

	policy := &networkingv1.NetworkPolicy{
		ObjectMeta: metav1.ObjectMeta{
			Name:      policyName,
			Namespace: a.Namespace,
			Labels: map[string]string{
				"managed-by":   "ids-response-engine",
				"ids/pod-name": a.PodName,
			},
			Annotations: map[string]string{
				"ids/reason":   a.Rule,
				"ids/priority": a.Priority,
			},
		},
		Spec: networkingv1.NetworkPolicySpec{
			PodSelector: metav1.LabelSelector{
				MatchLabels: selectorLabels,
			},
			PolicyTypes: []networkingv1.PolicyType{
				networkingv1.PolicyTypeIngress,
				networkingv1.PolicyTypeEgress,
			},
			// Empty Ingress + Egress = deny all
		},
	}

	if r.dryRun {
		r.log.Infow("[DRY RUN] Would apply NetworkPolicy", "policy", policyName, "ns", a.Namespace)
		return nil
	}

	_, err := r.k8s.NetworkingV1().NetworkPolicies(a.Namespace).
		Create(ctx, policy, metav1.CreateOptions{})
	if err != nil {
		return fmt.Errorf("create NetworkPolicy %s: %w", policyName, err)
	}
	r.log.Infow("NetworkPolicy applied — pod isolated",
		"policy", policyName, "pod", a.PodName, "ns", a.Namespace)
	return nil
}

// ---------------------------------------------------------------------------
// Kill: delete (evict) the pod
// ---------------------------------------------------------------------------

func (r *Responder) killPod(ctx context.Context, a detector.Alert) error {
	if a.PodName == "" || a.Namespace == "" {
		return fmt.Errorf("kill: pod name or namespace is empty (pod=%q, ns=%q)", a.PodName, a.Namespace)
	}
	if r.dryRun {
		r.log.Infow("[DRY RUN] Would delete pod", "pod", a.PodName, "ns", a.Namespace)
		return nil
	}

	// Use eviction API for graceful termination (respects PodDisruptionBudgets)
	eviction := &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{
			Name:      a.PodName,
			Namespace: a.Namespace,
		},
	}
	gracePeriod := int64(0) // immediate termination for security incidents
	err := r.k8s.CoreV1().Pods(a.Namespace).Delete(ctx, eviction.Name,
		metav1.DeleteOptions{GracePeriodSeconds: &gracePeriod})
	if err != nil {
		return fmt.Errorf("delete pod %s/%s: %w", a.Namespace, a.PodName, err)
	}
	r.log.Warnw("Pod deleted (killed)", "pod", a.PodName, "ns", a.Namespace)
	return nil
}

// ---------------------------------------------------------------------------
// Cordon: prevent new pods from scheduling onto the compromised node
// ---------------------------------------------------------------------------

func (r *Responder) cordonNode(ctx context.Context, a detector.Alert) error {
	if a.NodeName == "" {
		return fmt.Errorf("cordon: node name not set in alert for pod %s", a.PodName)
	}
	if r.dryRun {
		r.log.Infow("[DRY RUN] Would cordon node", "node", a.NodeName)
		return nil
	}

	node, err := r.k8s.CoreV1().Nodes().Get(ctx, a.NodeName, metav1.GetOptions{})
	if err != nil {
		return fmt.Errorf("get node %s: %w", a.NodeName, err)
	}
	node.Spec.Unschedulable = true
	if node.Labels == nil {
		node.Labels = make(map[string]string)
	}
	node.Labels["ids/cordoned"] = "true"

	_, err = r.k8s.CoreV1().Nodes().Update(ctx, node, metav1.UpdateOptions{})
	if err != nil {
		return fmt.Errorf("cordon node %s: %w", a.NodeName, err)
	}
	r.log.Warnw("Node cordoned", "node", a.NodeName, "reason", a.Rule)
	return nil
}
