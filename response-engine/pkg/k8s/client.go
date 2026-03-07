// response-engine/pkg/k8s/client.go
//
// Thin wrapper around the Kubernetes clientset.
// Provides a single injectable dependency used by the responder.

package k8sclient

import (
	"k8s.io/client-go/kubernetes"
	corev1typed "k8s.io/client-go/kubernetes/typed/core/v1"
	networkingv1typed "k8s.io/client-go/kubernetes/typed/networking/v1"
	"go.uber.org/zap"
)

// Client wraps kubernetes.Interface and exposes typed sub-clients.
type Client struct {
	cs  kubernetes.Interface
	log *zap.SugaredLogger
}

// New returns a new Client backed by the given clientset.
func New(cs kubernetes.Interface, log *zap.SugaredLogger) *Client {
	return &Client{cs: cs, log: log}
}

// CoreV1 returns the typed CoreV1 client.
func (c *Client) CoreV1() corev1typed.CoreV1Interface {
	return c.cs.CoreV1()
}

// NetworkingV1 returns the typed NetworkingV1 client.
func (c *Client) NetworkingV1() networkingv1typed.NetworkingV1Interface {
	return c.cs.NetworkingV1()
}
