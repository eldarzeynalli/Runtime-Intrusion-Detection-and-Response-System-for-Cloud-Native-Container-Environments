// response-engine/cmd/main.go
//
// IDS Response Engine — entry point.
//
// The response engine is a Kubernetes controller that:
//   1. Watches a custom resource (or consumes Falco webhook / ML service alerts)
//   2. Evaluates alert severity and policy rules
//   3. Executes a response action:
//       - ISOLATE : apply a deny-all NetworkPolicy to the pod's namespace/labels
//       - KILL    : delete (evict) the offending pod
//       - CORDON  : cordon the node and drain it
//       - LOG     : write to audit log without taking action (dry-run)
//
// Configuration is read from environment variables and a YAML config file.
// All actions are idempotent and logged to stdout in structured JSON.

package main

import (
	"context"
	"flag"
	"os"
	"os/signal"
	"syscall"

	"go.uber.org/zap"
	"k8s.io/client-go/kubernetes"
	"k8s.io/client-go/rest"
	"k8s.io/client-go/tools/clientcmd"

	"github.com/your-org/ids-response-engine/pkg/detector"
	"github.com/your-org/ids-response-engine/pkg/k8sclient"
	"github.com/your-org/ids-response-engine/pkg/responder"
	"github.com/your-org/ids-response-engine/pkg/server"
)

func main() {
	// ---- Flags ----
	kubeconfig := flag.String("kubeconfig", "", "Path to kubeconfig (empty = in-cluster)")
	configFile := flag.String("config", "/etc/ids/response-engine.yaml", "Policy config file")
	listenAddr := flag.String("listen", ":9000", "Webhook listener address")
	dryRun     := flag.Bool("dry-run", false, "Log actions but do not execute them")
	flag.Parse()

	// ---- Logger ----
	logger, err := zap.NewProduction()
	if err != nil {
		panic("failed to initialise logger: " + err.Error())
	}
	defer logger.Sync() //nolint:errcheck
	log := logger.Sugar()

	log.Infow("IDS Response Engine starting",
		"listen", *listenAddr,
		"config", *configFile,
		"dryRun", *dryRun,
	)

	// ---- Kubernetes client ----
	var k8sCfg *rest.Config
	if *kubeconfig != "" {
		k8sCfg, err = clientcmd.BuildConfigFromFlags("", *kubeconfig)
	} else {
		k8sCfg, err = rest.InClusterConfig()
	}
	if err != nil {
		log.Fatalw("Failed to build kubeconfig", "error", err)
	}

	clientset, err := kubernetes.NewForConfig(k8sCfg)
	if err != nil {
		log.Fatalw("Failed to create Kubernetes clientset", "error", err)
	}

	// ---- Component wiring ----
	k8sClient   := k8sclient.New(clientset, log)
	evaluator   := detector.NewEvaluator(*configFile, log)
	responderSvc := responder.New(k8sClient, log, *dryRun)

	// ---- HTTP webhook server (receives Falco + ML alerts) ----
	srv := server.New(*listenAddr, evaluator, responderSvc, log)

	// ---- Graceful shutdown ----
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, syscall.SIGINT, syscall.SIGTERM)

	go func() {
		sig := <-sigCh
		log.Infow("Received signal — shutting down", "signal", sig)
		cancel()
	}()

	if err := srv.Run(ctx); err != nil {
		log.Fatalw("Server exited with error", "error", err)
	}
	log.Info("Response engine stopped cleanly.")
}
