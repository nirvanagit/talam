// Command talam-agent runs the scan loop, sends findings and compliance to
// talam-server over Telltale (ADR-0010), and runs the CRD-native
// remediation pipeline described in docs/components/agent/README.md and
// ADR-0005.
// talam-agent never applies a remediation itself — it only exposes findings
// and proposals for an external system to act on, and relays that system's
// outcome back to talam-server (ADR-0007). One agent per cluster.
package main

import (
	"context"
	"flag"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"k8s.io/client-go/dynamic"
	"k8s.io/client-go/rest"
	"k8s.io/client-go/tools/clientcmd"

	"github.com/nirvanagit/talam/internal/agent"
	analyzeristio "github.com/nirvanagit/talam/internal/analyzers/istio"
	collectistio "github.com/nirvanagit/talam/internal/collect/istio"
	ipolicy "github.com/nirvanagit/talam/internal/policy"
	policyistio "github.com/nirvanagit/talam/internal/policy/istio"
	"github.com/nirvanagit/talam/internal/version"
	"github.com/nirvanagit/talam/pkg/mesh"
)

func main() {
	cluster := flag.String("cluster", "", "this cluster's name, as reported to talam-server (required)")
	serverURL := flag.String("server", "", "talam-server REST base URL, e.g. http://talam-server:8443; used only to mirror MeshIncident/MeshResolution (required)")
	telltaleAddr := flag.String("telltale-address", "", "talam-server Telltale address host:port, e.g. talam-server.talam-system.svc:9443 (required)")
	telltaleCreds := flag.String("telltale-credentials", "/etc/talam/telltale", "directory holding the Telltale token and the CA bundle (ca.crt) that signs the server's certificate")
	telltaleServerName := flag.String("telltale-server-name", "", "name to verify on the server's certificate (default: the address's host)")
	kubeconfig := flag.String("kubeconfig", "", "path to kubeconfig (defaults to in-cluster, falls back to $KUBECONFIG)")
	namespace := flag.String("namespace", "talam-system", "namespace to create/reconcile MeshIncident and MeshResolution objects in")
	scanInterval := flag.Duration("scan-interval", 30*time.Second, "how often to scan; docs default 5m, shorter locally for fast demo feedback")
	syncInterval := flag.Duration("sync-interval", 15*time.Second, "how often to sync MeshIncident/MeshResolution from talam-server (ADR-0005)")
	reconcileInterval := flag.Duration("reconcile-interval", 5*time.Second, "how often to relay externally-reported MeshResolution outcomes and roll up MeshIncident completeness")
	flag.Parse()

	log := slog.New(slog.NewTextHandler(os.Stdout, nil))

	if *cluster == "" || *serverURL == "" || *telltaleAddr == "" {
		log.Error("-cluster, -server and -telltale-address are required")
		os.Exit(2)
	}

	cfg, err := loadKubeConfig(*kubeconfig)
	if err != nil {
		log.Error("failed to load kubeconfig", "err", err)
		os.Exit(1)
	}
	dyn, err := dynamic.NewForConfig(cfg)
	if err != nil {
		log.Error("failed to build dynamic client", "err", err)
		os.Exit(1)
	}
	httpClient := &http.Client{Timeout: 30 * time.Second}

	policies := ipolicy.NewEngine(policyistio.All()...)
	client := &agent.TelltaleClient{
		Address:        *telltaleAddr,
		ServerName:     *telltaleServerName,
		CredentialsDir: *telltaleCreds,
		Cluster:        *cluster,
		AgentVersion:   version.Version,
		MeshBackend:    string(mesh.BackendIstio),
		Checks:         policies.CheckIDs(),
		Log:            log,
	}
	compliance := &agent.Compliance{Engine: policies, Sink: client, Log: log}
	client.OnPolicySet = compliance.SetPolicySet
	engine := &agent.Engine{
		Collector:  collectistio.NewCollector(dyn, *cluster),
		Analyzers:  analyzeristio.All(),
		Reporter:   client,
		Compliance: compliance,
		Interval:   *scanInterval,
		Log:        log,
	}
	sync := &agent.CRDSync{
		ServerURL: *serverURL,
		Cluster:   *cluster,
		Namespace: *namespace,
		Dynamic:   dyn,
		Client:    httpClient,
		Log:       log,
	}
	resolutions := &agent.ResolutionReconciler{
		Namespace: *namespace,
		Dynamic:   dyn,
		OutcomeReporter: &agent.OutcomeReporter{
			ServerURL: *serverURL,
			Cluster:   *cluster,
			Client:    httpClient,
			Log:       log,
		},
		Log: log,
	}
	incidents := &agent.IncidentReconciler{Namespace: *namespace, Dynamic: dyn, Log: log}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	log.Info("talam-agent starting", "version", version.Version, "cluster", *cluster, "telltale", *telltaleAddr, "server", *serverURL, "namespace", *namespace, "scanInterval", *scanInterval)
	go client.Run(ctx)
	go sync.Run(ctx, *syncInterval)
	go resolutions.Run(ctx, *reconcileInterval)
	go incidents.Run(ctx, *reconcileInterval)
	engine.Run(ctx)
}

func loadKubeConfig(explicit string) (*rest.Config, error) {
	if explicit != "" {
		return clientcmd.BuildConfigFromFlags("", explicit)
	}
	if cfg, err := rest.InClusterConfig(); err == nil {
		return cfg, nil
	}
	if kc := os.Getenv("KUBECONFIG"); kc != "" {
		return clientcmd.BuildConfigFromFlags("", kc)
	}
	home, err := os.UserHomeDir()
	if err != nil {
		return nil, err
	}
	return clientcmd.BuildConfigFromFlags("", home+"/.kube/config")
}
