// Command talam-agent runs the scan loop and reports findings and policy
// compliance to talam-server over Telltale (ADR-0010). It only reads the
// mesh: talam never applies a fix (ADR-0007). One agent per cluster.
package main

import (
	"context"
	"flag"
	"log/slog"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"k8s.io/client-go/discovery"
	"k8s.io/client-go/dynamic"
	"k8s.io/client-go/rest"
	"k8s.io/client-go/tools/clientcmd"

	pb "github.com/nirvanagit/talam/api/telltale/v1"
	"github.com/nirvanagit/talam/internal/agent"
	"github.com/nirvanagit/talam/internal/agent/tools"
	"github.com/nirvanagit/talam/internal/agent/traffic"
	analyzeristio "github.com/nirvanagit/talam/internal/analyzers/istio"
	collectistio "github.com/nirvanagit/talam/internal/collect/istio"
	ipolicy "github.com/nirvanagit/talam/internal/policy"
	policyistio "github.com/nirvanagit/talam/internal/policy/istio"
	"github.com/nirvanagit/talam/internal/schedule"
	"github.com/nirvanagit/talam/internal/version"
	"github.com/nirvanagit/talam/pkg/mesh"
)

func main() {
	cluster := flag.String("cluster", "", "this cluster's name, as reported to talam-server (required)")
	telltaleAddr := flag.String("telltale-address", "", "talam-server Telltale address host:port, e.g. talam-server.talam-system.svc:9443 (required)")
	telltaleCreds := flag.String("telltale-credentials", "/etc/talam/telltale", "directory holding the Telltale token and the CA bundle (ca.crt) that signs the server's certificate")
	telltaleServerName := flag.String("telltale-server-name", "", "name to verify on the server's certificate (default: the address's host)")
	kubeconfig := flag.String("kubeconfig", "", "path to kubeconfig (defaults to in-cluster, falls back to $KUBECONFIG)")
	name := flag.String("talamagent", "", "name of the TalamAgent whose status shows the connection state; empty disables that")
	scanInterval := flag.Duration("scan-interval", 30*time.Second, "how often to scan without a -scan-schedule")
	scanSchedule := flag.String("scan-schedule", "", "when to scan instead: an interval (10m) or a cron expression (\"0 6 * * *\"); it also scans at start (ADR-0019)")
	timeZone := flag.String("schedule-time-zone", "", "time zone of a cron expression, such as Europe/Berlin (default UTC)")
	toolsOn := flag.Bool("tools", true, "answer talam-server's read-only tool calls (ADR-0010)")
	toolsNamespaces := flag.String("tools-namespaces", "", "comma-separated namespaces the tools may look in (default: every namespace this cluster's findings are about)")
	toolsFollowUps := flag.Bool("tools-llm-follow-ups", false, "allow a few tool calls per incident chosen by the server's LLM")
	toolsBudget := flag.Int("tools-calls-per-minute", 60, "tool calls answered in any 60 seconds")
	telemetry := flag.Bool("telemetry", false, "read request counts from the mesh's Envoy proxies and report who calls whom (ADR-0015)")
	telemetryInterval := flag.Duration("telemetry-interval", time.Minute, "how often to read them")
	mcpNamespace := flag.String("mcp-namespace", "", "namespace whose MCPServer objects list more tools to expose; empty disables them")
	mcpCreds := flag.String("mcp-credentials", "/etc/talam/mcp", "directory with <mcpserver>/token for each MCPServer that has a Secret")
	flag.Parse()

	log := slog.New(slog.NewTextHandler(os.Stdout, nil))

	if *cluster == "" || *telltaleAddr == "" {
		log.Error("-cluster and -telltale-address are required")
		os.Exit(2)
	}

	if *scanInterval <= 0 {
		log.Error("-scan-interval must be above zero", "got", *scanInterval)
		os.Exit(2)
	}
	scans := schedule.Every(*scanInterval)
	if *scanSchedule != "" {
		var err error
		if scans, err = schedule.Parse(*scanSchedule, *timeZone, schedule.MinScan); err != nil {
			log.Error("-scan-schedule can't be used", "err", err)
			os.Exit(2)
		}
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
	var reports agent.FindingsSink = client
	var toolService *tools.Service
	if *toolsOn {
		var namespaces []string
		for _, ns := range strings.Split(*toolsNamespaces, ",") {
			if ns = strings.TrimSpace(ns); ns != "" {
				namespaces = append(namespaces, ns)
			}
		}
		toolService = tools.New(dyn, tools.Config{Namespaces: namespaces, LLMFollowUps: *toolsFollowUps, CallsPerMinute: *toolsBudget}, log)
		client.Tools, client.LLMFollowUps = toolService, *toolsFollowUps
		reports = scopedSink{client, toolService}
	}
	compliance := &agent.Compliance{Engine: policies, Sink: client, Log: log}
	client.OnPolicySet = compliance.SetPolicySet
	collector := collectistio.NewCollector(dyn, *cluster)
	if disc, err := discovery.NewDiscoveryClientForConfig(cfg); err != nil {
		log.Warn("can't ask for the Kubernetes version; it won't be reported", "err", err)
	} else {
		collector.ServerVersion = func() (string, error) {
			v, err := disc.ServerVersion()
			if err != nil {
				return "", err
			}
			return v.GitVersion, nil
		}
	}
	engine := &agent.Engine{
		Collector:  collector,
		Analyzers:  analyzeristio.All(),
		Reporter:   reports,
		Compliance: compliance,
		Inventory:  client,
		Reach:      client,
		Schedule:   scans,
		Announce:   *scanSchedule != "",
		Log:        log,
	}
	var reader *traffic.Reader
	if *telemetry {
		if *telemetryInterval < 10*time.Second {
			log.Error("-telemetry-interval must be at least 10s", "got", *telemetryInterval)
			os.Exit(2)
		}
		reader = &traffic.Reader{Sink: client, Interval: *telemetryInterval, Log: log}
		client.Traffic = true
		engine.Proxies, engine.ListProxies = reader.SetProxies, collector.Proxies
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	log.Info("talam-agent starting", "version", version.Version, "cluster", *cluster, "telltale", *telltaleAddr, "scans", scans.String())
	go client.Run(ctx)
	if reader != nil {
		go reader.Run(ctx)
	}
	if toolService != nil && *mcpNamespace != "" {
		proxy := &tools.Proxy{Service: toolService, Dynamic: dyn, Namespace: *mcpNamespace, CredentialsDir: *mcpCreds, Log: log}
		go proxy.Run(ctx, 30*time.Second)
	}
	if *name != "" {
		status := &agent.StatusReporter{Dynamic: dyn, Name: *name, State: client.State, Log: log}
		go status.Run(ctx, 5*time.Second)
	}
	engine.Run(ctx)
}

// scopedSink tells the tools what the latest findings are about before the
// server can see them, so a call about a new incident isn't refused.
type scopedSink struct {
	next  agent.FindingsSink
	tools *tools.Service
}

func (s scopedSink) SubmitFindings(r *pb.FindingsReport) {
	s.tools.SetFindings(r)
	s.next.SubmitFindings(r)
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
