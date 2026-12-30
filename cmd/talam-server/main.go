// Command talam-server runs the Telltale endpoint agents connect to
// (ADR-0010), the LLM gateway, the remediation broker, and the REST API and
// console described in docs/components/server/README.md.
package main

import (
	"context"
	"crypto/rand"
	"crypto/tls"
	"encoding/hex"
	"flag"
	"log/slog"
	"net"
	"net/http"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"google.golang.org/grpc"

	"k8s.io/client-go/dynamic"
	"k8s.io/client-go/kubernetes"
	"k8s.io/client-go/rest"
	"k8s.io/client-go/tools/clientcmd"

	telltalev1 "github.com/nirvanagit/talam/api/telltale/v1"
	"github.com/nirvanagit/talam/internal/apiauth"
	"github.com/nirvanagit/talam/internal/leader"
	"github.com/nirvanagit/talam/internal/schedule"
	"github.com/nirvanagit/talam/internal/server"
	"github.com/nirvanagit/talam/internal/server/advisories"
	"github.com/nirvanagit/talam/internal/server/alerts"
	"github.com/nirvanagit/talam/internal/server/enrich"
	"github.com/nirvanagit/talam/internal/server/llm"
	"github.com/nirvanagit/talam/internal/server/threatfox"
	"github.com/nirvanagit/talam/internal/telltale"
	"github.com/nirvanagit/talam/internal/version"
	"github.com/nirvanagit/talam/pkg/api"
)

func main() {
	addr := flag.String("addr", ":8443", "REST API and console listen address")
	telltaleAddr := flag.String("telltale-addr", ":9443", "Telltale (agent gRPC over TLS) listen address; empty disables it")
	telltaleTLS := flag.String("telltale-tls-dir", "/etc/talam/telltale-tls", "directory holding the Telltale server certificate (tls.crt, tls.key); re-read when it changes")
	tokensDir := flag.String("agent-tokens-dir", "/etc/talam/agent-tokens", "directory with one file per cluster listing its accepted token hashes (sha256:<hex>); re-read when it changes")
	maxStreamAge := flag.Duration("telltale-max-stream-age", 30*time.Minute, "end each agent stream after this long (±10%), so revoked tokens stop working within this bound")
	storePath := flag.String("store", "talam-server-store.json", "path to the JSON history store (empty disables persistence)")
	kubeconfig := flag.String("kubeconfig", "", "path to kubeconfig for ModelBinding/Secret lookups (defaults to in-cluster, falls back to $KUBECONFIG)")
	bindingNamespace := flag.String("model-binding-namespace", "talam-system", "namespace to look up the ModelBinding in")
	bindingName := flag.String("model-binding-name", "default", "name of the ModelBinding to watch")
	restTLS := flag.String("tls-dir", "", "directory holding the REST API and console certificate (tls.crt, tls.key); default: -telltale-tls-dir")
	callsPerDay := flag.Int("llm-calls-per-day", llm.DefaultCallsPerDay, "most LLM calls in a day if the ModelBinding sets no callsPerDay; 0 makes none (ADR-0019)")
	apiTokensDir := flag.String("api-tokens-dir", "/etc/talam/api-tokens", "directory with one file per REST API principal (roles, clusters, token hashes); re-read when it changes")
	healthAddr := flag.String("health-addr", ":8081", "plain HTTP address for /healthz, /readyz and /metrics")
	leaderElect := flag.Bool("leader-elect", false, "elect one active replica with a Lease; required when more than one replica shares a store")
	leaseNamespace := flag.String("leader-elect-namespace", "talam-system", "namespace of the Lease")
	watchAdvisories := flag.Bool("advisories", true, "read published Istio and Kubernetes vulnerabilities, CISA's known exploited ones and EPSS scores (ADR-0013, ADR-0017); nothing about the fleet is sent")
	advisoryInterval := flag.Duration("advisories-interval", 6*time.Hour, "how often to read them")
	advisorySchedule := flag.String("advisories-schedule", "", "when to read them instead: an interval (12h) or a cron expression (\"0 6 * * *\"); they are also read at start (ADR-0019)")
	timeZone := flag.String("schedule-time-zone", "", "time zone of the cron expressions in -advisories-schedule and -threatfox-schedule, such as Europe/Berlin (default UTC)")
	istioIndex := flag.String("advisories-istio-index-url", advisories.DefaultIstioIndex, "list of Istio's bulletins, as GitHub's git trees API returns it")
	istioFiles := flag.String("advisories-istio-files-url", advisories.DefaultIstioFiles, "directory the listed bulletins are read from")
	kevURL := flag.String("advisories-kev-url", advisories.DefaultKEV, "CISA's known exploited vulnerabilities, JSON")
	kubeCVEURL := flag.String("advisories-kubernetes-url", advisories.DefaultKubernetes, "the Kubernetes project's CVE feed, JSON (ADR-0017); empty turns it off")
	threatFoxKey := flag.String("threatfox-key-file", "/etc/talam/threatfox/key", "file with your ThreatFox key (ADR-0018). With one, calls to the outside are compared with ThreatFox's list; no address is sent. Without one, it is off")
	threatFoxURL := flag.String("threatfox-url", threatfox.DefaultURL, "ThreatFox's full list, zipped CSV; {key} stands for the key, and a mirror without {key} needs none")
	threatFoxInterval := flag.Duration("threatfox-interval", 6*time.Hour, "how often to read it")
	threatFoxSchedule := flag.String("threatfox-schedule", "", "when to read it instead, as in -advisories-schedule")
	epssURL := flag.String("advisories-epss-url", advisories.DefaultEPSS, "FIRST's EPSS scores of all CVEs, gzipped CSV (ADR-0017); empty turns them off")
	trafficLearning := flag.Duration("traffic-learning", 7*24*time.Hour, "how long a cluster's calls are learned before a new one is recorded as unusual (ADR-0015)")
	alertsDir := flag.String("alerts-dir", "/etc/talam/alerts", "directory with one file per alert destination (ADR-0016); re-read when it changes; without it no alert is sent")
	consoleURL := flag.String("console-url", "", "https:// address people open the console at, for links in alerts")
	testAlert := flag.String("test-alert", "", "send a test alert to this destination of -alerts-dir, then exit")
	flag.Parse()

	log := slog.New(slog.NewTextHandler(os.Stdout, nil))
	log.Info("talam-server starting", "version", version.Version)

	if *consoleURL != "" && !strings.HasPrefix(*consoleURL, "https://") {
		log.Error("-console-url must start with https://")
		os.Exit(1)
	}
	if *callsPerDay < 0 {
		log.Error("-llm-calls-per-day can't be negative")
		os.Exit(1)
	}
	// Before the leader election, so that a mistake shows on a standby too.
	var advisoryTimes schedule.Schedule
	if *watchAdvisories {
		advisoryTimes = readTimes(log, "advisories", *advisoryInterval, *advisorySchedule, *timeZone, time.Minute)
	}
	threatFoxTimes := readTimes(log, "threatfox", *threatFoxInterval, *threatFoxSchedule, *timeZone, 5*time.Minute)
	if *testAlert != "" {
		if err := alerts.Test(context.Background(), *alertsDir, *testAlert, *consoleURL); err != nil {
			log.Error("the test alert wasn't sent", "destination", *testAlert, "err", err)
			os.Exit(1)
		}
		log.Info("the destination accepted the test alert", "destination", *testAlert)
		return
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	kubeCfg, kubeErr := loadKubeConfig(*kubeconfig)

	health := &server.Health{}
	healthServer := &http.Server{Addr: *healthAddr, Handler: health.Routes(), ReadHeaderTimeout: 10 * time.Second}
	go func() {
		if err := healthServer.ListenAndServe(); err != nil && err != http.ErrServerClosed {
			log.Error("health server failed", "err", err)
			os.Exit(1)
		}
	}()

	// Only the leader reads or writes the store and accepts connections. A
	// standby waits here: it listens on neither port and isn't ready, so the
	// Service sends agents and callers to the leader.
	var elector *leader.Elector
	if *leaderElect {
		if kubeErr != nil {
			log.Error("-leader-elect needs Kubernetes access", "err", kubeErr)
			os.Exit(1)
		}
		elector = joinElection(kubeCfg, *leaseNamespace, log)
		// Not ctx: the lease must be renewed until the last write is done.
		go elector.Run(context.Background())
		log.Info("leader election: waiting for the lease", "namespace", *leaseNamespace, "lease", leaseName)
		select {
		case <-elector.Won():
			log.Info("leader election: this replica is the leader")
		case <-ctx.Done():
			return
		}
		go func() {
			<-elector.Lost()
			// Exit rather than clean up: another replica may already own the
			// store. Lost isn't closed by the Release of a normal shutdown.
			log.Error("leader election: lost the lease; exiting")
			os.Exit(1)
		}()
	}

	store, err := server.NewStore(*storePath)
	if err != nil {
		log.Error("failed to load store", "err", err)
		os.Exit(1)
	}
	if elector != nil {
		store.SetGuard(elector.Guard)
	}

	fallback := defaultFallbackProvider(log)
	resolver := llm.NewBindingResolver(nil, nil, *bindingNamespace, *bindingName, fallback, log)
	resolver.CallsPerDay = *callsPerDay
	policies := server.NewPolicyRegistry(nil, *bindingNamespace, log)

	if kubeErr != nil {
		log.Warn("no Kubernetes config available; ModelBinding/TalamPolicy CRDs disabled, using env/CLI provider only", "err", kubeErr)
		policies.Set(nil) // no Kubernetes, so no TalamPolicy objects: known to be empty
	} else {
		dyn, derr := dynamic.NewForConfig(kubeCfg)
		core, cerr := kubernetes.NewForConfig(kubeCfg)
		if derr != nil || cerr != nil {
			log.Warn("failed to build Kubernetes clients; ModelBinding/TalamPolicy CRDs disabled", "err", firstErr(derr, cerr))
			policies.Set(nil)
		} else {
			resolver.Dynamic = dyn
			resolver.Core = core
			resolver.OnChange = func() { store.RestartLLMRetries(time.Now()) }
			go resolver.Start(context.Background(), 30*time.Second)
			log.Info("watching ModelBinding for LLM provider selection", "namespace", *bindingNamespace, "name", *bindingName)

			policies.Dynamic = dyn
			go policies.Start(context.Background(), 30*time.Second)
			log.Info("watching TalamPolicy objects (ADR-0011)", "namespace", *bindingNamespace)
		}
	}

	store.ResumeLLMRetries(time.Now())
	gateway := &llm.Gateway{ProviderFunc: resolver.Current, Recorder: store, Budget: func(leave int) error {
		l, known := resolver.Limits()
		if !known {
			return llm.ErrLimit
		}
		return store.TakeLLMCall(l, leave, time.Now())
	}}
	enricher := &enrich.Enricher{Planner: gateway, Log: log, Recorder: store}
	orchestrator := &server.Orchestrator{Store: store, Gateway: gateway, Enricher: enricher, Log: log, Limits: resolver.Limits}
	tt := &server.Telltale{
		Store:          store,
		Policies:       policies,
		OnNewIncidents: func(incs []api.Incident) { orchestrator.Handle(context.Background(), incs) },
		Log:            log,
		Config:         server.TelltaleConfig{MaxStreamAge: *maxStreamAge, TrafficLearning: *trafficLearning},
	}
	enricher.Tools = tt // the agents' tools, over their own streams
	tt.Tokens = &telltale.TokenWatcher{Dir: *tokensDir, Log: log, OnChange: tt.TokensChanged}
	principals := &apiauth.Watcher{Dir: *apiTokensDir, Log: log}
	principals.Load()
	go principals.Run(ctx, 10*time.Second)
	srv := &server.Server{Store: store, Orchestrator: orchestrator, Resolver: resolver, Policies: policies, Telltale: tt, Log: log,
		Auth: &server.Auth{Principals: principals.Current}, WatchingAdvisories: *watchAdvisories}
	if *watchAdvisories {
		watcher := &advisories.Watcher{Store: store, Log: log, Schedule: advisoryTimes,
			IstioIndex: *istioIndex, IstioFiles: *istioFiles, KEV: *kevURL, Kubernetes: *kubeCVEURL, EPSS: *epssURL}
		go watcher.Run(ctx)
	}

	srv.ThreatFox = &threatfox.Reader{URL: *threatFoxURL, KeyFile: *threatFoxKey, Schedule: threatFoxTimes, Log: log, OnList: store.SetThreats}
	go srv.ThreatFox.Run(ctx)

	// The REST API and console are HTTPS only: callers send bearer tokens.
	if *restTLS == "" {
		*restTLS = *telltaleTLS
	}
	restCerts := &telltale.CertReloader{
		CertPath: filepath.Join(*restTLS, telltale.TLSCertFile),
		KeyPath:  filepath.Join(*restTLS, telltale.TLSKeyFile),
	}
	if _, err := restCerts.GetCertificate(nil); err != nil {
		log.Warn("no REST API certificate yet; HTTPS handshakes fail until it exists", "err", err)
	}
	httpServer := &http.Server{
		Addr: *addr, Handler: srv.Routes(), ReadHeaderTimeout: 10 * time.Second, IdleTimeout: 2 * time.Minute,
		// Anyone who can reach the port can open a connection; none may hold a
		// request open.
		ReadTimeout: 30 * time.Second, WriteTimeout: time.Minute,
		TLSConfig: &tls.Config{MinVersion: tls.VersionTLS12, GetCertificate: restCerts.GetCertificate},
		ErrorLog:  slog.NewLogLogger(log.Handler(), slog.LevelDebug), // handshake noise from scanners and probes
	}

	var grpcServer *grpc.Server
	if *telltaleAddr != "" {
		tt.Tokens.Load()
		go tt.Tokens.Run(ctx, 10*time.Second)
		certs := &telltale.CertReloader{
			CertPath: filepath.Join(*telltaleTLS, telltale.TLSCertFile),
			KeyPath:  filepath.Join(*telltaleTLS, telltale.TLSKeyFile),
		}
		if _, err := certs.GetCertificate(nil); err != nil {
			// Not fatal: the Secret may be created after the server starts.
			// Handshakes fail until it exists; there's no plaintext fallback.
			log.Warn("telltale: no server certificate yet; agents can't connect until it exists", "err", err)
		}
		go certs.WatchExpiry(ctx, log, time.Hour)
		srv.TelltaleCert = certs
		lis, err := net.Listen("tcp", *telltaleAddr)
		if err != nil {
			log.Error("telltale listen failed", "addr", *telltaleAddr, "err", err)
			os.Exit(1)
		}
		grpcServer = grpc.NewServer(tt.ServerOptions(certs)...)
		telltalev1.RegisterTelltaleServer(grpcServer, tt)
		go func() {
			log.Info("telltale listening (TLS only)", "addr", *telltaleAddr)
			if err := grpcServer.Serve(lis); err != nil {
				log.Error("telltale server failed", "err", err)
				os.Exit(1)
			}
		}()
	} else {
		log.Warn("telltale disabled (-telltale-addr is empty): no agent can report")
	}
	go orchestrator.RunRetries(ctx)
	go srv.RunDiagnoses(ctx)
	srv.Notifier = &alerts.Notifier{Dir: *alertsDir, Store: store, Snapshot: srv.AlertSnapshot, ConsoleURL: *consoleURL, Log: log}
	notified := make(chan struct{})
	go func() {
		srv.Notifier.Run(ctx)
		close(notified)
	}()
	flushed := make(chan struct{})
	go func() {
		store.StartFlusher(ctx, 5*time.Second)
		close(flushed)
	}()

	go func() {
		log.Info("talam-server listening (HTTPS only)", "addr", *addr, "provider", resolver.Current().Name())
		if err := httpServer.ListenAndServeTLS("", ""); err != nil && err != http.ErrServerClosed {
			log.Error("http server failed", "err", err)
			os.Exit(1)
		}
	}()

	health.ThreatFox = srv.ThreatFox
	health.LLM = func() api.LLMStatus { return orchestrator.LLMStatus(time.Now(), func(string) bool { return true }) }
	health.SetLeading(store, tt)

	<-ctx.Done()
	log.Info("shutting down")
	health.SetLeading(nil, nil)
	if grpcServer != nil {
		// Every stream says Goodbye, then GracefulStop sends HTTP/2 GOAWAY
		// and waits for the handlers to return.
		tt.Drain()
		stopped := make(chan struct{})
		go func() { grpcServer.GracefulStop(); close(stopped) }()
		select {
		case <-stopped:
		case <-time.After(5 * time.Second):
			grpcServer.Stop()
		}
	}
	// A slow client must not hold up the hand-over: requests get a few
	// seconds to finish, then their connections are cut.
	httpCtx, httpDone := context.WithTimeout(context.Background(), 3*time.Second)
	if err := httpServer.Shutdown(httpCtx); err != nil {
		log.Warn("some requests didn't finish; closing their connections", "err", err)
		_ = httpServer.Close()
	}
	httpDone()
	<-flushed
	<-notified // it stops at once, and records what was delivered
	// The last write. Anything still running, such as an explanation waiting
	// for the LLM, can't write after this, so a standby may take over.
	store.Close()
	if elector != nil {
		releaseCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		if err := elector.Release(releaseCtx); err != nil {
			log.Warn("leader election: couldn't release the lease; a standby takes over when it expires", "err", err)
		}
	}
}

// readTimes is when a source is read: on its -NAME-schedule if it has one,
// else every -NAME-interval. It exits if that can't be used.
func readTimes(log *slog.Logger, name string, interval time.Duration, text, timeZone string, atLeast time.Duration) schedule.Schedule {
	if text == "" {
		if interval < atLeast {
			log.Error("-"+name+"-interval must be at least "+atLeast.String(), "got", interval)
			os.Exit(1)
		}
		return schedule.Every(interval)
	}
	s, err := schedule.Parse(text, timeZone, atLeast)
	if err != nil {
		log.Error("-"+name+"-schedule can't be used", "err", err)
		os.Exit(1)
	}
	log.Info("reading on a schedule", "source", name, "schedule", s.String(), "next", s.Next(time.Now()))
	return s
}

const leaseName = "talam-server"

func joinElection(cfg *rest.Config, namespace string, log *slog.Logger) *leader.Elector {
	client, err := kubernetes.NewForConfig(cfg)
	if err != nil {
		log.Error("leader election: building the Kubernetes client failed", "err", err)
		os.Exit(1)
	}
	host, _ := os.Hostname() // the pod's name
	id := make([]byte, 4)
	_, _ = rand.Read(id)
	e, err := leader.New(leader.Config{
		Client: client, Namespace: namespace, Name: leaseName, Log: log,
		// A restarted container has its pod's name but isn't the same process.
		Identity: host + "_" + hex.EncodeToString(id),
	})
	if err != nil {
		log.Error("leader election: configuration refused", "err", err)
		os.Exit(1)
	}
	return e
}

// defaultFallbackProvider picks claude-cli when there's no API key but a
// local claude binary exists (laptop/dev convenience), otherwise Anthropic.
func defaultFallbackProvider(log *slog.Logger) llm.Provider {
	if os.Getenv("ANTHROPIC_API_KEY") != "" {
		return llm.NewAnthropic()
	}
	if _, err := exec.LookPath("claude"); err == nil {
		log.Info("no ANTHROPIC_API_KEY set; falling back to local claude CLI")
		return llm.NewClaudeCLI()
	}
	log.Warn("no ANTHROPIC_API_KEY and no claude CLI found; LLM calls will fail until a ModelBinding or credential is provided")
	return llm.NewAnthropic()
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

func firstErr(errs ...error) error {
	for _, e := range errs {
		if e != nil {
			return e
		}
	}
	return nil
}
