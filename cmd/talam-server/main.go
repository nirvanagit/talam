// Command talam-server runs the Telltale endpoint agents connect to
// (ADR-0010), the LLM gateway, the remediation broker, and the REST API and
// console described in docs/components/server/README.md.
package main

import (
	"context"
	"flag"
	"log/slog"
	"net"
	"net/http"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"syscall"
	"time"

	"google.golang.org/grpc"

	"k8s.io/client-go/dynamic"
	"k8s.io/client-go/kubernetes"
	"k8s.io/client-go/rest"
	"k8s.io/client-go/tools/clientcmd"

	telltalev1 "github.com/nirvanagit/talam/api/telltale/v1"
	"github.com/nirvanagit/talam/internal/server"
	"github.com/nirvanagit/talam/internal/server/enrich"
	"github.com/nirvanagit/talam/internal/server/llm"
	"github.com/nirvanagit/talam/internal/server/mcp"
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
	flag.Parse()

	log := slog.New(slog.NewTextHandler(os.Stdout, nil))
	log.Info("talam-server starting", "version", version.Version)

	store, err := server.NewStore(*storePath)
	if err != nil {
		log.Error("failed to load store", "err", err)
		os.Exit(1)
	}

	fallback := defaultFallbackProvider(log)
	resolver := llm.NewBindingResolver(nil, nil, *bindingNamespace, *bindingName, fallback, log)
	mcpRegistry := mcp.NewRegistry(nil, nil, *bindingNamespace, log)
	policies := server.NewPolicyRegistry(nil, *bindingNamespace, log)

	if cfg, err := loadKubeConfig(*kubeconfig); err != nil {
		log.Warn("no Kubernetes config available; ModelBinding/MCPServer/TalamPolicy CRDs disabled, using env/CLI provider only", "err", err)
		policies.Set(nil) // no Kubernetes, so no TalamPolicy objects: known to be empty
	} else {
		dyn, derr := dynamic.NewForConfig(cfg)
		core, cerr := kubernetes.NewForConfig(cfg)
		if derr != nil || cerr != nil {
			log.Warn("failed to build Kubernetes clients; ModelBinding/MCPServer/TalamPolicy CRDs disabled", "err", firstErr(derr, cerr))
			policies.Set(nil)
		} else {
			resolver.Dynamic = dyn
			resolver.Core = core
			go resolver.Start(context.Background(), 30*time.Second)
			log.Info("watching ModelBinding for LLM provider selection", "namespace", *bindingNamespace, "name", *bindingName)

			mcpRegistry.Dynamic = dyn
			mcpRegistry.Core = core
			go mcpRegistry.Start(context.Background(), 30*time.Second)
			log.Info("watching MCPServer objects for evidence enrichment (ADR-0006)", "namespace", *bindingNamespace)

			policies.Dynamic = dyn
			go policies.Start(context.Background(), 30*time.Second)
			log.Info("watching TalamPolicy objects (ADR-0011)", "namespace", *bindingNamespace)
		}
	}

	gateway := &llm.Gateway{ProviderFunc: resolver.Current, Recorder: store}
	enricher := &enrich.Enricher{Tools: mcpRegistry, Log: log, Recorder: store}
	orchestrator := &server.Orchestrator{Store: store, Gateway: gateway, Enricher: enricher, Log: log}
	tt := &server.Telltale{
		Store:          store,
		Policies:       policies,
		OnNewIncidents: func(incs []api.Incident) { orchestrator.Handle(context.Background(), incs) },
		Log:            log,
		Config:         server.TelltaleConfig{MaxStreamAge: *maxStreamAge},
	}
	tt.Tokens = &telltale.TokenWatcher{Dir: *tokensDir, Log: log, OnChange: tt.TokensChanged}
	srv := &server.Server{Store: store, Orchestrator: orchestrator, Resolver: resolver, Policies: policies, Telltale: tt, Log: log}

	httpServer := &http.Server{Addr: *addr, Handler: srv.Routes()}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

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
	flushed := make(chan struct{})
	go func() {
		store.StartFlusher(ctx, 5*time.Second)
		close(flushed)
	}()

	go func() {
		log.Info("talam-server listening", "addr", *addr, "provider", resolver.Current().Name())
		if err := httpServer.ListenAndServe(); err != nil && err != http.ErrServerClosed {
			log.Error("http server failed", "err", err)
			os.Exit(1)
		}
	}()

	<-ctx.Done()
	log.Info("shutting down")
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
	shutdownCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	_ = httpServer.Shutdown(shutdownCtx)
	mcpRegistry.Close()
	<-flushed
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
