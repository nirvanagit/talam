package main

import (
	"bytes"
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"

	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/status"

	pb "github.com/nirvanagit/talam/api/telltale/v1"
	"github.com/nirvanagit/talam/internal/telltale"
	"github.com/nirvanagit/talam/internal/version"
)

const telltaleUsage = `talamctl telltale <command> [flags]

Credentials for the agent-to-server connection (ADR-0010):
  ca          -out DIR                      create a CA (ca.crt, ca.key) that signs the server certificate
  server-cert -ca DIR -out DIR -hosts H,... issue the server certificate (tls.crt, tls.key) for these DNS names/IPs
  token       -out FILE                     create an agent token in FILE (mode 0600); prints the hash the server stores
  hash        [-in FILE]                    print the hash of an existing token (stdin by default)

Checks:
  ping -address HOST:PORT -ca FILE -token FILE [-server-name NAME]
              connect as an agent would and print the identity the server
              derives from the token. Doesn't send reports and doesn't
              displace the cluster's running agent.`

func telltaleCmd(args []string) {
	if len(args) == 0 {
		fmt.Fprintln(os.Stderr, telltaleUsage)
		os.Exit(2)
	}
	cmd, args := args[0], args[1:]
	fs := flag.NewFlagSet("telltale "+cmd, flag.ExitOnError)
	switch cmd {
	case "ca":
		out := fs.String("out", "", "output directory")
		days := fs.Int("days", 3650, "validity in days")
		_ = fs.Parse(args)
		need(*out != "", "-out is required")
		certPEM, keyPEM, err := telltale.NewCA("talam telltale CA", time.Duration(*days)*24*time.Hour)
		fatalIf(err)
		writeNew(filepath.Join(*out, telltale.CAFile), certPEM, 0o644)
		writeNew(filepath.Join(*out, "ca.key"), keyPEM, 0o600)
		fmt.Printf("wrote %s and ca.key in %s; keep ca.key out of the cluster\n", telltale.CAFile, *out)
	case "server-cert":
		caDir := fs.String("ca", "", "directory holding ca.crt and ca.key")
		out := fs.String("out", "", "output directory")
		hosts := fs.String("hosts", "", "comma-separated DNS names and IPs the server is reached at")
		days := fs.Int("days", 365, "validity in days")
		_ = fs.Parse(args)
		need(*caDir != "" && *out != "" && *hosts != "", "-ca, -out and -hosts are required")
		caCert, err := os.ReadFile(filepath.Join(*caDir, telltale.CAFile))
		fatalIf(err)
		caKey, err := os.ReadFile(filepath.Join(*caDir, "ca.key"))
		fatalIf(err)
		certPEM, keyPEM, err := telltale.NewServerCert(caCert, caKey, splitList(*hosts), time.Duration(*days)*24*time.Hour)
		fatalIf(err)
		fatalIf(os.MkdirAll(*out, 0o700))
		fatalIf(os.WriteFile(filepath.Join(*out, telltale.TLSCertFile), certPEM, 0o644))
		fatalIf(os.WriteFile(filepath.Join(*out, telltale.TLSKeyFile), keyPEM, 0o600))
		fmt.Printf("wrote %s and %s in %s\n", telltale.TLSCertFile, telltale.TLSKeyFile, *out)
	case "token":
		out := fs.String("out", "", "file to write the token to")
		_ = fs.Parse(args)
		need(*out != "", "-out is required: the token is never printed")
		token, hash, err := telltale.NewToken()
		fatalIf(err)
		writeNew(*out, []byte(token+"\n"), 0o600)
		fmt.Println(hash)
	case "hash":
		in := fs.String("in", "", "file holding the token (default: stdin)")
		_ = fs.Parse(args)
		var raw []byte
		var err error
		if *in == "" {
			raw, err = io.ReadAll(os.Stdin)
		} else {
			raw, err = os.ReadFile(*in)
		}
		fatalIf(err)
		token := string(bytes.TrimSpace(raw))
		need(token != "", "empty token")
		fmt.Println(telltale.HashToken(token))
	case "ping":
		addr := fs.String("address", "", "server Telltale address host:port")
		ca := fs.String("ca", "", "CA bundle that signs the server certificate")
		tokenFile := fs.String("token", "", "file holding the agent token")
		serverName := fs.String("server-name", "", "name to verify on the server certificate (default: the address's host)")
		_ = fs.Parse(args)
		need(*addr != "" && *ca != "", "-address and -ca are required")
		fatalIf(ping(*addr, *ca, *tokenFile, *serverName))
	default:
		fmt.Fprintln(os.Stderr, telltaleUsage)
		os.Exit(2)
	}
}

func ping(addr, caFile, tokenFile, serverName string) error {
	caPEM, err := os.ReadFile(caFile)
	if err != nil {
		return err
	}
	tlsCfg, err := telltale.ClientTLSConfig(caPEM, serverName)
	if err != nil {
		return err
	}
	opts := []grpc.DialOption{grpc.WithTransportCredentials(credentials.NewTLS(tlsCfg))}
	if tokenFile != "" {
		raw, err := os.ReadFile(tokenFile)
		if err != nil {
			return err
		}
		opts = append(opts, grpc.WithPerRPCCredentials(pingToken(strings.TrimSpace(string(raw)))))
	}
	conn, err := grpc.NewClient(addr, opts...)
	if err != nil {
		return err
	}
	defer conn.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	stream, err := pb.NewTelltaleClient(conn).Report(ctx)
	if err != nil {
		return describe(err)
	}
	if err := stream.Send(&pb.AgentMessage{Msg: &pb.AgentMessage_Hello{Hello: &pb.Hello{
		AgentVersion: "talamctl/" + version.Version,
		Capabilities: []string{telltale.CapReport, telltale.CapProbe},
	}}}); err != nil && !errors.Is(err, io.EOF) {
		return describe(err)
	}
	m, err := stream.Recv()
	if err != nil {
		return describe(err)
	}
	w := m.GetWelcome()
	if w == nil {
		return errors.New("server did not answer with Welcome")
	}
	fmt.Printf("connected: TLS verified, token accepted\n  cluster:      %s\n  capabilities: %s\n  keepalive:    %s\n  maxReport:    %d bytes\n  ackTimeout:   %s\n",
		w.GetCluster(), strings.Join(w.GetCapabilities(), ", "), w.GetKeepaliveReportInterval().AsDuration(), w.GetMaxReportBytes(), w.GetAckTimeout().AsDuration())
	return nil
}

func describe(err error) error {
	if st, ok := status.FromError(err); ok {
		return fmt.Errorf("refused: %s: %s", st.Code(), st.Message())
	}
	return err
}

type pingToken string

func (t pingToken) GetRequestMetadata(context.Context, ...string) (map[string]string, error) {
	return map[string]string{telltale.AuthHeader: "Bearer " + string(t)}, nil
}
func (pingToken) RequireTransportSecurity() bool { return true }

// writeNew refuses to overwrite: replacing a CA or token by accident would
// lock every agent out.
func writeNew(path string, data []byte, mode os.FileMode) {
	fatalIf(os.MkdirAll(filepath.Dir(path), 0o700))
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, mode)
	if errors.Is(err, os.ErrExist) {
		fatalIf(fmt.Errorf("%s exists; refusing to overwrite it", path))
	}
	fatalIf(err)
	_, err = f.Write(data)
	fatalIf(errors.Join(err, f.Close()))
}

func splitList(s string) []string {
	var out []string
	for _, p := range strings.Split(s, ",") {
		if p = strings.TrimSpace(p); p != "" {
			out = append(out, p)
		}
	}
	return out
}

func need(ok bool, msg string) {
	if !ok {
		fmt.Fprintln(os.Stderr, "error:", msg)
		os.Exit(2)
	}
}
