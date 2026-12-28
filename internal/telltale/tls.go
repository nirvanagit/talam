package telltale

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"fmt"
	"log/slog"
	"math/big"
	"net"
	"os"
	"sync"
	"time"
)

// TLS is mandatory on Telltale (ADR-0010): a bearer token over plaintext can
// be sniffed and replayed, and an agent that can't verify the server could
// be driven by a fake one. Both ends are talam, so TLS 1.3 only.
const minTLSVersion = tls.VersionTLS13

// File names inside the mounted Secrets.
const (
	TLSCertFile = "tls.crt"
	TLSKeyFile  = "tls.key"
	CAFile      = "ca.crt"
	TokenFile   = "token"
)

// CertReloader serves the server certificate from files, re-reading them
// when they change, so a rotated certificate (a Secret update) is picked up
// without a restart. A missing or invalid certificate fails the handshake;
// there is never a plaintext fallback.
type CertReloader struct {
	CertPath, KeyPath string

	mu      sync.Mutex
	cert    *tls.Certificate
	certRaw []byte
	keyRaw  []byte
	checked time.Time
}

// recheckEvery bounds how often the files are re-read.
const recheckEvery = 10 * time.Second

func (r *CertReloader) GetCertificate(*tls.ClientHelloInfo) (*tls.Certificate, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.cert != nil && time.Since(r.checked) < recheckEvery {
		return r.cert, nil
	}
	r.checked = time.Now()
	certRaw, err1 := os.ReadFile(r.CertPath)
	keyRaw, err2 := os.ReadFile(r.KeyPath)
	if err := errors.Join(err1, err2); err != nil {
		if r.cert != nil {
			return r.cert, nil // keep serving the last good one during a Secret update
		}
		return nil, fmt.Errorf("telltale server certificate not available: %w", err)
	}
	if r.cert != nil && bytes.Equal(certRaw, r.certRaw) && bytes.Equal(keyRaw, r.keyRaw) {
		return r.cert, nil
	}
	cert, err := tls.X509KeyPair(certRaw, keyRaw)
	if err != nil {
		if r.cert != nil {
			return r.cert, nil
		}
		return nil, fmt.Errorf("telltale server certificate invalid: %w", err)
	}
	r.cert, r.certRaw, r.keyRaw = &cert, certRaw, keyRaw
	return r.cert, nil
}

// ExpiryWarning is how long before its expiry WatchExpiry starts warning
// about the server certificate. Every agent is locked out once it expires.
const ExpiryWarning = 30 * 24 * time.Hour

// NotAfter returns when the certificate being served expires, and false if
// there is none.
func (r *CertReloader) NotAfter() (time.Time, bool) {
	cert, err := r.GetCertificate(nil)
	if err != nil || cert.Leaf == nil {
		return time.Time{}, false
	}
	return cert.Leaf.NotAfter, true
}

// WatchExpiry logs the expiry of each certificate it finds, and a warning
// every interval while the current one expires within ExpiryWarning (or has
// expired). It returns when ctx is done.
func (r *CertReloader) WatchExpiry(ctx context.Context, log *slog.Logger, interval time.Duration) {
	var logged time.Time
	check := func() {
		notAfter, ok := r.NotAfter()
		if !ok {
			return
		}
		if !notAfter.Equal(logged) {
			logged = notAfter
			log.Info("telltale: serving certificate", "notAfter", notAfter)
		}
		if left := time.Until(notAfter); left < ExpiryWarning {
			log.Warn("telltale: the server certificate expires soon; no agent can connect once it has. Issue a new one with the same CA (talamctl telltale server-cert)",
				"notAfter", notAfter, "remaining", left.Round(time.Minute))
		}
	}
	check()
	t := time.NewTicker(interval)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			check()
		}
	}
}

// ServerTLSConfig is the server side: TLS 1.3, certificate from r. Agents
// authenticate with a bearer token, not a client certificate (mTLS is a
// later option, ADR-0010).
func ServerTLSConfig(r *CertReloader) *tls.Config {
	return &tls.Config{
		MinVersion:     minTLSVersion,
		GetCertificate: r.GetCertificate,
		NextProtos:     []string{"h2"},
	}
}

// ClientTLSConfig verifies the server against the CA bundle in caPEM only;
// the system roots are not trusted. serverName overrides the name checked
// against the certificate (default: the host of the dialed address).
func ClientTLSConfig(caPEM []byte, serverName string) (*tls.Config, error) {
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(caPEM) {
		return nil, errors.New("no CA certificate found in the CA bundle")
	}
	return &tls.Config{
		MinVersion: minTLSVersion,
		RootCAs:    pool,
		ServerName: serverName,
		NextProtos: []string{"h2"},
	}, nil
}

// --- Issuing (talamctl telltale) -------------------------------------------

// NewCA returns a self-signed CA certificate and key, PEM-encoded.
func NewCA(commonName string, validity time.Duration) (certPEM, keyPEM []byte, err error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, nil, err
	}
	tmpl := &x509.Certificate{
		SerialNumber:          serial(),
		Subject:               pkix.Name{CommonName: commonName, Organization: []string{"talam"}},
		NotBefore:             time.Now().Add(-5 * time.Minute),
		NotAfter:              time.Now().Add(validity),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
		MaxPathLenZero:        true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		return nil, nil, err
	}
	return encodeCertAndKey(der, key)
}

// NewServerCert issues a server certificate for the given DNS names and IP
// addresses, signed by the CA.
func NewServerCert(caCertPEM, caKeyPEM []byte, hosts []string, validity time.Duration) (certPEM, keyPEM []byte, err error) {
	caPair, err := tls.X509KeyPair(caCertPEM, caKeyPEM)
	if err != nil {
		return nil, nil, fmt.Errorf("loading CA: %w", err)
	}
	caCert, err := x509.ParseCertificate(caPair.Certificate[0])
	if err != nil {
		return nil, nil, err
	}
	if len(hosts) == 0 {
		return nil, nil, errors.New("at least one DNS name or IP is required")
	}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, nil, err
	}
	tmpl := &x509.Certificate{
		SerialNumber: serial(),
		Subject:      pkix.Name{CommonName: hosts[0], Organization: []string{"talam"}},
		NotBefore:    time.Now().Add(-5 * time.Minute),
		NotAfter:     time.Now().Add(validity),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	for _, h := range hosts {
		if ip := net.ParseIP(h); ip != nil {
			tmpl.IPAddresses = append(tmpl.IPAddresses, ip)
		} else {
			tmpl.DNSNames = append(tmpl.DNSNames, h)
		}
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, caCert, &key.PublicKey, caPair.PrivateKey)
	if err != nil {
		return nil, nil, err
	}
	return encodeCertAndKey(der, key)
}

func encodeCertAndKey(der []byte, key *ecdsa.PrivateKey) ([]byte, []byte, error) {
	keyDER, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		return nil, nil, err
	}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}),
		pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER}), nil
}

func serial() *big.Int {
	n, _ := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 127))
	return n
}
