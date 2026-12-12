package rotate

import (
	"container/list"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"io/fs"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"time"
)

// CA lifecycle constants (§10.2, §17.3). The CA lives 365 days and leaves 7;
// there is no automatic rotation: replacement is a manual reset plus restart.
const (
	caCertFileName = "ca.pem"
	caKeyFileName  = "ca-key.pem"
	caDirMode      = 0o700
	caCertMode     = 0o644
	caKeyMode      = 0o600
	caCommonName   = "assay rotation CA"
	caValidity     = 365 * 24 * time.Hour
	leafValidity   = 7 * 24 * time.Hour
	leafCacheSize  = 1024
)

// CA is the local signing authority for intercepted TLS. The certificate and
// key are immutable after load; leaves are minted in memory and cached in a
// bounded LRU, so nothing per-host ever reaches disk.
type CA struct {
	cert     *x509.Certificate
	certPEM  []byte
	key      *ecdsa.PrivateKey
	dir      string
	certPath string
	keyPath  string
	leaves   *leafCache
}

// CAExport is the safe view of a CA: public trust material and instructions,
// never the private key.
type CAExport struct {
	CertPath    string
	Fingerprint string
}

// String renders the export contract of §10.3: path, SHA-256 fingerprint and
// per-platform trust instructions plus the plain-language warnings.
func (e CAExport) String() string {
	return fmt.Sprintf(`assay rotation CA
Certificate: %s
SHA-256 fingerprint: %s

Trust instructions:
  Linux (system): copy ca.pem to /etc/ca-certificates/trust-source/anchors/,
    then run "trust extract-compat" (Arch: "trust anchor"), or set SSL_CERT_FILE for curl.
  Firefox: Settings -> Privacy & Security -> Certificates -> View Certificates ->
    Authorities -> Import; check "Trust this CA to identify websites".
  Chrome/Chromium (NSS on Linux): certutil -A -n "assay rotation CA" -t "C,," -i ca.pem
    -d sql:$HOME/.pki/nssdb
  curl: curl --cacert %s ... or SSL_CERT_FILE.

Warnings:
  Installing this CA lets the assay process read any TLS traffic from this machine.
  Certificate-pinned applications will break while interception is enabled.
  Remove the CA when the feature is disabled; a reset invalidates all installed trust.
`, e.CertPath, e.Fingerprint, e.CertPath)
}

// CAResetResult reports what a reset removed and why a restart is required.
type CAResetResult struct {
	RestartRequired bool
	Message         string
}

// LoadOrCreateCA loads <dir>/ca.pem and <dir>/ca-key.pem, creating the pair on
// first start. A half-present or mismatched pair is a loud error: it is never
// silently regenerated underneath an installed trust entry.
func LoadOrCreateCA(dir string) (*CA, error) {
	if dir == "" {
		return nil, errors.New("rotate: CA directory is empty")
	}
	if err := os.MkdirAll(dir, caDirMode); err != nil {
		return nil, fmt.Errorf("rotate: create CA directory %s: %w", dir, err)
	}
	if err := enforceMode(dir, caDirMode); err != nil {
		return nil, err
	}
	certPath := filepath.Join(dir, caCertFileName)
	keyPath := filepath.Join(dir, caKeyFileName)
	certPEM, certErr := os.ReadFile(certPath)
	keyPEM, keyErr := os.ReadFile(keyPath)
	switch {
	case certErr == nil && keyErr == nil:
		return loadCA(dir, certPath, keyPath, certPEM, keyPEM)
	case errors.Is(certErr, fs.ErrNotExist) && errors.Is(keyErr, fs.ErrNotExist):
		return createCA(dir, certPath, keyPath)
	case certErr != nil && !errors.Is(certErr, fs.ErrNotExist):
		return nil, fmt.Errorf("rotate: read CA certificate %s: %w", certPath, certErr)
	case keyErr != nil && !errors.Is(keyErr, fs.ErrNotExist):
		return nil, fmt.Errorf("rotate: read CA key %s: %w", keyPath, keyErr)
	default:
		return nil, fmt.Errorf(
			"rotate: incomplete CA pair in %s: certificate present=%t key present=%t",
			dir, certErr == nil, keyErr == nil)
	}
}

func loadCA(dir, certPath, keyPath string, certPEM, keyPEM []byte) (*CA, error) {
	certBlock, _ := pem.Decode(certPEM)
	if certBlock == nil || certBlock.Type != "CERTIFICATE" {
		return nil, fmt.Errorf("rotate: CA certificate %s is not PEM", certPath)
	}
	cert, err := x509.ParseCertificate(certBlock.Bytes)
	if err != nil {
		return nil, fmt.Errorf("rotate: parse CA certificate %s: %w", certPath, err)
	}
	keyBlock, _ := pem.Decode(keyPEM)
	if keyBlock == nil || keyBlock.Type != "EC PRIVATE KEY" {
		return nil, fmt.Errorf("rotate: CA key %s is not an EC private key", keyPath)
	}
	key, err := x509.ParseECPrivateKey(keyBlock.Bytes)
	if err != nil {
		return nil, fmt.Errorf("rotate: parse CA key %s: %w", keyPath, err)
	}
	if !key.PublicKey.Equal(cert.PublicKey) {
		return nil, fmt.Errorf("rotate: inconsistent CA pair in %s: certificate and key do not match", dir)
	}
	if !cert.IsCA || cert.Subject.CommonName != caCommonName {
		return nil, fmt.Errorf("rotate: inconsistent CA pair in %s: certificate is not %q", dir, caCommonName)
	}
	if time.Now().After(cert.NotAfter) {
		return nil, fmt.Errorf("rotate: CA certificate %s expired at %s; reset and restart", certPath, cert.NotAfter)
	}
	if err := enforceMode(keyPath, caKeyMode); err != nil {
		return nil, err
	}
	if err := enforceMode(certPath, caCertMode); err != nil {
		return nil, err
	}
	return &CA{
		cert:     cert,
		certPEM:  certPEM,
		key:      key,
		dir:      dir,
		certPath: certPath,
		keyPath:  keyPath,
		leaves:   newLeafCache(leafCacheSize),
	}, nil
}

func createCA(dir, certPath, keyPath string) (*CA, error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, fmt.Errorf("rotate: generate CA key: %w", err)
	}
	serial, err := randomSerial()
	if err != nil {
		return nil, err
	}
	now := time.Now()
	template := &x509.Certificate{
		SerialNumber:          serial,
		Subject:               pkix.Name{CommonName: caCommonName},
		NotBefore:             now.Add(-5 * time.Minute),
		NotAfter:              now.Add(caValidity),
		IsCA:                  true,
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true,
		MaxPathLen:            0,
		MaxPathLenZero:        true,
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		return nil, fmt.Errorf("rotate: create CA certificate: %w", err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		return nil, fmt.Errorf("rotate: parse generated CA certificate: %w", err)
	}
	keyDER, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		return nil, fmt.Errorf("rotate: marshal CA key: %w", err)
	}
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	if err := writeExclusive(keyPath, keyPEM, caKeyMode); err != nil {
		return nil, err
	}
	if err := writeExclusive(certPath, certPEM, caCertMode); err != nil {
		_ = os.Remove(keyPath)
		return nil, err
	}
	return &CA{
		cert:     cert,
		certPEM:  certPEM,
		key:      key,
		dir:      dir,
		certPath: certPath,
		keyPath:  keyPath,
		leaves:   newLeafCache(leafCacheSize),
	}, nil
}

func writeExclusive(path string, data []byte, mode os.FileMode) error {
	file, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, mode)
	if err != nil {
		return fmt.Errorf("rotate: create %s: %w", path, err)
	}
	if _, err := file.Write(data); err != nil {
		_ = file.Close()
		_ = os.Remove(path)
		return fmt.Errorf("rotate: write %s: %w", path, err)
	}
	if err := file.Sync(); err != nil {
		_ = file.Close()
		_ = os.Remove(path)
		return fmt.Errorf("rotate: sync %s: %w", path, err)
	}
	if err := file.Close(); err != nil {
		_ = os.Remove(path)
		return fmt.Errorf("rotate: close %s: %w", path, err)
	}
	return nil
}

func enforceMode(path string, mode os.FileMode) error {
	if runtime.GOOS == "windows" {
		return nil
	}
	if err := os.Chmod(path, mode); err != nil {
		return fmt.Errorf("rotate: set mode %04o on %s: %w", mode, path, err)
	}
	return nil
}

func randomSerial() (*big.Int, error) {
	limit := new(big.Int).Lsh(big.NewInt(1), 128)
	serial, err := rand.Int(rand.Reader, limit)
	if err != nil {
		return nil, fmt.Errorf("rotate: generate serial: %w", err)
	}
	return serial, nil
}

// Cert returns the parsed CA certificate.
func (c *CA) Cert() *x509.Certificate { return c.cert }

// CertPath returns the on-disk certificate path.
func (c *CA) CertPath() string { return c.certPath }

// CertPool returns a pool trusting only this CA, for clients that should trust
// the intercepted leg.
func (c *CA) CertPool() *x509.CertPool {
	pool := x509.NewCertPool()
	pool.AddCert(c.cert)
	return pool
}

// Fingerprint returns the SHA-256 fingerprint of the DER certificate, formatted
// the way trust tools display it.
func (c *CA) Fingerprint() string {
	sum := sha256.Sum256(c.cert.Raw)
	encoded := strings.ToUpper(hex.EncodeToString(sum[:]))
	return strings.Join(splitHexPairs(encoded), ":")
}

func splitHexPairs(encoded string) []string {
	pairs := make([]string, 0, len(encoded)/2)
	for index := 0; index+2 <= len(encoded); index += 2 {
		pairs = append(pairs, encoded[index:index+2])
	}
	return pairs
}

// Export returns the safe trust material. The private key has no accessor and
// is never part of this value.
func (c *CA) Export() CAExport {
	return CAExport{CertPath: c.certPath, Fingerprint: c.Fingerprint()}
}

// Reset deletes both CA files. The in-memory CA keeps serving until the daemon
// restarts; a fresh start mints a new CA and invalidates installed trust.
func (c *CA) Reset() (CAResetResult, error) {
	var failures []error
	for _, path := range []string{c.keyPath, c.certPath} {
		if err := os.Remove(path); err != nil && !errors.Is(err, fs.ErrNotExist) {
			failures = append(failures, err)
		}
	}
	if len(failures) > 0 {
		return CAResetResult{}, fmt.Errorf("rotate: remove CA files: %w", errors.Join(failures...))
	}
	return CAResetResult{
		RestartRequired: true,
		Message: "CA files removed. Restart the assay daemon and reinstall the new CA; " +
			"every existing trust entry is now invalid.",
	}, nil
}

// Leaf mints or returns a cached leaf certificate for host. Hostnames get a
// DNS SAN; IP literals get an IP SAN. Keys stay in memory.
func (c *CA) Leaf(host string) (*tls.Certificate, error) {
	normalized := normalizeLeafHost(host)
	if normalized == "" {
		return nil, errors.New("rotate: leaf host is empty")
	}
	if cached := c.leaves.get(normalized); cached != nil {
		return cached, nil
	}
	minted, err := c.mintLeaf(normalized)
	if err != nil {
		return nil, err
	}
	c.leaves.put(normalized, minted)
	return minted, nil
}

func normalizeLeafHost(host string) string {
	normalized := strings.ToLower(strings.TrimSpace(host))
	normalized = strings.TrimSuffix(normalized, ".")
	if strings.HasPrefix(normalized, "[") && strings.HasSuffix(normalized, "]") {
		normalized = normalized[1 : len(normalized)-1]
	}
	return normalized
}

func (c *CA) mintLeaf(host string) (*tls.Certificate, error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, fmt.Errorf("rotate: generate leaf key for %s: %w", host, err)
	}
	serial, err := randomSerial()
	if err != nil {
		return nil, err
	}
	now := time.Now()
	template := &x509.Certificate{
		SerialNumber:          serial,
		Subject:               pkix.Name{CommonName: host},
		NotBefore:             now.Add(-5 * time.Minute),
		NotAfter:              now.Add(leafValidity),
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
	}
	if address := net.ParseIP(host); address != nil {
		template.IPAddresses = []net.IP{address}
	} else {
		template.DNSNames = []string{host}
	}
	der, err := x509.CreateCertificate(rand.Reader, template, c.cert, &key.PublicKey, c.key)
	if err != nil {
		return nil, fmt.Errorf("rotate: create leaf for %s: %w", host, err)
	}
	parsed, err := x509.ParseCertificate(der)
	if err != nil {
		return nil, fmt.Errorf("rotate: parse leaf for %s: %w", host, err)
	}
	return &tls.Certificate{
		Certificate: [][]byte{der, c.cert.Raw},
		PrivateKey:  key,
		Leaf:        parsed,
	}, nil
}

func (c *CA) leafCacheLen() int { return c.leaves.len() }

// leafCache is a concurrency-safe LRU bounded at 1024 entries (§17.3).
type leafCache struct {
	mu      sync.Mutex
	limit   int
	order   *list.List
	entries map[string]*list.Element
}

type leafCacheEntry struct {
	host string
	cert *tls.Certificate
}

func newLeafCache(limit int) *leafCache {
	return &leafCache{limit: limit, order: list.New(), entries: make(map[string]*list.Element, limit)}
}

func (c *leafCache) get(host string) *tls.Certificate {
	c.mu.Lock()
	defer c.mu.Unlock()
	element, ok := c.entries[host]
	if !ok {
		return nil
	}
	c.order.MoveToFront(element)
	entry, _ := element.Value.(*leafCacheEntry)
	return entry.cert
}

func (c *leafCache) put(host string, cert *tls.Certificate) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if element, ok := c.entries[host]; ok {
		element.Value = &leafCacheEntry{host: host, cert: cert}
		c.order.MoveToFront(element)
		return
	}
	c.entries[host] = c.order.PushFront(&leafCacheEntry{host: host, cert: cert})
	for c.order.Len() > c.limit {
		oldest := c.order.Back()
		if oldest == nil {
			return
		}
		entry, _ := oldest.Value.(*leafCacheEntry)
		c.order.Remove(oldest)
		delete(c.entries, entry.host)
	}
}

func (c *leafCache) len() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.order.Len()
}
