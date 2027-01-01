package agent

import (
	"bytes"
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"io/fs"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/mustra-dev/mustra/internal/proto"
)

// Certificate renewal, endpoint half. The private key is generated here and
// never leaves the machine: the server only ever sees the CSR and returns
// the signed certificate. Installing backs up what was there, writes the new
// files with the old owner and mode, reloads the service, checks the service
// now presents the new certificate, and puts everything back if any of that
// fails.

var pendingCertKeys = struct {
	sync.Mutex
	m map[string]pendingKey
}{m: map[string]pendingKey{}}

type pendingKey struct {
	key *ecdsa.PrivateKey
	at  time.Time
}

const pendingKeyTTL = 30 * time.Minute

func certCSR(job proto.CertJob) (string, error) {
	if job.RequestID == "" || len(job.Names) == 0 {
		return "", errors.New("a request id and at least one name are required")
	}
	if isWinStore(job.CertPath) {
		return winStoreCSR(job)
	}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return "", err
	}
	tmpl := &x509.CertificateRequest{Subject: pkix.Name{CommonName: job.Names[0]}}
	for _, n := range job.Names {
		if ip := net.ParseIP(n); ip != nil {
			tmpl.IPAddresses = append(tmpl.IPAddresses, ip)
		} else {
			tmpl.DNSNames = append(tmpl.DNSNames, n)
		}
	}
	der, err := x509.CreateCertificateRequest(rand.Reader, tmpl, key)
	if err != nil {
		return "", err
	}
	pendingCertKeys.Lock()
	for id, p := range pendingCertKeys.m {
		if time.Since(p.at) > pendingKeyTTL {
			delete(pendingCertKeys.m, id)
		}
	}
	pendingCertKeys.m[job.RequestID] = pendingKey{key: key, at: time.Now()}
	pendingCertKeys.Unlock()
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: der})), nil
}

// certInstall returns the new certificate's fingerprint and what it did.
func certInstall(ctx context.Context, job proto.CertJob) (string, error) {
	// The Windows store keeps its own pending key (certs_winstore.go).
	if isWinStore(job.CertPath) {
		return winStoreInstall(ctx, job)
	}
	// An uploaded certificate brings its own key (certs_upload.go).
	if job.KeyPEM != "" {
		return installUploaded(ctx, job)
	}
	pendingCertKeys.Lock()
	pk, ok := pendingCertKeys.m[job.RequestID]
	delete(pendingCertKeys.m, job.RequestID)
	pendingCertKeys.Unlock()
	if !ok {
		return "", errors.New("no key for this request on the endpoint (the agent restarted or the request is over 30 minutes old); renew again")
	}
	if strings.HasPrefix(job.CertPath, `Cert:\`) {
		return "", errors.New("Cert Manager installs into Cert:\\LocalMachine\\My; choose that store")
	}
	block, _ := pem.Decode([]byte(job.CertPEM))
	if block == nil {
		return "", errors.New("the server sent no certificate")
	}
	leaf, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		return "", fmt.Errorf("parse certificate: %w", err)
	}
	pub, ok := leaf.PublicKey.(*ecdsa.PublicKey)
	if !ok || !pub.Equal(&pk.key.PublicKey) {
		return "", errors.New("the signed certificate does not match the key generated for it")
	}
	keyDER, err := x509.MarshalECPrivateKey(pk.key)
	if err != nil {
		return "", err
	}
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})
	certChain := strings.TrimSpace(job.CertPEM) + "\n"
	if c := strings.TrimSpace(job.ChainPEM); c != "" {
		certChain += c + "\n"
	}
	return installMaterial(ctx, job, keyPEM, certChain, leaf)
}

// installUploaded installs a certificate that came with its key, after
// checking the key is the certificate's.
func installUploaded(ctx context.Context, job proto.CertJob) (string, error) {
	block, _ := pem.Decode([]byte(job.CertPEM))
	if block == nil {
		return "", errors.New("the server sent no certificate")
	}
	leaf, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		return "", fmt.Errorf("parse certificate: %w", err)
	}
	kb, _ := pem.Decode([]byte(job.KeyPEM))
	if kb == nil {
		return "", errors.New("the server sent no key")
	}
	key, err := x509.ParsePKCS8PrivateKey(kb.Bytes)
	if err != nil {
		return "", fmt.Errorf("parse key: %w", err)
	}
	type publicKeyer interface{ Public() crypto.PublicKey }
	type equaler interface{ Equal(crypto.PublicKey) bool }
	pk, ok := key.(publicKeyer)
	if !ok {
		return "", errors.New("unsupported key")
	}
	if eq, ok := pk.Public().(equaler); !ok || !eq.Equal(leaf.PublicKey) {
		return "", errors.New("the key does not belong to the certificate")
	}
	certChain := strings.TrimSpace(job.CertPEM) + "\n"
	if c := strings.TrimSpace(job.ChainPEM); c != "" {
		certChain += c + "\n"
	}
	return installMaterial(ctx, job, []byte(job.KeyPEM), certChain, leaf)
}

// installMaterial writes a key and certificate chain where the job says,
// reloads, verifies, and puts back what was there before on any failure.
func installMaterial(ctx context.Context, job proto.CertJob, keyPEM []byte, certChain string, leaf *x509.Certificate) (string, error) {
	sum := sha256.Sum256(leaf.Raw)
	fingerprint := hex.EncodeToString(sum[:])

	// Two names can lead to one file, and a certificate written over its key
	// there would lose the key.
	combined := job.KeyPath == "" || behindLink(job.KeyPath) == behindLink(job.CertPath)
	type write struct {
		path string
		data []byte
		mode fs.FileMode
	}
	var writes []write
	if combined {
		writes = []write{{job.CertPath, append(append([]byte{}, keyPEM...), certChain...), 0o600}}
	} else {
		writes = []write{{job.CertPath, []byte(certChain), 0o644}, {job.KeyPath, keyPEM, 0o600}}
	}

	var done []replacedFile
	stamp, backedUp := backupStamp(), false
	for _, w := range writes {
		f, err := replaceFile(w.path, func([]byte) ([]byte, error) { return w.data, nil }, w.mode, stamp)
		if err != nil {
			if len(done) > 0 {
				err = fmt.Errorf("%w; %s", err, undoAll(done, "certificate"))
			}
			return "", err
		}
		done = append(done, f)
		backedUp = backedUp || f.backup != ""
	}
	var report bytes.Buffer
	fmt.Fprintf(&report, "Wrote %s", job.CertPath)
	if !combined {
		fmt.Fprintf(&report, " and %s", job.KeyPath)
	}
	if backedUp {
		fmt.Fprintf(&report, " (backups kept as *.mustra-bak-%s)", stamp)
	}
	report.WriteString(".\n")

	fail := func(why string) (string, error) {
		outcome := undoAll(done, "certificate")
		if job.ReloadCmd != "" {
			// Also when it is the time for the whole job that ran out: the
			// service must not go on with what was just taken away.
			_, _ = runReload(context.WithoutCancel(ctx), job.ReloadCmd)
		}
		return fmt.Sprintf("Wrote %s, then took it back.\n", job.CertPath), fmt.Errorf("%s; %s", why, outcome)
	}
	if job.ReloadCmd != "" {
		out, err := runReload(ctx, job.ReloadCmd)
		if err != nil {
			return fail(fmt.Sprintf("reload failed: %v %s", err, strings.TrimSpace(out)))
		}
		fmt.Fprintf(&report, "Reloaded with: %s\n", job.ReloadCmd)
	}
	if job.VerifyPort > 0 {
		target := net.JoinHostPort("127.0.0.1", strconv.Itoa(job.VerifyPort))
		if !comesToPresent(ctx, target, job.Names, leaf) {
			return fail(fmt.Sprintf("port %d still presents a different certificate after the reload", job.VerifyPort))
		}
		fmt.Fprintf(&report, "Verified: port %d presents the new certificate.\n", job.VerifyPort)
	}
	for _, f := range done {
		f.dropOlderBackups()
	}
	return report.String() + "fingerprint " + fingerprint, nil
}

// servedNames are the names to ask a service for a certificate by: a service
// with several sites picks it by name. The common name alone is not enough:
// Cloudflare's origin certificates all have "CloudFlare Origin Certificate"
// there, and an uploaded one can have anything.
func servedNames(names []string, leaf *x509.Certificate) []string {
	const most = 5 // each is a connection, several times over
	var out []string
	for _, n := range append(append(slices.Clone(names), leaf.DNSNames...), leaf.Subject.CommonName) {
		n = strings.TrimSuffix(strings.TrimSpace(n), ".")
		if n == "" || strings.ContainsAny(n, " /:@") || net.ParseIP(n) != nil || slices.Contains(out, n) {
			continue
		}
		if out = append(out, n); len(out) == most {
			break
		}
	}
	if len(out) == 0 {
		return []string{""} // whatever the service presents by default
	}
	return out
}

// comesToPresent waits for the service to present the certificate under one of
// its names, which a reload can take a while to get to.
func comesToPresent(ctx context.Context, target string, names []string, leaf *x509.Certificate) bool {
	names = servedNames(names, leaf)
	giveUp := time.Now().Add(time.Minute)
	for range 10 {
		for _, name := range names {
			if c := presentedCertificate(ctx, target, name); c != nil && c.Equal(leaf) {
				return true
			}
			if ctx.Err() != nil || time.Now().After(giveUp) {
				return false
			}
		}
		time.Sleep(certPresentPoll)
	}
	return false
}

var certPresentPoll = 1500 * time.Millisecond

func runReload(ctx context.Context, cmdline string) (string, error) {
	cctx, cancel := context.WithTimeout(ctx, 90*time.Second)
	defer cancel()
	var cmd *exec.Cmd
	if runtime.GOOS == "windows" {
		cmd = exec.CommandContext(cctx, "powershell", "-NoProfile", "-NonInteractive", "-Command", psWithUTF8(cmdline))
	} else {
		cmd = exec.CommandContext(cctx, "/bin/sh", "-c", cmdline)
	}
	// A reload may start the service it reloads, and that keeps the output.
	out, err := combinedOutput(cmd)
	return consoleText([]byte(out)), err
}

// certTailscale gets the endpoint's own certificate for its tailnet name
// from Tailscale (Let's Encrypt, trusted everywhere): tailscaled makes the
// key on this machine, so it never leaves it either. HTTPS certificates must
// be enabled for the tailnet, and the name must be this node's.
func certTailscale(ctx context.Context, job proto.CertJob) (string, error) {
	if len(job.Names) == 0 || !strings.HasSuffix(job.Names[0], ".ts.net") {
		return "", errors.New("the first name must be this endpoint's tailnet name (…ts.net)")
	}
	if strings.HasPrefix(job.CertPath, `Cert:\`) {
		return "", errors.New("installing into the Windows certificate store is not supported yet; manage a file-based certificate")
	}
	dir, err := os.MkdirTemp("", "mustra-tscert-")
	if err != nil {
		return "", err
	}
	defer os.RemoveAll(dir)
	certFile, keyFile := filepath.Join(dir, "cert.pem"), filepath.Join(dir, "key.pem")
	cctx, cancel := context.WithTimeout(ctx, 2*time.Minute)
	defer cancel()
	out, err := exec.CommandContext(cctx, "tailscale", "cert", "--cert-file", certFile, "--key-file", keyFile, job.Names[0]).CombinedOutput()
	if err != nil {
		return "", fmt.Errorf("tailscale cert: %v %s", err, strings.TrimSpace(string(out)))
	}
	keyPEM, err := os.ReadFile(keyFile)
	if err != nil {
		return "", err
	}
	chain, err := os.ReadFile(certFile)
	if err != nil {
		return "", err
	}
	block, _ := pem.Decode(chain)
	if block == nil {
		return "", errors.New("tailscale returned no certificate")
	}
	leaf, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		return "", err
	}
	report, err := installMaterial(ctx, job, keyPEM, string(chain), leaf)
	return "expires " + leaf.NotAfter.UTC().Format(time.RFC3339) + "\n" + report, err
}
