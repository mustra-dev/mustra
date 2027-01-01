//go:build !windows

package agent

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/mustra-dev/mustra/internal/proto"
)

func signCSR(t *testing.T, csrPEM string) string {
	t.Helper()
	caKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	caTmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "test CA"}, IsCA: true,
		BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign, NotBefore: time.Now(), NotAfter: time.Now().Add(time.Hour)}
	block, _ := pem.Decode([]byte(csrPEM))
	csr, err := x509.ParseCertificateRequest(block.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	leafTmpl := &x509.Certificate{SerialNumber: big.NewInt(2), Subject: csr.Subject, DNSNames: csr.DNSNames,
		NotBefore: time.Now(), NotAfter: time.Now().Add(time.Hour)}
	der, err := x509.CreateCertificate(rand.Reader, leafTmpl, caTmpl, csr.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))
}

// Pi-hole's layout: key and certificate in one file, owner and mode kept.
func TestCertRenewCombinedAndRollback(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "tls.pem")
	os.WriteFile(path, []byte("old"), 0o600)

	csr, err := certCSR(proto.CertJob{RequestID: "r1", Names: []string{"pi.hole"}})
	if err != nil || !strings.Contains(csr, "CERTIFICATE REQUEST") {
		t.Fatalf("csr: %v", err)
	}
	out, err := certInstall(context.Background(), proto.CertJob{RequestID: "r1", CertPath: path, CertPEM: signCSR(t, csr), ReloadCmd: "true"})
	if err != nil {
		t.Fatalf("install: %v %s", err, out)
	}
	data, _ := os.ReadFile(path)
	if !strings.Contains(string(data), "EC PRIVATE KEY") || !strings.Contains(string(data), "BEGIN CERTIFICATE") {
		t.Fatalf("combined file: %s", data)
	}
	if st, _ := os.Stat(path); st.Mode().Perm() != 0o600 {
		t.Errorf("mode %v", st.Mode().Perm())
	}
	baks, _ := filepath.Glob(path + ".mustra-bak-*")
	for _, b := range baks {
		if st, _ := os.Stat(b); st.Mode().Perm() != 0o600 {
			t.Errorf("backup %s mode %v; it holds a private key", b, st.Mode().Perm())
		}
	}

	// A reload that fails puts the previous file back.
	before, _ := os.ReadFile(path)
	csr2, _ := certCSR(proto.CertJob{RequestID: "r2", Names: []string{"pi.hole"}})
	if _, err := certInstall(context.Background(), proto.CertJob{RequestID: "r2", CertPath: path, CertPEM: signCSR(t, csr2), ReloadCmd: "exit 3"}); err == nil {
		t.Fatal("a failed reload must fail the install")
	}
	after, _ := os.ReadFile(path)
	if string(after) != string(before) {
		t.Error("the previous certificate was not restored")
	}
}

func TestCertRenewSeparateFilesAndKeyMismatch(t *testing.T) {
	dir := t.TempDir()
	cert, key := filepath.Join(dir, "site.crt"), filepath.Join(dir, "site.key")
	csr, _ := certCSR(proto.CertJob{RequestID: "s1", Names: []string{"a.example", "b.example"}})
	if _, err := certInstall(context.Background(), proto.CertJob{RequestID: "s1", CertPath: cert, KeyPath: key, CertPEM: signCSR(t, csr)}); err != nil {
		t.Fatal(err)
	}
	if c, _ := os.ReadFile(cert); strings.Contains(string(c), "PRIVATE KEY") {
		t.Error("the certificate file must not hold the key")
	}
	if k, _ := os.ReadFile(key); !strings.Contains(string(k), "EC PRIVATE KEY") {
		t.Error("key file missing the key")
	}
	// A certificate for a different key is refused before anything is written.
	other, _ := certCSR(proto.CertJob{RequestID: "s2", Names: []string{"x"}})
	_, _ = certCSR(proto.CertJob{RequestID: "s3", Names: []string{"x"}})
	if _, err := certInstall(context.Background(), proto.CertJob{RequestID: "s3", CertPath: cert, KeyPath: key, CertPEM: signCSR(t, other)}); err == nil {
		t.Error("a certificate for another key must be refused")
	}
	if _, err := certInstall(context.Background(), proto.CertJob{RequestID: "nope", CertPath: cert, CertPEM: "x"}); err == nil {
		t.Error("an unknown request must be refused")
	}
}

func TestModeManagedByFS(t *testing.T) {
	if !modeManagedByFS(&os.PathError{Op: "chmod", Path: "/etc/pve/local/x", Err: os.ErrPermission}) {
		t.Error("EPERM from a filesystem that sets its own modes must be tolerated")
	}
	if modeManagedByFS(&os.PathError{Op: "chmod", Path: "/x", Err: os.ErrNotExist}) {
		t.Error("other errors still fail the install")
	}
}

// A server with several sites presents the certificate of the name it is asked
// for. Asked for the certificate's common name, which need not be a host name,
// it answered with another site's, and a good certificate was taken back.
func TestInstalledCertificateIsAskedForByItsNames(t *testing.T) {
	poll := certPresentPoll
	certPresentPoll = time.Millisecond
	t.Cleanup(func() { certPresentPoll = poll })
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	made := func(serial int64, cn string, names ...string) tls.Certificate {
		tmpl := &x509.Certificate{SerialNumber: big.NewInt(serial), Subject: pkix.Name{CommonName: cn}, DNSNames: names,
			NotBefore: time.Now(), NotAfter: time.Now().Add(time.Hour)}
		der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
		if err != nil {
			t.Fatal(err)
		}
		leaf, _ := x509.ParseCertificate(der)
		return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key, Leaf: leaf}
	}
	other := made(1, "other.example.com", "other.example.com")
	origin := made(2, "CloudFlare Origin Certificate", "*.example.net", "app.example.net")
	elsewhere := made(3, "app.example.net", "app.example.net")
	l, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{GetCertificate: func(h *tls.ClientHelloInfo) (*tls.Certificate, error) {
		if h.ServerName == "app.example.net" {
			return &origin, nil
		}
		return &other, nil
	}})
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			go func() {
				_ = c.(*tls.Conn).Handshake()
				_ = c.Close()
			}()
		}
	}()
	for _, names := range [][]string{{"app.example.net"}, {"192.0.2.1"}, nil} {
		if !comesToPresent(t.Context(), l.Addr().String(), names, origin.Leaf) {
			t.Errorf("the certificate for %q is presented, and was not seen", names)
		}
	}
	if comesToPresent(t.Context(), l.Addr().String(), []string{"app.example.net"}, elsewhere.Leaf) {
		t.Error("another certificate for the name was taken for the new one")
	}
	if got := servedNames([]string{"192.0.2.1"}, &x509.Certificate{Subject: pkix.Name{CommonName: "My Company"}}); !slices.Equal(got, []string{""}) {
		t.Errorf("asks for %q", got)
	}
}
