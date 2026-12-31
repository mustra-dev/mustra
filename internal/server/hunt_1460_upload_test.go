package server

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/pem"
	"math/big"
	"strings"
	"testing"
	"time"

	"software.sslmate.com/src/go-pkcs12"
)

// signedPair is a CA and a certificate it signed.
func signedPair(t *testing.T) (ca, leaf *x509.Certificate, key *ecdsa.PrivateKey) {
	t.Helper()
	caKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	key, _ = ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	caT := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "Test CA"}, IsCA: true, BasicConstraintsValid: true,
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(1000 * time.Hour)}
	leafT := &x509.Certificate{SerialNumber: big.NewInt(2), Subject: pkix.Name{CommonName: "leaf.example.com"}, DNSNames: []string{"leaf.example.com"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(900 * time.Hour)}
	make := func(tmpl *x509.Certificate, pub *ecdsa.PublicKey) *x509.Certificate {
		der, err := x509.CreateCertificate(rand.Reader, tmpl, caT, pub, caKey)
		if err != nil {
			t.Fatal(err)
		}
		c, err := x509.ParseCertificate(der)
		if err != nil {
			t.Fatal(err)
		}
		return c
	}
	return make(caT, &caKey.PublicKey), make(leafT, &key.PublicKey), key
}

// The order of the certificates in a file means nothing; the key says whose
// it is.
func TestUploadFindsTheCertificateOfTheKey(t *testing.T) {
	ca, leaf, key := signedPair(t)
	_, neighbour, _ := signedPair(t)
	der, _ := x509.MarshalPKCS8PrivateKey(key)
	keyPEM := string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}))
	pfx, err := pkcs12.Modern.Encode(key, ca, []*x509.Certificate{leaf}, "pw") // the CA first
	if err != nil {
		t.Fatal(err)
	}
	for name, in := range map[string][3]string{
		"PFX, CA first":                {"", "", base64.StdEncoding.EncodeToString(pfx)},
		"PEM, CA first":                {pemCert(ca) + pemCert(leaf), keyPEM, ""},
		"PEM, another one of a server": {pemCert(neighbour) + pemCert(ca) + pemCert(leaf), keyPEM, ""},
	} {
		u, err := parseUpload(in[0], in[1], in[2], "pw")
		if err != nil {
			t.Errorf("%s: %v", name, err)
			continue
		}
		if !u.Leaf.Equal(leaf) || len(u.Chain) == 0 {
			t.Errorf("%s: leaf %s, chain of %d", name, u.Leaf.Subject.CommonName, len(u.Chain))
		}
		for _, c := range u.Chain {
			if c.Equal(leaf) {
				t.Errorf("%s: the chain repeats the certificate", name)
			}
		}
	}
	if _, err := parseUpload(pemCert(ca)+pemCert(neighbour), keyPEM, "", ""); err == nil || !strings.Contains(err.Error(), "does not belong") {
		t.Errorf("a key of none of the certificates: %v", err)
	}
}

// OpenSSL's older format says in a header that the key is encrypted.
func TestUploadNamesAnOldEncryptedKey(t *testing.T) {
	_, leaf, _ := signedPair(t)
	key := string(pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: []byte("ciphertext"),
		Headers: map[string]string{"Proc-Type": "4,ENCRYPTED", "DEK-Info": "AES-256-CBC,00"}}))
	if _, err := parseUpload(pemCert(leaf), key, "", ""); err == nil || !strings.Contains(err.Error(), "password protected") {
		t.Errorf("an encrypted key: %v", err)
	}
}
