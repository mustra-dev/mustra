package agent

import (
	"slices"
	"testing"
)

// FreeBSD's packages and the appliances built on it keep their certificates
// where Linux has none.
func TestCertificateSearchOnFreeBSD(t *testing.T) {
	paths := certSearchPaths("freebsd")
	for _, want := range []string{"/etc/ssl", "/usr/local/etc", "/var/etc"} {
		if !slices.Contains(paths, want) {
			t.Errorf("%s is not searched: %v", want, paths)
		}
	}
	if slices.Contains(certSearchPaths("linux"), "/usr/local/etc") {
		t.Error("Linux searches FreeBSD's paths")
	}
	for path, want := range map[string]bool{
		"/usr/local/etc/ssl/cert.pem":                true,
		"/etc/ssl/cert.pem":                          true,
		"/etc/ssl/ca-bundle.pem":                     true, // SUSE
		"/etc/ssl/private/ca-bundle.pem":             false,
		"/etc/pki/tls/cert.pem":                      true, // Red Hat, Fedora, Amazon Linux
		"/etc/pki/tls/private/cert.pem":              false,
		"/opt/homebrew/etc/ca-certificates/cert.pem": true,
		"/opt/homebrew/etc/openssl@3/cert.pem":       true,
		"/opt/homebrew/etc/openssl@1.1/cert.pem":     true,
		"/opt/homebrew/etc/openssl@3/certs/cert.pem": false,
		"/opt/homebrew/etc/nginx/cert.pem":           false,
		"/usr/local/etc/nginx/cert.pem":              false,
		"/var/etc/cert.pem":                          false,
		"/usr/local/etc/ssl/www.pem":                 false,
		"/usr/local/etc/letsencrypt/live/cert.pem":   false,
	} {
		if got := isTrustBundle(path); got != want {
			t.Errorf("isTrustBundle(%s) = %v", path, got)
		}
	}
}
