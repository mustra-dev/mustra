package server

import (
	"net/url"
	"strings"
)

// sameServer reports whether two URLs name one scheme, host and port. A
// stored credential is never shown, and may only go where it was saved for:
// whoever may edit the address could otherwise point it at a host of their
// own and read it there, as with the SMTP and directory passwords.
func sameServer(a, b string) bool {
	norm := func(raw string) string {
		raw = strings.TrimSpace(raw)
		u, err := url.Parse(raw)
		if err != nil || u.Host == "" {
			return raw
		}
		port := u.Port()
		if port == "" {
			port = map[string]string{"http": "80", "https": "443"}[strings.ToLower(u.Scheme)]
		}
		return strings.ToLower(u.Scheme) + "://" + strings.ToLower(strings.TrimSuffix(u.Hostname(), ".")) + ":" + port
	}
	return norm(a) == norm(b)
}

// integrationSendsSecret are the kinds whose secret goes to the address
// itself. A webhook's only signs the body.
var integrationSendsSecret = map[string]bool{"splunk_hec": true, "loki": true, "servicenow": true}

// urlHost is what the audit log may say of an address. The rest of it is
// often the credential: a chat webhook's path, or a password before the host.
func urlHost(raw string) string {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil {
		return ""
	}
	return u.Host
}

// auditTarget is where a report goes, for the audit log.
func auditTarget(destination, target string) string {
	if destination == "webhook" {
		return urlHost(target)
	}
	return target
}
