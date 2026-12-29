package mdm

import (
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"regexp"
	"slices"
	"strings"
	"time"
)

// The macOS versions Apple offers, from the list Apple publishes for MDM
// servers. A Mac accepts a deadline for a version Apple does not offer and
// then never installs it, so a deadline is checked against this first
// (declarative/declarations/configurations/softwareupdate.enforcement.specific.yaml,
// which also asks servers not to fetch the list more than once a day).

// OSVersionsURL is where Apple publishes the list.
const OSVersionsURL = "https://gdmf.apple.com/v2/pmv"

// Bounds on the list, some 80 KB with about 40 macOS entries in 2026.
const (
	maxVersionsBytes  = 4 << 20
	maxVersionEntries = 1000
	maxVersionDevices = 1000
)

// deviceIDPattern matches what the list calls SupportedDevices, such as
// J314sAP and Mac-937A206F2EE63C01.
var deviceIDPattern = regexp.MustCompile(`^[0-9A-Za-z][0-9A-Za-z_,.-]{0,63}$`)

// OSVersion is one macOS version Apple offers.
type OSVersion struct {
	Version string `json:"version"`
	Build   string `json:"build"`
	// Expires is the last day it is offered (2006-01-02), "" when not said.
	Expires string `json:"expires,omitempty"`
	// Posted is the day Apple released it (2006-01-02), "" when not said.
	Posted string `json:"posted,omitempty"`
	// Supplemental marks a background security improvement: it adds to its
	// version and does not install it.
	Supplemental bool     `json:"supplemental,omitempty"`
	Devices      []string `json:"devices"`
}

func (v OSVersion) offeredTo(deviceID string, now time.Time) bool {
	if v.Expires != "" {
		// A day is over last twelve hours after UTC.
		if last, err := time.Parse(time.DateOnly, v.Expires); err == nil && !now.Before(last.Add(36*time.Hour)) {
			return false
		}
	}
	return deviceID == "" || slices.ContainsFunc(v.Devices, func(d string) bool { return strings.EqualFold(d, deviceID) })
}

// OSVersions is the list, as far as macOS goes.
type OSVersions []OSVersion

// Whether Apple offers a version to a Mac.
const (
	OfferYes = "offered"
	OfferNo  = "not_offered"
	// OfferUnknownModel: offered to some Macs, and this one has not said
	// which model it is to Apple's list.
	OfferUnknownModel = "unknown_model"
	// OfferUnchecked: there is no recent list.
	OfferUnchecked = "unchecked"
)

// Check says whether Apple offers a version, and its build when one is
// named, to the Mac with this software update device ID ("" when unknown).
func (l OSVersions) Check(version, build, deviceID string, now time.Time) string {
	if len(l) == 0 {
		return OfferUnchecked
	}
	for _, v := range l {
		if !sameVersion(v.Version, version) || build != "" && v.Build != build || build == "" && v.Supplemental || !v.offeredTo(deviceID, now) {
			continue
		}
		if deviceID == "" {
			return OfferUnknownModel
		}
		return OfferYes
	}
	return OfferNo
}

// For lists the versions offered to a Mac that can be given as a deadline,
// newest first; with no device ID, those offered to any Mac.
func (l OSVersions) For(deviceID string, now time.Time) []string {
	var out []string
	for _, v := range l {
		if !v.Supplemental && macOSMajor(v.Version) >= declarativeFirstMajor && targetVersionPattern.MatchString(v.Version) && v.offeredTo(deviceID, now) {
			out = append(out, v.Version)
		}
	}
	return SortVersions(out)
}

// Newest is the newest version offered to the Mac with this device ID that
// can be given as a deadline, and the day Apple released it, "" when the list
// does not say. major limits it to one major version, 0 to none. It is "" for
// a Mac whose device ID is not known: another model's version is no answer.
func (l OSVersions) Newest(deviceID string, major int, now time.Time) (version, posted string) {
	if deviceID == "" {
		return "", ""
	}
	for _, v := range l.For(deviceID, now) {
		if major == 0 || Major(v) == major {
			version = v
			break
		}
	}
	for _, v := range l {
		// Released again as another build: the later day counts.
		if v.Version == version && !v.Supplemental && v.offeredTo(deviceID, now) && v.Posted > posted {
			posted = v.Posted
		}
	}
	return version, posted
}

// Major is the major version of a macOS version, 0 when it is not one.
func Major(version string) int { return macOSMajor(version) }

// SortVersions sorts newest first and drops repeats.
func SortVersions(list []string) []string {
	slices.SortFunc(list, func(a, b string) int {
		switch {
		case VersionNewer(a, b):
			return -1
		case VersionNewer(b, a):
			return 1
		}
		return strings.Compare(a, b)
	})
	return slices.Compact(list)
}

// ParseOSVersions reads Apple's list. An entry in a form nobody expected is
// left out; a list without any macOS version is an error, so that it does
// not replace a good one.
func ParseOSVersions(data []byte) (OSVersions, error) {
	if len(data) > maxVersionsBytes {
		return nil, errors.New("the list is too large")
	}
	root, ok := read[rawObject](data)
	if !ok {
		return nil, errors.New("the list is not a JSON object")
	}
	var out OSVersions
	at := map[string]int{}
	usable := false
	for _, set := range []string{"PublicAssetSets", "AssetSets", "PublicBackgroundSecurityImprovements"} {
		platforms, _ := read[rawObject](root[set])
		entries, _ := read[[]json.RawMessage](platforms["macOS"])
		for _, raw := range entries {
			e, _ := read[rawObject](raw)
			v := OSVersion{Supplemental: set == "PublicBackgroundSecurityImprovements"}
			v.Version, _ = read[string](e["ProductVersion"])
			v.Build, _ = read[string](e["Build"])
			v.Expires, _ = read[string](e["ExpirationDate"])
			if !osVersionPattern.MatchString(v.Version) || !osBuildPattern.MatchString(v.Build) {
				continue
			}
			if _, err := time.Parse(time.DateOnly, v.Expires); err != nil {
				v.Expires = ""
			}
			v.Posted, _ = read[string](e["PostingDate"])
			if _, err := time.Parse(time.DateOnly, v.Posted); err != nil {
				v.Posted = ""
			}
			devices, _ := read[[]json.RawMessage](e["SupportedDevices"])
			for _, d := range devices[:min(len(devices), maxVersionDevices)] {
				if id, _ := read[string](d); deviceIDPattern.MatchString(id) {
					v.Devices = append(v.Devices, id)
				}
			}
			if len(v.Devices) == 0 {
				continue
			}
			// The public list repeats what the full one has.
			key := v.Version + " " + v.Build + " " + v.Expires
			if i, ok := at[key]; ok {
				out[i].Posted = max(out[i].Posted, v.Posted)
				for _, d := range v.Devices {
					if len(out[i].Devices) < maxVersionDevices && !slices.Contains(out[i].Devices, d) {
						out[i].Devices = append(out[i].Devices, d)
					}
				}
				continue
			}
			if len(out) == maxVersionEntries {
				return nil, errors.New("the list has too many entries")
			}
			at[key] = len(out)
			out = append(out, v)
			usable = usable || !v.Supplemental
		}
	}
	if !usable {
		return nil, errors.New("the list has no macOS version")
	}
	return out, nil
}

// VersionsClient is an HTTP client for Apple's list. Its certificate is
// issued under Apple's own root, which macOS trusts and other systems do
// not, so that root is trusted here, by this client only.
func VersionsClient() (*http.Client, error) {
	roots, err := x509.SystemCertPool()
	if err != nil {
		roots = x509.NewCertPool()
	}
	if !roots.AppendCertsFromPEM([]byte(appleRootCA)) {
		return nil, errors.New("the Apple root certificate cannot be read")
	}
	return versionsClient(roots), nil
}

func versionsClient(roots *x509.CertPool) *http.Client {
	tr := http.DefaultTransport.(*http.Transport).Clone()
	tr.TLSClientConfig = &tls.Config{RootCAs: roots, MinVersion: tls.VersionTLS12}
	tr.DisableKeepAlives = true // one request a day
	return &http.Client{Transport: tr, Timeout: 30 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return errors.New("Apple's list of versions was redirected")
		}}
}

// FetchOSVersions downloads and reads the list. The request says nothing
// about this server or its Macs.
func FetchOSVersions(req *http.Request, client *http.Client) (OSVersions, error) {
	req.Header.Set("Accept", "application/json")
	req.Header.Set("User-Agent", "mustra")
	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("Apple's list of versions answered %s", resp.Status)
	}
	data, err := io.ReadAll(io.LimitReader(resp.Body, maxVersionsBytes+1))
	if err != nil {
		return nil, err
	}
	return ParseOSVersions(data)
}

// appleRootCA is "Apple Root CA", from https://www.apple.com/certificateauthority/
// (AppleIncRootCertificate.cer), valid until 2035. SHA-256:
// B0B1730ECBC7FF4505142C49F1295E6EDA6BCAED7E2C68C5BE91B5A11001F024.
const appleRootCA = `-----BEGIN CERTIFICATE-----
MIIEuzCCA6OgAwIBAgIBAjANBgkqhkiG9w0BAQUFADBiMQswCQYDVQQGEwJVUzET
MBEGA1UEChMKQXBwbGUgSW5jLjEmMCQGA1UECxMdQXBwbGUgQ2VydGlmaWNhdGlv
biBBdXRob3JpdHkxFjAUBgNVBAMTDUFwcGxlIFJvb3QgQ0EwHhcNMDYwNDI1MjE0
MDM2WhcNMzUwMjA5MjE0MDM2WjBiMQswCQYDVQQGEwJVUzETMBEGA1UEChMKQXBw
bGUgSW5jLjEmMCQGA1UECxMdQXBwbGUgQ2VydGlmaWNhdGlvbiBBdXRob3JpdHkx
FjAUBgNVBAMTDUFwcGxlIFJvb3QgQ0EwggEiMA0GCSqGSIb3DQEBAQUAA4IBDwAw
ggEKAoIBAQDkkakJH5HbHkdQ6wXtXnmELes2oldMVeyLGYne+Uts9QerIjAC6Bg+
+FAJ039BqJj50cpmnCRrEdCju+QbKsMflZ56DKRHi1vUFjczy8QPTc4UadHJGXL1
XQ7Vf1+b8iUDulWPTV0N8WQ1IxVLFVkds5T39pyez1C6wVhQZ48ItCD3y6wsIG9w
tj8BMIy3Q88PnT3zK0koGsj+zrW5DtleHNbLPbU6rfQPDgCSC7EhFi501TwN22IW
q6NxkkdTVcGvL0Gz+PvjcM3mo0xFfh9Ma1CWQYnEdGILEINBhzOKgbEwWOxaBDKM
aLOPHd5lc/9nXmW8Sdh2nzMUZaF3lMktAgMBAAGjggF6MIIBdjAOBgNVHQ8BAf8E
BAMCAQYwDwYDVR0TAQH/BAUwAwEB/zAdBgNVHQ4EFgQUK9BpR5R2Cf70a40uQKb3
R01/CF4wHwYDVR0jBBgwFoAUK9BpR5R2Cf70a40uQKb3R01/CF4wggERBgNVHSAE
ggEIMIIBBDCCAQAGCSqGSIb3Y2QFATCB8jAqBggrBgEFBQcCARYeaHR0cHM6Ly93
d3cuYXBwbGUuY29tL2FwcGxlY2EvMIHDBggrBgEFBQcCAjCBthqBs1JlbGlhbmNl
IG9uIHRoaXMgY2VydGlmaWNhdGUgYnkgYW55IHBhcnR5IGFzc3VtZXMgYWNjZXB0
YW5jZSBvZiB0aGUgdGhlbiBhcHBsaWNhYmxlIHN0YW5kYXJkIHRlcm1zIGFuZCBj
b25kaXRpb25zIG9mIHVzZSwgY2VydGlmaWNhdGUgcG9saWN5IGFuZCBjZXJ0aWZp
Y2F0aW9uIHByYWN0aWNlIHN0YXRlbWVudHMuMA0GCSqGSIb3DQEBBQUAA4IBAQBc
NplMLXi37Yyb3PN3m/J20ncwT8EfhYOFG5k9RzfyqZtAjizUsZAS2L70c5vu0mQP
y3lPNNiiPvl4/2vIB+x9OYOLUyDTOMSxv5pPCmv/K/xZpwUJfBdAVhEedNO3iyM7
R6PVbyTi69G3cN8PReEnyvFteO3ntRcXqNx+IjXKJdXZD9Zr1KIkIxH3oayPc4Fg
xhtbCS+SsvhESPBgOJ4V9T0mZyCKM2r3DYLP3uujL/lTaltkwGMzd/c6ByxW69oP
IQ7aunMZT7XZNn/Bh1XZp5m5MkL72NVxnn6hUrcbvZNCJBIqxw8dtk2cXmPIS4AX
UKqK1drk/NAJBzewdXUh
-----END CERTIFICATE-----
`
