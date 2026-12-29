package alas

import (
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"io"
	"net/http"
	"slices"
	"strings"
	"testing"
)

const sample = `<?xml version="1.0"?><updates>
<update type="security"><id>ALAS2023-2026-0001</id><severity>Important</severity>
 <references><reference id="CVE-2026-0001" type="cve"/><reference id="CVE-2026-0001" type="cve"/><reference id="x"/></references>
 <pkglist><collection><package name="curl-minimal" epoch="0" version="8.5.0" release="1.amzn2023.0.4" arch="x86_64"/>
 <package name="curl" epoch="0" version="8.5.0" release="1.amzn2023.0.5" arch="aarch64"/>
 <package name="curl" epoch="0" version="8.5.0" release="1.amzn2023.0.4" arch="x86_64"/>
 <package name="curl-debuginfo" epoch="0" version="8.5.0" release="1.amzn2023.0.4" arch="x86_64"/></collection></pkglist></update>
<update type="security"><id>ALAS2023-2026-0002</id><severity>Medium</severity>
 <pkglist><collection><package name="openssl-libs" epoch="1" version="3.0.8" release="1.amzn2023.0.12" arch="x86_64"/></collection></pkglist></update>
<update type="bugfix"><id>ALAS2023-2026-0003</id><pkglist><collection><package name="curl" epoch="0" version="99" release="1"/></collection></pkglist></update>
<update type="security"><id>"&gt;evil</id><pkglist><collection><package name="curl" epoch="0" version="99" release="1"/></collection></pkglist></update>
</updates>`

func TestLookup(t *testing.T) {
	fixes, err := parse(strings.NewReader(sample))
	if err != nil {
		t.Fatal(err)
	}
	ix := &Index{fixes: fixes}
	got := ix.Lookup("curl", "8.5.0-1.amzn2023.0.3")
	if len(got) != 1 || got[0].ID != "ALAS2023-2026-0001" || got[0].Severity != "high" || got[0].Fixed != "8.5.0-1.amzn2023.0.4" ||
		!slices.Equal(got[0].CVEIDs, []string{"CVE-2026-0001"}) || got[0].Summary != "Security update for curl" {
		t.Fatalf("%+v", got)
	}
	for _, c := range [][2]string{{"curl", "8.5.0-1.amzn2023.0.4"}, {"openssl-libs", "1:3.0.8-1.amzn2023.0.12"}, {"curl-debuginfo", "1-1"}, {"other", "1-1"}} {
		if got := ix.Lookup(c[0], c[1]); len(got) != 0 {
			t.Errorf("%v: %+v", c, got)
		}
	}
	if got := ix.Lookup("openssl-libs", "1:3.0.8-1.amzn2023.0.3"); len(got) != 1 {
		t.Errorf("an epoch hides a finding: %+v", got)
	}
}

type answers map[string]string

func (a answers) RoundTrip(r *http.Request) (*http.Response, error) {
	body, ok := a[r.URL.String()]
	code := 200
	if !ok {
		code = 404
	}
	return &http.Response{StatusCode: code, Status: http.StatusText(code), Body: io.NopCloser(strings.NewReader(body)), Header: http.Header{}, Request: r}, nil
}

func TestRefresh(t *testing.T) {
	var packed bytes.Buffer
	zw := gzip.NewWriter(&packed)
	_, _ = zw.Write([]byte(sample))
	_ = zw.Close()
	sum := sha256.Sum256(packed.Bytes())
	repomd := func(href, sum string) string {
		return `<repomd><data type="primary"/><data type="updateinfo"><checksum type="sha256">` + sum + `</checksum><location href="` + href + `"/></data></repomd>`
	}
	base := host + "al2023/core/guids/abc/x86_64/"
	good := answers{mirrorList: base + "\n", base + "repodata/repomd.xml": repomd("repodata/updateinfo.xml.gz", hex.EncodeToString(sum[:])),
		base + "repodata/updateinfo.xml.gz": packed.String()}
	old := httpClient.Transport
	t.Cleanup(func() { httpClient.Transport = old })
	ix := &Index{}
	httpClient.Transport = good
	if err := ix.Refresh(context.Background()); err != nil || !ix.Loaded() {
		t.Fatalf("%v", err)
	}
	for name, change := range map[string]answers{
		"another host": {mirrorList: "https://evil.example/"}, "another host by prefix": {mirrorList: "https://cdn.amazonlinux.com.evil.example/"},
		"a wrong checksum":   {base + "repodata/repomd.xml": repomd("repodata/updateinfo.xml.gz", strings.Repeat("0", 64))},
		"a file elsewhere":   {base + "repodata/repomd.xml": repomd("../../../x", hex.EncodeToString(sum[:]))},
		"no advisories file": {base + "repodata/repomd.xml": "<repomd/>"},
	} {
		bad := answers{}
		for k, v := range good {
			bad[k] = v
		}
		for k, v := range change {
			bad[k] = v
		}
		httpClient.Transport = bad
		if err := ix.Refresh(context.Background()); err == nil {
			t.Errorf("%s is accepted", name)
		}
		if len(ix.Lookup("curl", "8.5.0-1.amzn2023.0.3")) != 1 {
			t.Errorf("%s: what was known is gone", name)
		}
	}
}

func FuzzParse(f *testing.F) {
	f.Add([]byte(sample))
	f.Add([]byte("<updates><update type='security'><id>ALAS2023-2026-1</id><pkglist><collection><package name='a' version='~' release='^'/>"))
	f.Fuzz(func(t *testing.T, data []byte) {
		fixes, err := parse(bytes.NewReader(data))
		if err != nil {
			return
		}
		ix := &Index{fixes: fixes}
		for name := range fixes {
			ix.Lookup(name, "1-1")
		}
	})
}
