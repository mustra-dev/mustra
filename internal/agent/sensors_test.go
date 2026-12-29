package agent

import "testing"

func TestParseTabbedAppsInstallDate(t *testing.T) {
	apps := parseTabbedApps([]byte("curl\t8.5.0\tamd64\nlibc6\t2.39\tamd64\nnoversion\n"), func(name, extra string) string {
		if name == "curl" && extra == "amd64" {
			return "2026-01-02"
		}
		return ""
	})
	if len(apps) != 3 || apps[0].InstallDate != "2026-01-02" || apps[1].InstallDate != "" || apps[2].Name != "noversion" {
		t.Fatalf("%+v", apps)
	}
	if rpmInstallDate("x", "1700000000") != "2023-11-14" || rpmInstallDate("x", "") != "" {
		t.Fatal(rpmInstallDate("x", "1700000000"))
	}
}

func TestExeFromDisplayIcon(t *testing.T) {
	cases := map[string]string{
		`C:\Program Files\Google\Chrome\Application\chrome.exe,0`: "chrome",
		`"C:\Program Files\7-Zip\7zFM.exe"`:                       "7zfm",
		`C:\Windows\Installer\{GUID}\icon.ico`:                    "",
		`%SystemRoot%\system32\shell32.dll,-3`:                    "",
		``:                                                        "",
	}
	for in, want := range cases {
		if got := exeFromDisplayIcon(in); got != want {
			t.Errorf("exeFromDisplayIcon(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestParseRPMApps(t *testing.T) {
	out := "openssl-libs\t3.0.7-27.el9\t1700000000\t1\topenssl-3.0.7-27.el9.src.rpm\tRed Hat, Inc.\t(none)\n" +
		"nodejs\t18.20.2-1.module+el9+1\t1700000000\t1\tnodejs-18.20.2-1.module+el9+1.src.rpm\tRed Hat, Inc.\tnodejs:18:9040020240101000000:rhel9\n" +
		"tool\t1-1\t1700000000\t(none)\t(none)\t(none)\n" + // an rpm without module streams, and a package without a source
		"gpg-pubkey\t1-1\t1700000000\t(none)\t(none)\t(none)\t(none)\n" +
		"short\t1\n\n\t\t\t\t\t\t\n"
	apps := parseRPMApps([]byte(out))
	if len(apps) != 3 {
		t.Fatalf("%+v", apps)
	}
	ssl, node, tool := apps[0], apps[1], apps[2]
	if ssl.Version != "3.0.7-27.el9" || ssl.Epoch != "1" || ssl.Source != "openssl" || ssl.SourceVersion != "3.0.7-27.el9" || ssl.Module != "" || ssl.Publisher != "Red Hat, Inc." || ssl.InstallDate == "" {
		t.Errorf("%+v", ssl)
	}
	if node.Module != "nodejs:18" {
		t.Errorf("%+v", node)
	}
	// The server reads a Source as epochs being reported.
	if tool.Source != "tool" || tool.SourceVersion != "1-1" || tool.Epoch != "" || tool.Publisher != "" {
		t.Errorf("%+v", tool)
	}
}
