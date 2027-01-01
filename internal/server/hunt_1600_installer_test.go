package server

import (
	"bytes"
	"strings"
	"testing"
)

func renderInstallPs1(t *testing.T) string {
	t.Helper()
	var buf bytes.Buffer
	if err := installPs1Template.Execute(&buf, installScriptData{DownloadBase: "https://console.example.com",
		NatsURL: "tls://192.0.2.5:4222", HasCA: true, Site: defaultSite, AgentVersion: "1.0.0"}); err != nil {
		t.Fatal(err)
	}
	return buf.String()
}

// Apps & features starts the uninstaller without administrator rights, and it
// starts itself again with them. Start-Process does not quote its arguments, so
// PowerShell was asked to run "C:\Program" and the window closed: the agent
// could not be removed that way at all.
func TestUninstallPs1QuotesItsPathWhenItElevates(t *testing.T) {
	for _, line := range strings.Split(renderInstallPs1(t), "\n") {
		if strings.Contains(line, "-Verb RunAs") {
			if !strings.Contains(line, `"-File", ('"' + $PSCommandPath + '"')`) {
				t.Errorf("the path is not quoted: %s", line)
			}
			return
		}
	}
	t.Error("the uninstaller does not ask for administrator rights")
}
