package agent

import (
	"errors"
	"os"
	"path/filepath"
	"testing"
)

// fakeTools puts nothing but these shell scripts on the PATH.
func fakeTools(t *testing.T, tools map[string]string) {
	t.Helper()
	dir := t.TempDir()
	for name, script := range tools {
		if err := os.WriteFile(filepath.Join(dir, name), []byte("#!/bin/sh\n"+script+"\n"), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	t.Setenv("PATH", dir)
}

// Fedora ships dpkg for building Debian packages. Its database is empty,
// and dpkg-query then prints nothing and ends well.
func TestInstalledAppsPassOverAnEmptyPackageTool(t *testing.T) {
	const bash = `printf 'bash\t5.2.37-1\t1700000000\t0\tbash-5.2.37-1.src.rpm\tFedora\t(none)\n'`
	fakeTools(t, map[string]string{"dpkg-query": "exit 0", "rpm": bash})
	apps, err := collectAppsLinux(t.Context())
	if err != nil || len(apps) != 1 || apps[0].Name != "bash" {
		t.Fatalf("with an empty dpkg and rpm's packages: %+v, %v", apps, err)
	}
	fakeTools(t, map[string]string{"dpkg-query": `printf 'dash\t0.5\tamd64\tdash\t0.5\n'`, "rpm": "exit 0"})
	if apps, err = collectAppsLinux(t.Context()); err != nil || len(apps) != 1 || apps[0].Name != "dash" {
		t.Fatalf("with dpkg's packages and an empty rpm: %+v, %v", apps, err)
	}
	fakeTools(t, map[string]string{"dpkg-query": "exit 0"})
	if apps, err = collectAppsLinux(t.Context()); err != nil || len(apps) != 0 {
		t.Fatalf("with no packages at all: %+v, %v", apps, err)
	}
	fakeTools(t, nil)
	if _, err = collectAppsLinux(t.Context()); !errors.Is(err, errSensorUnsupported) {
		t.Fatalf("no package tool at all: %v, want not supported here", err)
	}
}

// A Debian with rpm for building packages: when dpkg fails, rpm's empty
// database must not empty the list of what is installed.
func TestInstalledAppsFailedToolIsNotEmpty(t *testing.T) {
	for name, tools := range map[string]map[string]string{
		"dpkg fails, rpm is empty": {"dpkg-query": "exit 2", "rpm": "exit 0"},
		"rpm fails, dpkg is empty": {"dpkg-query": "exit 0", "rpm": "exit 1"},
		"only dpkg, and it fails":  {"dpkg-query": "exit 2"},
	} {
		fakeTools(t, tools)
		if apps, err := collectAppsLinux(t.Context()); err == nil || errors.Is(err, errSensorUnsupported) {
			t.Errorf("%s: %+v, %v; want the failure", name, apps, err)
		}
	}
}
