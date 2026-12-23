package agent

import "golang.org/x/sys/windows"

// procSetThreadPriority is declared in sbom_windows.go.

// lowerThreadPriority enters background processing mode for the calling
// thread, which lowers both its CPU and its I/O priority. The caller
// locks the goroutine to the thread and lets the thread end with it.
func lowerThreadPriority() {
	const threadModeBackgroundBegin = 0x00010000
	if procSetThreadPriority.Find() == nil {
		_, _, _ = procSetThreadPriority.Call(uintptr(windows.CurrentThread()), threadModeBackgroundBegin)
	}
}
