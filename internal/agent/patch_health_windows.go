//go:build windows

package agent

import (
	"context"
	"errors"
	"fmt"
	"unsafe"

	"golang.org/x/sys/windows"
)

// sampleUnits reads every Win32 service from the Service Control Manager.
func sampleUnits(ctx context.Context) (map[string]unitState, error) {
	scm, err := windows.OpenSCManager(nil, nil, windows.SC_MANAGER_CONNECT|windows.SC_MANAGER_ENUMERATE_SERVICE)
	if err != nil {
		return nil, fmt.Errorf("open service control manager: %w", err)
	}
	defer windows.CloseServiceHandle(scm)
	entries, err := enumWin32Services(scm)
	if err != nil {
		return nil, err
	}
	if len(entries) == 0 {
		return nil, errors.New("Windows listed no services")
	}
	units := make(map[string]unitState, len(entries))
	for _, e := range entries {
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		st := e.ServiceStatusProcess
		s := winService{Name: windows.UTF16PtrToString(e.ServiceName), Type: st.ServiceType,
			State: st.CurrentState, ExitCode: st.Win32ExitCode, PID: st.ProcessId}
		readWinServiceConfig(scm, e.ServiceName, &s)
		units[s.Name] = s.unit()
	}
	return units, nil
}

// readWinServiceConfig fills in how the service is started. A protected
// service may refuse, which leaves it unread and so not watched.
func readWinServiceConfig(scm windows.Handle, name *uint16, s *winService) {
	s.Unread = true
	h, err := windows.OpenService(scm, name, windows.SERVICE_QUERY_CONFIG)
	if err != nil {
		return
	}
	defer windows.CloseServiceHandle(h)
	// 8 KiB is the most either call returns. In uint64s for alignment: the
	// structures start with, or hold, pointers.
	var buf [1024]uint64
	size, need := uint32(len(buf)*8), uint32(0)
	cfg := (*windows.QUERY_SERVICE_CONFIG)(unsafe.Pointer(&buf[0]))
	if windows.QueryServiceConfig(h, cfg, size, &need) != nil {
		return
	}
	s.StartType, s.Path = cfg.StartType, windows.UTF16PtrToString(cfg.BinaryPathName)
	if s.StartType != winStartAutomatic {
		s.Unread = false
		return // the rest matters only to services started at boot
	}
	p := (*byte)(unsafe.Pointer(&buf[0]))
	if windows.QueryServiceConfig2(h, windows.SERVICE_CONFIG_DELAYED_AUTO_START_INFO, p, size, &need) != nil {
		return
	}
	s.Delayed = (*windows.SERVICE_DELAYED_AUTO_START_INFO)(unsafe.Pointer(&buf[0])).IsDelayedAutoStartUp != 0
	if windows.QueryServiceConfig2(h, windows.SERVICE_CONFIG_TRIGGER_INFO, p, size, &need) != nil {
		return
	}
	s.Triggers = *(*uint32)(unsafe.Pointer(&buf[0])) != 0 // SERVICE_TRIGGER_INFO.cTriggers
	s.Unread = false
}
