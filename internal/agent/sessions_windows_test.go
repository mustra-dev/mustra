package agent

import (
	"testing"
	"unsafe"
)

// The size of WTSINFOW in the Windows SDK on 64-bit systems.
func TestWTSInfoLayout(t *testing.T) {
	var i wtsInfo
	if unsafe.Sizeof(i) != 216 || unsafe.Offsetof(i.WinStationName) != 32 || unsafe.Offsetof(i.UserName) != 130 || unsafe.Offsetof(i.LogonTime) != 200 {
		t.Errorf("size %d, station %d, user %d, logon %d", unsafe.Sizeof(i), unsafe.Offsetof(i.WinStationName), unsafe.Offsetof(i.UserName), unsafe.Offsetof(i.LogonTime))
	}
	if _, err := windowsSessions(); err != nil {
		t.Error(err)
	}
}
