package netsurvey

import "testing"

func TestVendorNames(t *testing.T) {
	for _, c := range []struct {
		table map[int]string
		id    int
		other string
		want  string
	}{
		{bacnetVendors, 5, "BACnet vendor %d", "Johnson Controls"},
		{bacnetVendors, 65000, "BACnet vendor %d", "BACnet vendor 65000"},
		{profinetVendors, 0x2A, "PI vendor 0x%04x", "Siemens"},
		{profinetVendors, 0xBEEF, "PI vendor 0x%04x", "PI vendor 0xbeef"},
		{enipVendors, 1, "ODVA vendor %d", "Rockwell Automation/Allen-Bradley"},
		{enipVendors, 60000, "ODVA vendor %d", "ODVA vendor 60000"},
	} {
		if got := vendorName(c.table, c.id, c.other); got != c.want {
			t.Errorf("%d: %q, want %q", c.id, got, c.want)
		}
	}
}
