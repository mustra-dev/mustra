package agent

import "testing"

func TestKeptSDDL(t *testing.T) {
	for in, want := range map[string]string{
		"O:BAG:SYD:AI(A;;FA;;;S-1-5-21-1)(A;ID;FA;;;SY)(A;OICIID;FA;;;BA)": "O:BAG:SYD:(A;;FA;;;S-1-5-21-1)",
		"O:BAG:SYD:PAI(D;;FW;;;WD)(A;;FA;;;SY)":                            "O:BAG:SYD:P(D;;FW;;;WD)(A;;FA;;;SY)",
		"O:BAG:SYD:P":                                                      "O:BAG:SYD:P",
		"O:BAG:SYD:AI(A;ID;FA;;;SY)":                                       "O:BAG:SYD:",
		`O:BAG:SYD:(XA;;FX;;;S-1-1-0;(@User.Title=="PM)" && (Member_of {SID(BA)})))(A;ID;FA;;;SY)`: `O:BAG:SYD:(XA;;FX;;;S-1-1-0;(@User.Title=="PM)" && (Member_of {SID(BA)})))`,
	} {
		if got, ok := keptSDDL(in); !ok || got != want {
			t.Errorf("%s:\n got %s %v\nwant %s", in, got, ok, want)
		}
	}
	for _, in := range []string{"", "O:BAG:SY", "O:BAG:SYD:NO_ACCESS_CONTROL", "O:BAD:(A;;FA;;;SY", "O:BAD:(A)", "O:(D:"} {
		if got, ok := keptSDDL(in); ok {
			t.Errorf("%q kept as %q", in, got)
		}
	}
}
