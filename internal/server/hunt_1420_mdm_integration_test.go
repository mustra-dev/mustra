package server

import (
	"net/http"
	"testing"
)

// A Mac enrolled after the backup that was restored has no record here. It is
// told to come back later: a 401 has it delete its enrollment. It gets nothing,
// and a revoked identity is still refused.
func TestMDMMacFromAfterTheBackupKeepsItsEnrollment(t *testing.T) {
	ts := newMDMTestServer(t)
	mac := ts.enroll(t, ts.mintToken(t, 1), mdmUDIDA)
	for _, body := range []string{authenticatePlist(mdmUDIDA, mdmTestTopic), tokenUpdatePlist(mdmUDIDA)} {
		if rec := mac.send(t, ts, "/mdm/checkin", body); rec.Code != http.StatusOK {
			t.Fatalf("enrolling: %d %s", rec.Code, rec.Body)
		}
	}
	idle := func() int {
		return mac.send(t, ts, "/mdm/connect", reportPlist(mdmUDIDA, "Idle", "", "")).Code
	}
	if code := idle(); code != http.StatusOK {
		t.Fatalf("before the restore: %d", code)
	}
	mdmTestExec(t, `UPDATE mdm_identities SET revoked_at = now() WHERE udid = '`+mdmUDIDA+`'`)
	if code := idle(); code != http.StatusUnauthorized {
		t.Errorf("a revoked identity: %d, want 401", code)
	}
	mdmTestExec(t, `DELETE FROM mdm_identities WHERE udid = '`+mdmUDIDA+`'`)
	mdmTestExec(t, `DELETE FROM mdm_devices WHERE udid = '`+mdmUDIDA+`'`)
	if code := idle(); code != http.StatusServiceUnavailable {
		t.Errorf("after the restore: %d, want 503", code)
	}
	for _, body := range []string{tokenUpdatePlist(mdmUDIDA), authenticatePlist(mdmUDIDA, mdmTestTopic)} {
		if rec := mac.send(t, ts, "/mdm/checkin", body); rec.Code != http.StatusServiceUnavailable {
			t.Errorf("check-in after the restore: %d, want 503", rec.Code)
		}
	}
	if dev, err := ts.st.GetMDMDevice(t.Context(), mdmUDIDA); err != nil || dev != nil {
		t.Errorf("the Mac made itself a record: %v %v", dev, err)
	}
	// A new link puts it back.
	again := ts.enroll(t, ts.mintToken(t, 1), mdmUDIDA)
	for _, body := range []string{authenticatePlist(mdmUDIDA, mdmTestTopic), tokenUpdatePlist(mdmUDIDA)} {
		if rec := again.send(t, ts, "/mdm/checkin", body); rec.Code != http.StatusOK {
			t.Fatalf("enrolling again: %d %s", rec.Code, rec.Body)
		}
	}
}
