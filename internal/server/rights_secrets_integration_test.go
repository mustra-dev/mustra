package server

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/mustra-dev/mustra/internal/idgen"
	"github.com/mustra-dev/mustra/internal/server/vault"
	"github.com/mustra-dev/mustra/internal/store"
)

func TestReadingAnEndpointsSecretNeedsRightsOverIt(t *testing.T) {
	f := newRightsFixture(t)
	v, err := vault.New(f.st, []byte(strings.Repeat("k", 32)))
	f.must(err)
	f.s.vault = v

	const key, pin, download = "POST /api/enforce/recovery-keys/{agent}/{key}/reveal", "POST /api/mdm/commands/{id}/reveal-pin",
		"GET /api/certificates/apps/credentials/{id}/download"
	mac := func(agent string) string {
		udid, id := idgen.New("udid-"), idgen.New("cmd-")
		f.sql(`INSERT INTO mdm_devices (udid, agent_id) VALUES ($1, $2)`, udid, agent)
		f.after(func(context.Context) { f.sql(`DELETE FROM mdm_devices WHERE udid = $1`, udid) })
		sealed, err := f.s.mdmSeal(mdmPINAAD(id), "123456")
		f.must(err)
		f.must(f.st.EnqueueMDMCommand(f.ctx, store.MDMCommand{UUID: id, UDID: udid, RequestType: "DeviceLock", Payload: []byte("x"), PINSealed: sealed, RequestedBy: "test"}))
		return id
	}
	credential := func(mode, agent string) string {
		id, until := idgen.New("ac-"), time.Now().Add(time.Hour)
		sealed, err := sealWith(v, materialAAD(id), "the secret")
		f.must(err)
		f.must(f.st.SaveAppCredential(f.ctx, store.AppCredential{ID: id, AppName: id, Mode: mode, PushAgentID: agent}))
		f.sql(`UPDATE app_credentials SET material = $2, material_until = $3 WHERE id = $1`, id, sealed, until)
		f.after(func(ctx context.Context) { _ = f.st.DeleteAppCredential(ctx, id) })
		return id
	}
	for _, agent := range []string{f.mine, f.other} {
		enc, err := v.Seal("recovery password", vault.BitLockerAAD(agent, "k1"))
		f.must(err)
		f.must(f.st.UpsertBitLockerKey(f.ctx, store.BitLockerKey{AgentID: agent, Mount: "C:", KeyID: "k1", PasswordEnc: enc}))
	}
	f.refused("their recovery key", key, "", "agent", f.other, "key", "k1")
	f.refused("their Mac's PIN", pin, "", "id", mac(f.other))
	f.refused("the PIN of a Mac in no group", pin, "", "id", mac(""))
	f.refused("a credential pushed to them", download, "", "id", credential("push", f.other))

	for what, w := range map[string]string{
		"recovery password": f.allowed("my recovery key", key, "", "agent", f.mine, "key", "k1").Body.String(),
		"123456":            f.allowed("my Mac's PIN", pin, "", "id", mac(f.mine)).Body.String(),
		"the secret":        f.allowed("a credential pushed to mine", download, "", "id", credential("push", f.mine)).Body.String(),
	} {
		if !strings.Contains(w, what) {
			t.Errorf("answer %q, want %q in it", w, what)
		}
	}
	f.allowed("a credential no endpoint gets", download, "", "id", credential("download", ""))
}
