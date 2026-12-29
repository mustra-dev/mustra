package server

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/mustra-dev/mustra/internal/idgen"
	"github.com/mustra-dev/mustra/internal/proto"
	"github.com/mustra-dev/mustra/internal/server/auth"
	"github.com/mustra-dev/mustra/internal/store"
)

// reimaged records an install of old's machine and enrolls a new agent with
// the token from its answer file.
func (f *replacementFixture) reimaged(by string, keep bool) (installID, newID string) {
	f.t.Helper()
	ctx := context.Background()
	im, err := f.st.SaveProvisioningImage(ctx, store.ProvisioningImage{ID: idgen.New("pim-"), Name: "it " + idgen.New(""), Family: "debian"})
	if err != nil {
		f.t.Fatal(err)
	}
	f.t.Cleanup(func() { _, _ = f.st.DeleteProvisioningImage(context.Background(), im.ID) })
	r := idgen.New("")[:8]
	mac := "02:20:" + r[0:2] + ":" + r[2:4] + ":" + r[4:6] + ":" + r[6:8]
	m, err := f.st.SaveProvisioningMachine(ctx, store.ProvisioningMachine{ID: idgen.New("pmc-"), MAC: mac, Name: "it", ImageID: im.ID, Variables: map[string]string{}})
	if err != nil {
		f.t.Fatal(err)
	}
	f.t.Cleanup(func() { _, _ = f.st.DeleteProvisioningMachine(context.Background(), m.ID) })
	installID = idgen.New("pin-")
	if err := f.st.StartProvisioningInstall(ctx, store.NewProvisioningInstall{ID: installID, MachineID: m.ID, MAC: mac, Hostname: "it", ImageID: im.ID, Family: "debian",
		AnswerTokenHash: idgen.New("h"), StatusTokenHash: idgen.New("h"), AnswerExpiresAt: time.Now().Add(time.Hour), StatusExpiresAt: time.Now().Add(time.Hour),
		ArmedBy: by, ReimageOf: f.oldID, KeepPlace: keep}); err != nil {
		f.t.Fatal(err)
	}
	tok, hash := idgen.New("etk-"), idgen.New("hash-")
	if err := f.st.CreateEnrollmentToken(ctx, store.EnrollmentToken{ID: tok, Label: "it", MaxUses: 1, ExpiresAt: time.Now().Add(time.Hour)}, hash); err != nil {
		f.t.Fatal(err)
	}
	if err := f.st.SetProvisioningInstallEnrollToken(ctx, installID, tok); err != nil {
		f.t.Fatal(err)
	}
	newID, _, err = f.st.EnrollWithToken(ctx, hash, "", idgen.New("agt-re-"), "secret")
	if err != nil {
		f.t.Fatal(err)
	}
	if err := f.st.UpsertOnRegister(ctx, newID, proto.AgentInfo{Hostname: "ring-" + f.oldID, OS: "linux"}); err != nil {
		f.t.Fatal(err)
	}
	f.t.Cleanup(func() { _ = f.st.DeleteAgent(context.Background(), newID) })
	return installID, newID
}

func (f *replacementFixture) install(id string) store.ProvisioningInstall {
	f.t.Helper()
	list, err := f.st.ListProvisioningInstalls(context.Background(), 200)
	if err != nil {
		f.t.Fatal(err)
	}
	i := slices.IndexFunc(list, func(in store.ProvisioningInstall) bool { return in.ID == id })
	if i < 0 {
		f.t.Fatalf("no install %s", id)
	}
	return list[i]
}

// The endpoint a reimage enrolls takes the old one's place only when that
// was asked for, only once the old agent is gone, and only as far as the
// person who asked may still go.
func TestReimageKeepsItsPlace(t *testing.T) {
	f := newReplacementFixture(t)
	ctx := context.Background()
	who, _ := f.person(nil, replacementPerms...)
	group := staticGroup(t, f.st, "manual", f.oldID)
	f.set(f.oldID, "owner", "Jane Smith")

	without, plain := f.reimaged(who.Username, false)
	kept, newID := f.reimaged(who.Username, true)

	// Still online: the disk is not erased yet, so nothing moves.
	f.s.settleReimages(ctx)
	if in := f.install(kept); len(in.Carried) != 0 || !f.managed(f.oldID) {
		t.Fatalf("settled while the old agent was online: %+v", in)
	}

	f.s.live.setAgent(time.Nanosecond, 0, "")
	time.Sleep(time.Millisecond)
	f.s.settleReimages(ctx)
	in := f.install(kept)
	if len(in.Carried) == 0 || in.AgentID != newID {
		t.Fatalf("not settled: %+v", in)
	}
	if got := f.members(group); !slices.Contains(got, newID) || slices.Contains(got, plain) {
		t.Errorf("group members: %v", got)
	}
	if got := f.value(newID, "owner"); got != "Jane Smith" {
		t.Errorf("owner of the new endpoint: %q", got)
	}
	if f.managed(f.oldID) {
		t.Error("the old endpoint was not retired")
	}
	if in := f.install(without); len(in.Carried) != 0 || f.value(plain, "owner") != "" {
		t.Errorf("a reimage that did not ask to keep its place did: %+v", in)
	}
	// Settled once: what an operator changes afterwards stays changed.
	f.set(newID, "owner", "John Doe")
	f.s.settleReimages(ctx)
	if got := f.value(newID, "owner"); got != "John Doe" {
		t.Errorf("a settled reimage was settled again: owner %q", got)
	}
}

func TestReimageKeepsNothingWithoutRights(t *testing.T) {
	f := newReplacementFixture(t)
	ctx := context.Background()
	group := staticGroup(t, f.st, "manual", f.oldID)
	who, _ := f.person(nil, auth.PermDeployManage, auth.PermFleetRead) // no groups.manage any more
	id, newID := f.reimaged(who.Username, true)
	f.s.live.setAgent(time.Nanosecond, 0, "")
	time.Sleep(time.Millisecond)
	f.s.settleReimages(ctx)
	in := f.install(id)
	if len(in.Carried) != 1 || in.Carried[0].Status != replRefused || !strings.Contains(in.Carried[0].Detail, auth.PermGroupsManage) {
		t.Errorf("results: %+v", in.Carried)
	}
	if slices.Contains(f.members(group), newID) || !f.managed(f.oldID) {
		t.Error("something was carried over without the right to")
	}
}

// A preview is what the install would get, minus every secret, and it
// starts nothing: no enrollment token, no install, no arming.
func TestPreviewAnswerFile(t *testing.T) {
	s, st := provisioningTestServer(t)
	ctx := context.Background()
	setProvisioning(t, st, provisioningConfig{Enabled: true, BootURL: "http://10.0.0.5:8069"})
	t.Cleanup(func() { setProvisioning(t, st, provisioningConfig{}) })
	preview := func(id string) (previewAnswerResponse, *httptest.ResponseRecorder) {
		r := httptest.NewRequest(http.MethodGet, "/x", nil)
		r.SetPathValue("id", id)
		w := httptest.NewRecorder()
		s.handlePreviewProvisioningAnswer(w, r)
		var out previewAnswerResponse
		_ = json.Unmarshal(w.Body.Bytes(), &out)
		return out, w
	}
	const admin, source, key = "correct horse battery", "share-secret-77", "AAAAA-BBBBB-CCCCC-DDDDD-EEEEE"
	url := func(names ...string) map[string]store.ProvisioningAsset {
		out := map[string]store.ProvisioningAsset{}
		for _, n := range names {
			out[n] = store.ProvisioningAsset{URL: "http://d.example/" + n}
		}
		return out
	}
	for family, c := range map[string]struct {
		assets map[string]store.ProvisioningAsset
		vars   map[string]string
	}{
		"debian":  {url("kernel", "initrd"), nil},
		"ubuntu":  {url("kernel", "initrd"), nil},
		"windows": {url("wimboot", "bcd", "boot.sdi", "boot.wim"), map[string]string{"product_key": key}},
	} {
		t.Run(family, func(t *testing.T) {
			im := store.ProvisioningImage{ID: idgen.New("pim-"), Name: family + idgen.New(""), Family: family, Assets: c.assets, InstallSource: "http://d.example/src", SourceUser: "installer"}
			if family == "windows" {
				im.InstallSource = `\\files.example\win11`
			}
			var err error
			if im.SourceSecret, err = s.sealProvisioningSecret(source, "image-source", im.ID); err != nil {
				t.Fatal(err)
			}
			saved, err := st.SaveProvisioningImage(ctx, im)
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _, _ = st.DeleteProvisioningImage(context.Background(), saved.ID) })
			r := idgen.New("")[:8]
			m := store.ProvisioningMachine{ID: idgen.New("pmc-"), MAC: "02:30:" + r[0:2] + ":" + r[2:4] + ":" + r[4:6] + ":" + r[6:8], Name: "pv-" + r[:6], ImageID: saved.ID, Variables: c.vars}
			if m.AdminSecret, err = s.sealProvisioningSecret(admin, "machine-admin", m.ID); err != nil {
				t.Fatal(err)
			}
			sm, err := st.SaveProvisioningMachine(ctx, m)
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _, _ = st.DeleteProvisioningMachine(context.Background(), sm.ID) })

			count := func() int { l, _ := st.ListEnrollmentTokens(ctx); return len(l) }
			tokens := count()
			got, w := preview(sm.ID)
			if w.Code != http.StatusOK {
				t.Fatalf("%d %s", w.Code, w.Body)
			}
			// Windows runs its commands encoded; look inside them too.
			for _, enc := range regexp.MustCompile(`-EncodedCommand ([A-Za-z0-9+/=]+)`).FindAllStringSubmatch(got.Content, -1) {
				raw, err := base64.StdEncoding.DecodeString(enc[1])
				if err != nil {
					t.Fatal(err)
				}
				got.Content += strings.ReplaceAll(string(raw), "\x00", "")
			}
			if got.File != answerFileName[family] || !strings.Contains(got.Content, sm.Name) || !strings.Contains(got.Content, previewHidden) ||
				!strings.Contains(got.Content, "/boot/status/"+previewHidden) {
				t.Errorf("%s:\n%s", got.File, got.Content)
			}
			for _, secret := range []string{admin, source, key, "$6$", "mte_", "mps_"} {
				if strings.Contains(got.Content, secret) {
					t.Errorf("the preview shows %q", secret)
				}
			}
			after, _ := st.GetProvisioningMachine(ctx, sm.ID)
			if count() != tokens || after.InstallNextBoot {
				t.Error("previewing issued a token or armed the machine")
			}
		})
	}
	if _, w := preview("pmc-none"); w.Code != http.StatusNotFound {
		t.Errorf("unknown machine: %d", w.Code)
	}
}
