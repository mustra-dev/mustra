package server

import "testing"

// Every save draws the category list again, and took the names typed in the
// other rows with it.
func TestSavingACategoryKeepsTheOtherEdits(t *testing.T) {
	runPageScript(t, `
const input = v => ({ value: v }), icons = { innerHTML: "" };
let rows = [];
const body = { set innerHTML(h) { rows = [...h.matchAll(/data-cat-id="(\w+)"/g)].map(m => {
    const c = categories.find(c => c.id === m[1]);
    const name = input(c.name), pick = { value: c.icon, nextElementSibling: { innerHTML: "" } };
    return { dataset: { catId: c.id }, querySelector: q => q === "[data-cat-name]" ? name : pick };
  }); }, querySelectorAll: () => rows };
const document = { getElementById: id => id === "cats-body" ? body : { options: [1], textContent: "" } };
const icon = () => "", iconOptions = () => "";
let categories = [{ id: "a", name: "A", icon: "" }, { id: "b", name: "B", icon: "" }, { id: "c", name: "C", icon: "" }];
`+staticPart(t, "catalog.html", "let drawnCategories", "async function categoryRequest")+`
const show = () => rows.map(r => [r.dataset.catId, r.querySelector("[data-cat-name]").value, r.querySelector("[data-cat-icon]").value]);
renderCategories();
rows[0].querySelector("[data-cat-name]").value = "A2";
rows[1].querySelector("[data-cat-name]").value = "typed"; rows[1].querySelector("[data-cat-icon]").value = "star";
// A was saved; somebody else renamed C and removed nothing.
categories = [{ id: "a", name: "A2", icon: "" }, { id: "c", name: "C2", icon: "" }, { id: "b", name: "B", icon: "" }];
renderCategories();
done(show());`, `[["a", "A2", ""], ["c", "C2", ""], ["b", "typed", "star"]]`)
}

// Saving a machine answers late, and emptied the form of the one opened
// meanwhile.
func TestSavedMachineLeavesTheOpenMachineAlone(t *testing.T) {
	for now, want := range map[string]string{
		`openMachine({ id: "b", name: "B", mac: "02:00:00:00:00:02" })`: `["Edit B", "02:00:00:00:00:02", "B", ""]`,
		`null`: `["Add a machine", "", "", ""]`,
	} {
		for _, status := range []string{"200", "400"} {
			want := want
			if status == "400" && now == "null" {
				want = `["Edit A", "02:00:00:00:00:01", "A", "not saved: no"]`
			}
			runPageScript(t, formStub+onClickOnceJS(t)+`
let editingMachine = null; const showToast = () => {}, fillVars = () => {}, readVars = () => ({}), loadMachines = () => {};
const send = async (m, u) => { const r = await fetch(u); if (!r.ok) throw new Error("no"); return { data: {} }; };
`+staticPart(t, "provisioning.html", "let machineTurn", "// --- installs")+`
(async () => {
  openMachine({ id: "a", name: "A", mac: "02:00:00:00:00:01" });
  const save = element("m-save").handlers.click();
  `+now+`;
  waiting[0](answer(`+status+`, {})); await save; await tick();
  done([element("m-title").textContent, element("m-mac").value, element("m-name").value, element("m-status").textContent]);
})();`, want)
		}
	}
}
