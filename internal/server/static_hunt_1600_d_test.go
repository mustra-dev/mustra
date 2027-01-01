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
