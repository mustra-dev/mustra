package server

import "testing"

// An Ansible Vault password has no username, and the form hides the field for
// it, so asking for one there leaves nothing to fill in.
func TestAnAnsibleVaultPasswordNeedsNoUsername(t *testing.T) {
	runPageScript(t, `
const els = {}, log = [];
const document = { getElementById: id => els[id] ??= { value: "", addEventListener(_, f) { this.click = f; } } };
const alert = m => log.push(m), loadCredentials = () => {};
global.fetch = async (_, o) => { const b = JSON.parse(o.body); log.push([b.auth_type, b.username]); return answer(200, {}); };
`+staticPart(t, "agents.html", `document.getElementById("cred-add")`, "let scanResults")+`
(async () => {
  const add = async (type, user) => {
    Object.entries({ name: "n", username: user, type, secret: "s", passphrase: "" }).forEach(([k, v]) => document.getElementById("cred-" + k).value = v);
    await els["cred-add"].click();
  };
  await add("ansible_vault", ""); await add("ansible_vault", "typed before"); await add("password", ""); await add("password", "root");
  done(log);
})();`, `[["ansible_vault",""],["ansible_vault",""],"name, username, and secret are all required",["password","root"]]`)
}

// Models put blank lines and bullets between numbered steps. Each piece is a
// list of its own here, and every step was shown as number 1.
func TestAssistantKeepsTheNumbersOfAList(t *testing.T) {
	runPageScript(t, staticPart(t, "assistant.html", "function renderMarkdown", "</script>")+`
const starts = s => [...renderMarkdown(s).matchAll(/<ol( start="[^"]*")?>/g)].map(m => m[1] || "");
done([starts("1. a\n\n2. b\n\n3. c"), starts("1. a\n   - x\n2. b\n3. c\n   - y\n4. d"), starts("1. a\n2. b"),
  starts("99999999999999999999999. a"), renderMarkdown("3) <b>")]);`,
		`[[""," start=\"2\""," start=\"3\""],[""," start=\"2\""," start=\"4\""],[""],[],"<ol start=\"3\"><li>&#60;b&#62;</li></ol>"]`)
}

// settingsForms is enough of a page for the forms of Settings: each field
// belongs to the panel its ID begins with.
const settingsForms = `
const els = {}, document = { getElementById: id => els[id] ??= { id, value: "", checked: false, isConnected: true, dataset: {}, options: [1], style: {},
    addEventListener(_, f) { this.click = f; }, closest: () => ({ contains: el => el.id.split("-")[0] === id.split("-")[0] }) },
  querySelectorAll: () => Object.values(els) };
const window = { location: { origin: "https://m" } }, statusPill = () => {}, renderStreamSettings = () => {}, renderRecordSettings = () => {}, renderFleet = () => {}, renderMDMEnroll = () => {},
  renderLogoPreview = () => {}, setupDuration = () => {}, setDuration = () => {}, setTimeout = () => {};
const field = id => document.getElementById(id);
`

// Two forms share a page: saving one filled the other in again from what is
// stored, and what had been typed there was gone.
func TestSavingOneSettingsFormKeepsWhatIsTypedInTheOthers(t *testing.T) {
	load := staticPart(t, "settings.html", "function keepOtherForms(", "// --- Console logo ---")
	save := staticPart(t, "settings.html", "async function saveSettings(", "// --- Identity providers")
	runPageScript(t, settingsForms+load+save+`
let stored = { import_allowed_hosts: "a", webhook_allowed_hosts: "b" };
global.fetch = async (_, o) => { if (o) Object.assign(stored, JSON.parse(o.body)); return answer(200, { ...stored }); };
(async () => {
  await loadSettings();
  const first = [field("import-allowed-hosts").value, field("webhook-allowed-hosts").value];
  field("import-allowed-hosts").value = " typed "; field("webhook-allowed-hosts").value = "half typed";
  await saveSettings({ import_allowed_hosts: "typed" }, "import-allowlist-save-status");
  await Promise.resolve(); for (let i = 0; i < 20; i++) await null;
  done([first, field("import-allowed-hosts").value, field("webhook-allowed-hosts").value]);
})();`, `[["a","b"],"typed","half typed"]`)

	// A template that uses a macro is refused until the macro is saved, so
	// saving the macro with the template half written is the usual order.
	email := staticPart(t, "settings.html", "let emailKindsData", `document.getElementById("update-save")`)
	runPageScript(t, settingsForms+staticPart(t, "settings.html", "function keepOtherForms(", "async function loadSettings(")+email+`
const reply = { kinds: [{ kind: "alert", label: "Alert", default: {}, custom: { subject: "old" } }], shared: { vars: { a: "1" }, macros: "m" } };
global.fetch = async () => answer(200, reply);
(async () => {
  field("et-kind").value = "alert"; await loadEmailTemplates();
  field("et-text").value = "Hello {{template \"sig\" .}}"; field("shared-x");
  field("et-shared-status").closest = () => ({ contains: el => /vars-input|macros/.test(el.id) });
  field("et-macros").value = "typed";
  await field("et-shared-save").click();
  const kept = field("et-text").value;
  field("et-status").closest = () => ({ contains: el => /et-(subject|text|html|kind)/.test(el.id) });
  field("et-macros").value = "typed again";
  await field("et-save").click();
  done([kept, field("et-macros").value, field("et-subject").value]);
})();`, `["Hello {{template \"sig\" .}}","typed again","old"]`)
}

// The server never shows the token again, and saving emptied the field: one
// generated here could not be copied to the identity provider afterwards.
func TestASavedSCIMTokenStaysToBeCopied(t *testing.T) {
	runPageScript(t, settingsForms+
		staticPart(t, "settings.html", "function keepOtherForms(", "// --- Console logo ---")+
		staticPart(t, "settings.html", "async function saveSettings(", "// --- Identity providers")+
		staticPart(t, "settings.html", `document.getElementById("scim-save")`, `document.getElementById("uninstall-save")`)+`
let status = 200;
global.fetch = async () => answer(status, { scim_token_set: true });
(async () => {
  field("scim-token").value = "abc"; await field("scim-save").click(); for (let i = 0; i < 20; i++) await null;
  const saved = [field("scim-token").value, /copy/i.test(field("scim-save-status").textContent)];
  status = 400; field("scim-token").value = "bad"; await field("scim-save").click(); for (let i = 0; i < 20; i++) await null;
  done([saved, field("scim-token").value, /^failed/.test(field("scim-save-status").textContent)]);
})();`, `[["abc",true],"bad",true]`)
}

// Sync now saves first. A refused save was followed by a sync with the old
// settings, whose "done" covered up the refusal.
func TestDirectorySyncStopsWhenTheSaveIsRefused(t *testing.T) {
	runPageScript(t, settingsForms+staticPart(t, "settings.html", "function directoryBody()", "// --- Message buffer ---")+`
const calls = [], loadDirectory = () => {}; let status = 400;
global.fetch = async url => { calls.push(url); return answer(status, status === 400 ? "enter the password again" : {}); };
(async () => {
  await field("dir-sync").click(); for (let i = 0; i < 20; i++) await null;
  const refused = [calls.splice(0), field("dir-save-status").textContent];
  status = 200; await field("dir-sync").click(); for (let i = 0; i < 20; i++) await null;
  done([refused, calls]);
})();`, `[[["/api/directory"],"failed: enter the password again"],["/api/directory","/api/directory/sync"]]`)
}
