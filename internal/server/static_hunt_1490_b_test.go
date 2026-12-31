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
