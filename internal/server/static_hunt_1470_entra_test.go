package server

import "testing"

func TestEntraFormKeepsWhatWasTyped(t *testing.T) {
	runPageScript(t, pageStub+`const fmtAgo = String, confirm = () => true;`+
		staticPart(t, "settings.html", "let entraFilled", "async function loadIntegrations")+`
(async () => {
  reply = answer(200, { tenant_id: "old", client_id: "c", secret_set: true }); await loadEntra();
  const typed = () => [el("entra-tenant").value, el("entra-secret").value], out = [typed()];
  el("entra-tenant").value = "new"; el("entra-secret").value = "s";
  await loadEntra(); out.push(typed()); // another integration changed
  reply = answer(400, "GUIDs"); await saveEntra({}); await tick(); out.push(typed());
  reply = answer(200, { tenant_id: "stored" }); await saveEntra({}); await tick(); out.push(typed());
  done(out);
})();`, `[["old", ""], ["new", "s"], ["new", "s"], ["stored", ""]]`)
}
