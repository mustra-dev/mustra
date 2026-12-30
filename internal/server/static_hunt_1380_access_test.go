package server

import "testing"

// Direct Connect runs one command at a time, and an answer that arrives
// after its session was closed or replaced is not shown in the next one.
func TestShellPageKeepsAnswersInTheirSession(t *testing.T) {
	runPageScript(t, `
const els = {}, clicks = {}, written = [], sent = [];
const document = { getElementById: id => els[id] ||= { value: "", focus() {}, addEventListener: (_, f) => { clicks[id] = f; } } };
const fmtTime = String, loadOpenSessions = () => {}, write = s => written.push(s);
const waiting = [];
const fetch = (url, o) => { sent.push(o.method + " " + url + " " + (o.body || "")); return o.method === "DELETE" ? Promise.resolve(answer(204, "")) : new Promise(r => waiting.push(r)); };
let session = null, history = [], histPos = -1, running = null;
`+staticPart(t, "shell.html", "function attachSession", "async function loadOpenSessions")+
		staticPart(t, "shell.html", `document.getElementById("close").addEventListener`, `document.getElementById("run").addEventListener("click", run)`)+`
const type = c => { document.getElementById("cmd").value = c; return run(); };
(async () => {
  attachSession({ session_id: "a", hostname: "one", working_dir: "/" }, "");
  const cd = type("cd /srv"), early = type("rm -r cache");
  const kept = els.cmd.value;
  waiting.shift()(answer(200, { output: "", working_dir: "/srv", exit_code: 0 })); await cd; await early;
  const after = [els.cwd.textContent, els.run.disabled];
  const slow = type("hostname");
  els.cmd.value = "reboot";
  await clicks.close();
  attachSession({ session_id: "b", hostname: "two", working_dir: "/" }, "");
  const carried = els.cmd.value;
  written.length = 0;
  const next = type("id");
  waiting.shift()(answer(200, { output: "one", working_dir: "/one", exit_code: 0 })); await slow;
  const during = [written.slice(), els.cwd.textContent, els.run.disabled];
  waiting.shift()(answer(200, { output: "root", exit_code: 0 })); await next;
  done([sent, kept, carried, after, during, written, els.run.disabled]);
})();`, `[["POST /api/shell/sessions/a/exec {\"command\":\"cd /srv\"}", "POST /api/shell/sessions/a/exec {\"command\":\"hostname\"}",
		"DELETE /api/shell/sessions/a ", "POST /api/shell/sessions/b/exec {\"command\":\"id\"}"],
		"rm -r cache", "", ["/srv $", false], [["/ $ id"], "/ $", true], ["/ $ id", "root"], false]`)
}
