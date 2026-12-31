package server

import "testing"

// A question the server refused, such as one that is too long, was sent
// again with every later one, so the conversation could not go on.
func TestAssistantLeavesOutARefusedQuestion(t *testing.T) {
	runPageScript(t, pageStub+`
let convo = [], convoID = "", asking = null, keepDays = 0; const renderLog = () => {}, setConversation = () => {}, loadConversations = () => {};
const readAnswer = async () => ({ role: "assistant", content: "fine" });
el("as-input").focus = () => {};
`+staticPart(t, "assistant.html", "async function send(", "// readAnswer follows")+`
(async () => {
  reply = answer(400, "too long"); await send("long"); const back = el("as-input").value;
  reply = answer(200, {}); await send("short");
  const sent = calls.map(c => JSON.parse(c.slice(c.indexOf("{"))).messages.map(m => m.content));
  done([back, sent, convo.map(m => m.role), asking]);
})();`, `["long", [["long"], ["short"]], ["user", "error", "user", "assistant"], null]`)
}
