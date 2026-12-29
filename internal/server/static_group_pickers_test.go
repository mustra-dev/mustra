package server

import (
	"encoding/json"
	"io/fs"
	"os"
	"os/exec"
	"regexp"
	"strings"
	"testing"
)

// A picker that selects only the groups it has an option for drops a deleted
// one, and an empty list means every endpoint. Every form of a record scoped
// to groups fills its picker with app.js chooseGroups.
func TestGroupPickersKeepDeletedGroups(t *testing.T) {
	drops := regexp.MustCompile(`"([a-z-]+-groups)"\)\.options\)?\]?\.forEach\([^\n]*group_ids`)
	reviewed := map[string]bool{
		"jp-groups": true, // says what saving drops, and asks before it covers every endpoint
		"m-groups":  true, // a monitor without groups is refused, not fleet-wide
	}
	err := fs.WalkDir(staticFS, "static", func(path string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() || !strings.HasSuffix(path, ".html") {
			return err
		}
		b, err := staticFS.ReadFile(path)
		if err != nil {
			return err
		}
		for _, m := range drops.FindAllStringSubmatch(string(b), -1) {
			if !reviewed[m[1]] {
				t.Errorf("%s: #%s loses a deleted group; use chooseGroups", path, m[1])
			}
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
}

// The helpers behind the forms, run as the browser runs them.
func TestFormHelpers(t *testing.T) {
	node, err := exec.LookPath("node")
	if err != nil {
		t.Skip("node is not installed")
	}
	b, err := staticFS.ReadFile("static/app.js")
	if err != nil {
		t.Fatal(err)
	}
	src := string(b)
	from, to := strings.Index(src, `const DELETED_GROUP`), strings.Index(src, "// Sends a change made with one click")
	if from < 0 || to < from {
		t.Fatal("the helpers moved in app.js")
	}
	script := `
class Option { constructor(text, value, d, selected) { Object.assign(this, { text, value, selected: !!selected, dataset: {} }); } remove() { this.of.options.splice(this.of.options.indexOf(this), 1); } }
const select = (...v) => { const s = { options: [], add(o) { o.of = s; s.options.push(o); }, get selectedOptions() { return s.options.filter(o => o.selected); } }; v.forEach(x => s.add(new Option(x, x))); return s; };
` + src[from:to] + `
const s = select("a", "b"), out = {};
chooseGroups(s, ["b", "gone"]); out.kept = chosenGroups(s);
chooseGroups(s, chosenGroups(s)); out.again = chosenGroups(s);
chooseGroups(s, ["a"]); out.next = chosenGroups(s); out.options = s.options.length;
chooseGroups(s, null); out.none = chosenGroups(s);
const at = "2027-02-03T18:30:00Z"; out.local = localInputValue(at); out.back = new Date(out.local).toISOString(); out.empty = localInputValue(null);
console.log(JSON.stringify(out));`
	cmd := exec.Command(node, "-e", script)
	cmd.Env = append(os.Environ(), "TZ=America/New_York")
	raw, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("%v\n%s", err, raw)
	}
	var got map[string]any
	if err := json.Unmarshal(raw, &got); err != nil {
		t.Fatalf("%v: %s", err, raw)
	}
	have, _ := json.Marshal(got)
	const want = `{"again":["b","gone"],"back":"2027-02-03T18:30:00.000Z","empty":"","kept":["b","gone"],"local":"2027-02-03T13:30","next":["a"],"none":[],"options":2}`
	if string(have) != want {
		t.Errorf("got  %s\nwant %s", have, want)
	}
}
