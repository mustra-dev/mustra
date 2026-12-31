package agent

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"

	"github.com/mustra-dev/mustra/internal/proto"
)

// secretWrite puts a renewed application credential in place (see
// proto.SecretWriteJob): backs the file up, writes it with the old mode
// (0600 when new), reloads, and puts back what was there if the reload fails.
func secretWrite(ctx context.Context, job proto.SecretWriteJob) (string, error) {
	if !filepath.IsAbs(job.Path) {
		return "", errors.New("the path must be absolute")
	}
	if job.Content == "" {
		return "", errors.New("nothing to write")
	}
	old, readErr := os.ReadFile(job.Path)
	var data []byte
	if job.Key != "" {
		if readErr != nil {
			return "", fmt.Errorf("read %s to replace %s in it: %w", job.Path, job.Key, readErr)
		}
		out, err := replaceKeyValue(string(old), job.Key, job.Content)
		if err != nil {
			return "", err
		}
		data = []byte(out)
	} else {
		data = []byte(job.Content)
	}
	f, err := replaceFile(job.Path, data, 0o600, backupStamp())
	if err != nil {
		return "", err
	}
	var report strings.Builder
	what := job.Path
	if job.Key != "" {
		what = job.Key + " in " + job.Path
	}
	fmt.Fprintf(&report, "Wrote %s", what)
	if f.backup != "" {
		fmt.Fprintf(&report, " (backup %s)", f.backup)
	}
	report.WriteString(".\n")
	if job.ReloadCmd != "" {
		if out, err := runReload(ctx, job.ReloadCmd); err != nil {
			outcome := undoAll([]replacedFile{f}, "file")
			_, _ = runReload(context.WithoutCancel(ctx), job.ReloadCmd)
			return fmt.Sprintf("Wrote %s, then took it back.\n", what), fmt.Errorf("reload failed: %v %s; %s", err, strings.TrimSpace(out), outcome)
		}
		fmt.Fprintf(&report, "Reloaded with: %s\n", job.ReloadCmd)
	}
	return report.String(), nil
}

// replaceKeyValue sets key's value on its line, keeping the separator and
// any quotes the old value had. It refuses a file without the key, or with
// it more than once, rather than guess.
func replaceKeyValue(text, key, value string) (string, error) {
	if strings.ContainsAny(value, "\r\n") {
		return "", errors.New("a value written into a line cannot span lines; write the whole file instead")
	}
	// [ \t] and not \s, which takes a line break too: the value of an empty
	// "KEY=" would be the whole next line.
	re := regexp.MustCompile(`(?m)^([ \t]*(?:export[ \t]+)?` + regexp.QuoteMeta(key) + `[ \t]*[=:][ \t]*)(["']?)(.*?)(["']?)(\s*)$`)
	matches := re.FindAllStringSubmatchIndex(text, -1)
	switch len(matches) {
	case 0:
		return "", fmt.Errorf("no %s line in the file", key)
	case 1:
	default:
		return "", fmt.Errorf("%s appears %d times in the file; write the whole file instead", key, len(matches))
	}
	m := matches[0]
	open, closeQ := text[m[4]:m[5]], text[m[8]:m[9]]
	if open != closeQ {
		open, closeQ = "", ""
	}
	before := text[m[2]:m[3]]
	if m[6] == m[7] && strings.HasSuffix(before, ":") {
		before += " " // YAML reads "key:value" as one word
	}
	return text[:m[2]] + before + open + value + closeQ + text[m[10]:m[11]] + text[m[1]:], nil
}
