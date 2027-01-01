// Package cmdsecret hides the secrets in a command line and keeps the rest.
//
// Command lines are recorded for every process that starts, and everyone who
// can open an endpoint reads them. Programs take passwords there all the
// same. Detection reads the same text, so only the secret itself is
// replaced: the option's name, its separator, its quotes and everything
// around it stay, and a line without a recognised secret comes back
// unchanged.
//
// A command line arrives as one string. On Linux and macOS it is the
// arguments joined with spaces, so the quoting is gone and a password with a
// space in it is hidden only up to that space.
package cmdsecret

import (
	"regexp"
	"strings"
)

// Mark replaces a secret.
const Mark = "[redacted]"

// enrollToken matches a mustra enrollment token, which the console's install
// one-liner carries. Its prefix stays, so that the line still says what was
// there.
var enrollToken = regexp.MustCompile(`mte_[A-Za-z0-9_-]{16,}`)

// Redact returns s with its secrets replaced by Mark.
func Redact(s string) string {
	if strings.Contains(s, "mte_") {
		s = enrollToken.ReplaceAllString(s, "mte_"+Mark)
	}
	sc := scanner{s: s}
	sc.scan()
	if sc.out == nil {
		return s
	}
	sc.out.WriteString(s[sc.done:])
	return sc.out.String()
}

// Programs whose own options are read, because the same letters mean
// something else elsewhere (ssh -p22, docker run -p80:80).
const (
	progNone = iota
	progMySQL
	progPostgres
	progSSHPass
	progCurl
	progOpenSSL
	progFreeRDP
)

type scanner struct {
	s     string
	out   *strings.Builder // nil until the first secret
	done  int              // s up to here is in out
	prog  int              // the program whose arguments are being read
	prev  string           // the word before this one
	shell int              // 0 not looked at yet, 1 a shell's command text, 2 not
}

func (c *scanner) hide(from, to int) {
	if c.out == nil {
		c.out = &strings.Builder{}
		c.out.Grow(len(c.s))
	}
	c.out.WriteString(c.s[c.done:from])
	c.out.WriteString(Mark)
	c.done = to
}

func (c *scanner) scan() {
	s := c.s
	for i := 0; i < len(s); {
		if isSpace(s[i]) {
			i++
			continue
		}
		end := wordEnd(s, i)
		next := c.word(i, end)
		c.prev = s[i:end]
		i = max(next, end)
	}
}

// word reads the word s[from:to] and returns where to go on, which is past
// its end when a secret reached further.
func (c *scanner) word(from, to int) int {
	s := c.s
	at := from
	for at < to && strings.IndexByte("\"'`(", s[at]) >= 0 {
		at++
	}
	w := s[at:to]
	c.follow(w)
	if next := c.option(at, to); next > 0 {
		return next
	}
	for i := at; i < to; i++ {
		next := 0
		switch s[i] {
		case '=':
			next = c.assignment(from, i)
		case ':':
			next = c.colon(from, i, to)
		}
		if next > i {
			if next >= to {
				return next
			}
			i = next - 1
		}
	}
	return to
}

// follow notes which program the words that come next belong to.
func (c *scanner) follow(w string) {
	if p := strings.LastIndexAny(w, "|;&"); p >= 0 {
		c.prog = progNone
		if !strings.ContainsAny(w[:p], "=:") {
			w = w[p+1:]
		}
	}
	// The value of an option is no program: docker run --name mysql -p3306:3306.
	if strings.HasPrefix(c.prev, "-") && !isCommandFlag(c.prev) {
		return
	}
	if len(w) == 0 || w[0] == '-' {
		return
	}
	if p := program(w); p != progNone {
		c.prog = p
	}
}

func program(w string) int {
	name := baseName(w)
	if len(name) < 4 || len(name) > 24 {
		return progNone
	}
	switch name = strings.ToLower(name); name {
	case "mysql", "mysqldump", "mysqladmin", "mysqlimport", "mysqlcheck", "mysqlshow", "mysqlslap", "mysqlpump",
		"mysqlbinlog", "mysqlsh", "mariadb", "mariadb-dump", "mariadb-admin", "mariadb-import", "mariadb-check",
		"mariadb-show", "mariadb-slap", "mariadb-binlog":
		return progMySQL
	case "psql", "pg_dump", "pg_dumpall", "pg_restore", "pg_basebackup", "pg_isready", "pg_receivewal", "pgbench",
		"createdb", "dropdb", "createuser", "dropuser", "vacuumdb", "reindexdb", "clusterdb":
		return progPostgres
	case "sshpass":
		return progSSHPass
	case "curl":
		return progCurl
	case "openssl":
		return progOpenSSL
	case "xfreerdp", "xfreerdp3", "wfreerdp", "sdl-freerdp", "sdl-freerdp3":
		return progFreeRDP
	}
	return progNone
}

func baseName(w string) string {
	w = strings.TrimRight(w, "\"'")
	if p := strings.LastIndexAny(w, `/\`); p >= 0 {
		w = w[p+1:]
	}
	if len(w) > 4 && strings.EqualFold(w[len(w)-4:], ".exe") {
		w = w[:len(w)-4]
	}
	return w
}

func isCommandFlag(w string) bool {
	return len(w) <= 5 && w[0] == '-' && w[1:] != "" && w[len(w)-1] == 'c' || strings.EqualFold(w, "-command")
}

// option handles an option whose secret is attached to it or is the next
// word. It returns 0 when the word is none.
func (c *scanner) option(at, to int) int {
	s := c.s
	w := s[at:to]
	if len(w) < 2 || w[0] != '-' && w[0] != '/' {
		return 0
	}
	attached := func(n int) int {
		if looksLikePorts(w[n:]) {
			return 0
		}
		return c.value(at+n, true, 0)
	}
	switch c.prog {
	case progMySQL:
		if len(w) > 2 && strings.HasPrefix(w, "-p") {
			return attached(2)
		}
	case progSSHPass:
		// What follows is the other program, with options of its own.
		if w == "-p" {
			c.prog = progNone
			return c.nextWord(to)
		}
		if strings.HasPrefix(w, "-p") {
			c.prog = progNone
			return c.value(at+2, true, 0)
		}
	case progFreeRDP:
		if len(w) > 3 && strings.HasPrefix(w, "/p:") {
			return c.value(at+3, true, 0)
		}
	case progCurl:
		switch {
		case w == "-u" || w == "-U" || w == "--user" || w == "--proxy-user":
			return c.credentials(skipSpace(s, to))
		case strings.HasPrefix(w, "--user="):
			return c.credentials(at + len("--user="))
		case strings.HasPrefix(w, "--proxy-user="):
			return c.credentials(at + len("--proxy-user="))
		case len(w) > 2 && (w[1] == 'u' || w[1] == 'U'):
			return c.credentials(at + 2)
		}
	case progOpenSSL:
		if w == "-pass" || w == "-passin" || w == "-passout" {
			v := skipSpace(s, to)
			quoted := v
			for quoted < len(s) && (s[quoted] == '"' || s[quoted] == '\'') {
				quoted++
			}
			if strings.HasPrefix(s[quoted:], "pass:") {
				return c.value(quoted+len("pass:"), true, 0)
			}
			return 0
		}
	}
	if w[0] != '-' {
		return 0
	}
	// For these, --password alone means "ask for it" and the next word is
	// the database.
	if c.prog == progMySQL || c.prog == progPostgres {
		return 0
	}
	if takesSecret(strings.TrimLeft(w, "-")) {
		return c.nextWord(to)
	}
	return 0
}

// nextWord hides the word after to, unless it is another option.
func (c *scanner) nextWord(to int) int {
	v := skipSpace(c.s, to)
	if v == to || v >= len(c.s) || c.s[v] == '-' {
		return 0
	}
	return c.value(v, true, 0)
}

// credentials hides what follows the colon of user:password at v.
func (c *scanner) credentials(v int) int {
	s := c.s
	if v >= len(s) || s[v] == '-' {
		return 0
	}
	end := wordEnd(s, v)
	p := strings.IndexByte(s[v:end], ':')
	if p < 0 {
		return 0
	}
	var quote byte
	if s[v] == '"' || s[v] == '\'' {
		quote = s[v]
	}
	return c.value(v+p+1, true, quote)
}

// assignment handles NAME=value: an option, a variable, a field of a form or
// of a connection string.
func (c *scanner) assignment(from, eq int) int {
	s := c.s
	start := nameStart(s, from, eq)
	if start == eq || eq+1 >= len(s) || s[eq+1] == '=' {
		return 0
	}
	name := s[start:eq]
	var before byte
	if start > from {
		before = s[start-1]
	}
	dashed := name[0] == '-'
	plain := strings.TrimLeft(name, "-")
	if !namesSecret(plain) && !(before == ';' && plain != "PWD" && strings.EqualFold(plain, "pwd")) {
		return 0
	}
	// docker build --secret id=…,src=… names a file, and holds no secret.
	if strings.EqualFold(plain, "secret") {
		for _, p := range []string{"id=", "source=", "src=", "type="} {
			if strings.HasPrefix(s[eq+1:], p) {
				return 0
			}
		}
	}
	// $password=Read-Host is script, and only a literal is a secret.
	if before == '$' && s[eq+1] != '"' && s[eq+1] != '\'' {
		return 0
	}
	var quote byte
	if dashed && (before == '"' || before == '\'') {
		quote = before
	}
	return c.value(eq+1, dashed, quote)
}

// colon handles a URL's user:password@, /password:value, a JSON field and an
// Authorization header.
func (c *scanner) colon(from, at, to int) int {
	s := c.s
	if strings.HasPrefix(s[at:], "://") {
		return c.url(from, at, to)
	}
	if at > from && s[at-1] == '"' {
		name := at - 1
		if name > from && s[name-1] == '\\' {
			name--
		}
		if start := nameStart(s, from, name); start < name && namesSecret(s[start:name]) {
			v := skipSpace(s, at+1)
			if v < len(s) && (s[v] == '"' || strings.HasPrefix(s[v:], `\"`)) {
				return c.value(v, true, 0)
			}
		}
		return 0
	}
	start := nameStart(s, from, at)
	if start == at {
		return 0
	}
	name := s[start:at]
	if strings.EqualFold(name, "authorization") || strings.EqualFold(name, "proxy-authorization") {
		kind := skipSpace(s, at+1)
		end := wordEnd(s, kind)
		for _, k := range []string{"bearer", "basic", "token"} {
			if strings.EqualFold(s[kind:end], k) {
				return c.nextWord(end)
			}
		}
		return 0
	}
	option := name[0] == '-'
	if !option && start > from && s[start-1] == '/' {
		option = start-1 == from || start-2 == from && (s[from] == '"' || s[from] == '\'')
	}
	plain := strings.TrimLeft(name, "-")
	if option && at+1 < to && (namesSecret(plain) || strings.EqualFold(plain, "pwd")) {
		return c.value(at+1, true, 0)
	}
	return 0
}

func (c *scanner) url(from, at, to int) int {
	s := c.s
	if at == from || !isNameByte(s[at-1]) {
		return 0
	}
	host := at + len("://")
	end := host
	for end < to && strings.IndexByte("/?#\"'<>\\", s[end]) < 0 {
		end++
	}
	sign := strings.LastIndexByte(s[host:end], '@')
	if sign < 0 {
		return end
	}
	sign += host
	p := strings.IndexByte(s[host:sign], ':')
	if p < 0 {
		return end
	}
	if v := host + p + 1; v < sign && !isReference(s[v:sign]) {
		c.hide(v, sign)
	}
	return end
}

// value hides the value that starts at v and returns its end, or 0 when
// there is nothing to hide. whole says that the value is a word of its own;
// otherwise it may be one field of several. quote is the quote the value is
// already inside of.
func (c *scanner) value(v int, whole bool, quote byte) int {
	s := c.s
	if v >= len(s) {
		return 0
	}
	if isExpression(strings.TrimLeft(s[v:min(v+8, len(s))], `\"'`)) {
		return 0
	}
	end := 0
	if quote != 0 {
		if p := strings.IndexByte(s[v:], quote); p >= 0 {
			end = v + p
		}
	} else if strings.HasPrefix(s[v:], `\"`) {
		if p := strings.Index(s[v+2:], `\"`); p >= 0 {
			v += 2
			end = v + p
		}
	} else if s[v] == '"' || s[v] == '\'' {
		if p := closingQuote(s[v+1:], s[v]); p >= 0 {
			v++
			end = v + p
		}
	}
	if end == 0 {
		end = c.bareEnd(v, whole)
	}
	secret := s[v:end]
	// An older agent cut the line here. Keep the sign of it.
	if end == len(s) {
		secret = strings.TrimSuffix(secret, "…")
		end = v + len(secret)
	}
	if secret == "" || isReference(secret) || isSetting(secret) {
		return 0
	}
	c.hide(v, end)
	return end
}

// bareEnd finds the end of a value without quotes.
func (c *scanner) bareEnd(v int, whole bool) int {
	s := c.s
	// Read no further than the value: a line of many short fields would
	// otherwise be read to its end for each of them.
	end := v
	for ; end < len(s) && !isSpace(s[end]); end++ {
		switch s[end] {
		case ';', '|', '&':
			// In a shell's command text this ends the command, and what
			// follows is the next one.
			if c.inShell() || end > v && (end+1 == len(s) || isSpace(s[end+1])) {
				return end
			}
			if s[end] != '|' && !whole && startsField(s[end+1:]) {
				return end
			}
		case ',':
			if !whole && startsField(s[end+1:]) {
				return end
			}
		}
	}
	// Quotes and brackets that close something opened before the value.
	for end > v+1 && strings.IndexByte("\"'`)", s[end-1]) >= 0 {
		end--
	}
	if end > v && s[end-1] == '\\' && end < len(s) && s[end] == '"' {
		end--
	}
	return end
}

// inShell reports whether the line is a shell given its commands as text.
func (c *scanner) inShell() bool {
	if c.shell == 0 {
		c.shell = 2
		first := wordEnd(c.s, 0)
		flag := skipSpace(c.s, first)
		f := c.s[flag:wordEnd(c.s, flag)]
		switch strings.ToLower(baseName(strings.Trim(c.s[:first], "\"'"))) {
		case "sh", "bash", "dash", "ash", "zsh", "ksh", "fish":
			if len(f) >= 2 && f[0] == '-' && f[1] != '-' && strings.IndexByte(f, 'c') > 0 {
				c.shell = 1
			}
		case "cmd":
			if strings.HasPrefix(f, "/") {
				c.shell = 1
			}
		}
	}
	return c.shell == 1
}

// startsField reports whether s begins with a name and an equals sign.
func startsField(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] == '=' {
			return i > 0
		}
		if !isNameByte(s[i]) {
			return false
		}
	}
	return false
}

// namesSecret reports whether name, without its dashes, is that of a secret.
func namesSecret(name string) bool {
	if len(name) < 4 || len(name) > 128 {
		return false
	}
	for _, end := range []string{"password", "passwd", "passphrase"} {
		if hasSuffixFold(name, end) {
			return true
		}
	}
	// A word of its own, so that --bypass= is not one.
	for _, end := range []string{"pass", "token", "secret", "api-key", "apikey", "secret-key", "secret-access-key"} {
		if n := len(name) - len(end); n >= 0 && hasSuffixFold(name, end) && (n == 0 || strings.IndexByte("-_.", name[n-1]) >= 0) {
			return true
		}
	}
	return takesSecret(name) || strings.EqualFold(name, "mysql_pwd") || strings.EqualFold(name, "sshpass")
}

// takesSecret reports whether the word after the option is its secret. It is
// narrower than namesSecret: an option that is only a switch is followed by
// something else.
func takesSecret(name string) bool {
	if len(name) < 5 || len(name) > 64 {
		return false
	}
	for _, is := range []string{"token", "access-token", "auth-token", "api-token", "client-secret", "api-key",
		"apikey", "secret-key", "secret-access-key", "storepass", "keypass", "srcstorepass", "deststorepass"} {
		if len(name) == len(is) && hasSuffixFold(name, is) {
			return true
		}
	}
	for _, end := range []string{"password", "passwd", "passphrase"} {
		if !hasSuffixFold(name, end) {
			continue
		}
		rest := name[:len(name)-len(end)]
		if p := strings.IndexAny(rest, "-_."); p >= 0 {
			rest = rest[:p]
		}
		switch strings.ToLower(rest) {
		case "no", "ask", "prompt", "show", "hide", "print", "read", "generate", "random", "reset", "change", "set",
			"with", "without", "enable", "disable", "allow", "require", "use", "skip", "force", "empty", "save", "a":
			return false
		}
		return true
	}
	return false
}

// hasSuffixFold is strings.HasSuffix without regard to case, and with _ and
// - taken as the same.
func hasSuffixFold(s, lower string) bool {
	if len(s) < len(lower) {
		return false
	}
	s = s[len(s)-len(lower):]
	for i := 0; i < len(s); i++ {
		b := s[i]
		if b >= 'A' && b <= 'Z' {
			b += 'a' - 'A'
		} else if b == '_' {
			b = '-'
		}
		if b != lower[i] {
			return false
		}
	}
	return true
}

// isReference reports whether v says where the secret is rather than what it
// is, which detection should still see.
func isReference(v string) bool {
	switch {
	case v == Mark, strings.Trim(v, "*") == "":
		return true
	case isExpression(v):
		return true
	case v[0] == '$' && len(v) > 1:
		return isVariable(v[1:])
	case v[0] == '%' && len(v) > 2 && v[len(v)-1] == '%':
		return isVariable(v[1 : len(v)-1])
	}
	return false
}

// isExpression reports whether what starts here is worked out or read from
// somewhere when the command runs.
func isExpression(s string) bool {
	for _, p := range []string{"$(", "${", "`", "(", "<", "file:", "env:", "$env:"} {
		if strings.HasPrefix(s, p) {
			return true
		}
	}
	return false
}

// isVariable takes capitals only: $ecret is more likely a password.
func isVariable(v string) bool {
	for i := 0; i < len(v); i++ {
		if b := v[i]; b != '_' && (b < 'A' || b > 'Z') && (b < '0' || b > '9') {
			return false
		}
	}
	return v[0] < '0' || v[0] > '9'
}

func isSetting(v string) bool {
	if len(v) == 1 && v[0] >= '0' && v[0] <= '9' {
		return true
	}
	if len(v) > 8 {
		return false
	}
	switch strings.ToLower(v) {
	case "true", "false", "yes", "no", "on", "off", "none", "null", "prompt", "required", "optional":
		return true
	}
	return false
}

// looksLikePorts is a port mapping, 127.0.0.1:3306:3306.
func looksLikePorts(v string) bool {
	return strings.IndexByte(v, ':') >= 0 && strings.Trim(v, "0123456789.:-") == ""
}

func closingQuote(s string, q byte) int {
	for i := 0; i < len(s); i++ {
		if s[i] == '\\' && q == '"' {
			i++
		} else if s[i] == q {
			return i
		}
	}
	return -1
}

func nameStart(s string, from, end int) int {
	for end > from && isNameByte(s[end-1]) {
		end--
	}
	return end
}

func isNameByte(b byte) bool {
	return b >= 'a' && b <= 'z' || b >= 'A' && b <= 'Z' || b >= '0' && b <= '9' || b == '_' || b == '-' || b == '.'
}

// isSpace takes NUL too: it separates the arguments in /proc.
func isSpace(b byte) bool { return b == ' ' || b >= '\t' && b <= '\r' || b == 0 }

func skipSpace(s string, i int) int {
	for i < len(s) && isSpace(s[i]) {
		i++
	}
	return i
}

func wordEnd(s string, i int) int {
	for i < len(s) && !isSpace(s[i]) {
		i++
	}
	return i
}
