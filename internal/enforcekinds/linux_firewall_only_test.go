package enforcekinds

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// The expected commands were run against ufw 0.36.2, which deleted each rule.
func TestLinuxFirewallOnlyListedUFW(t *testing.T) {
	h := newHost(t)
	h.file("etc/default/ufw", "IPV6=yes\nDEFAULT_INPUT_POLICY=\"DROP\"\n")
	h.file("etc/ufw/user.rules", `### tuple ### allow tcp 22 0.0.0.0/0 any 0.0.0.0/0 OpenSSH - in
### tuple ### allow tcp 443 0.0.0.0/0 any 10.0.0.0/8 in comment=6d7573747261
### tuple ### allow udp 514 0.0.0.0/0 any 0.0.0.0/0 in_eth1
### tuple ### allow udp 514 0.0.0.0/0 any 0.0.0.0/0 in
### tuple ### allow any 3306 0.0.0.0/0 any 0.0.0.0/0 in
### tuple ### limit tcp 2222 0.0.0.0/0 any 0.0.0.0/0 in comment=69742073
### tuple ### allow_log tcp 9000 0.0.0.0/0 any 192.0.2.0/24 in
### tuple ### allow udp 68 0.0.0.0/0 67 0.0.0.0/0 in
### tuple ### allow tcp 80 0.0.0.0/0 any 192.0.2.0/24 WWW%20Full - in
### tuple ### deny tcp 23 0.0.0.0/0 any 0.0.0.0/0 in
### tuple ### allow tcp 25 0.0.0.0/0 any 0.0.0.0/0 out
### tuple ### route:allow any any 198.51.100.0/24 any 192.0.2.0/24 in
`)
	h.file("etc/ufw/user6.rules", "### tuple ### allow tcp 8000:8100 ::/0 any ::/0 in\n### tuple ### allow tcp 99 ::/0 any 2001:db8::/32 in\n")
	h.file("state/ufw", "")
	h.stub("ufw", `case "$1" in status) echo "Status: active";; delete) echo "$*" >> @STATE@/ufw;; esac`)
	c := lfwWeb()
	c.Backend, c.OnlyListed = "ufw", true
	s := settingNamed(t, compileLFW(t, c), "Linux firewall: nothing else")
	if _, line := h.check(s); line != "drift: ufw also allows 514/udp from 0.0.0.0/0, 3306/any from 0.0.0.0/0, 2222/tcp from 0.0.0.0/0, 9000/tcp from 192.0.2.0/24, 68/udp from 0.0.0.0/0, WWW%20Full/tcp from 192.0.2.0/24, 99/tcp from 2001:db8::/32" {
		t.Errorf("check: %s", line)
	}
	h.fix(s)
	got, _ := os.ReadFile(filepath.Join(h.root, "state/ufw"))
	want := `delete allow in on eth1 proto udp from 0.0.0.0/0 to 0.0.0.0/0 port 514
delete allow in from 0.0.0.0/0 to 0.0.0.0/0 port 3306
delete limit in proto tcp from 0.0.0.0/0 to 0.0.0.0/0 port 2222
delete allow in log proto tcp from 192.0.2.0/24 to 0.0.0.0/0 port 9000
delete allow in proto udp from 0.0.0.0/0 port 67 to 0.0.0.0/0 port 68
delete allow in from 192.0.2.0/24 to 0.0.0.0/0 app WWW Full
delete allow in proto tcp from 2001:db8::/32 to ::/0 port 99
`
	if string(got) != want {
		t.Errorf("fix ran:\n%swant:\n%s", got, want)
	}
}

const onlyStub = `S=@STATE@
case "$*" in
*--state*) echo running;;
*--get-default-zone*) echo public;;
*--list-services*) sed -n 's/^service=//p' $S/allowed | tr '\n' ' ';;
*--list-ports*) sed -n 's/^port=//p' $S/allowed | tr '\n' ' ';;
*--list-forward-ports*) sed -n 's/^forward-port=//p' $S/allowed;;
*--list-rich-rules*) sed -n 's/^rich-rule=//p' $S/allowed;;
*--list-*) ;;
*--query-*) a=$(printf '%s\n' "$*" | sed 's/.*--query-//'); grep -qxF -- "$a" $S/allowed && { echo yes; exit 0; }; echo no; exit 1;;
*--add-*) a=$(printf '%s\n' "$*" | sed 's/.*--add-//'); grep -qxF -- "$a" $S/allowed || printf '%s\n' "$a" >> $S/allowed;;
*--remove-*) a=$(printf '%s\n' "$*" | sed 's/.*--remove-//'); grep -vxF -- "$a" $S/allowed > $S/next; mv $S/next $S/allowed;;
esac`

func TestLinuxFirewallOnlyListedFirewalld(t *testing.T) {
	h := newHost(t)
	h.stub("firewall-cmd", onlyStub)
	h.file("state/allowed", `service=ssh
service=dhcpv6-client
service=cockpit
port=514/udp
port=3306/tcp
forward-port=port=81:proto=tcp:toport=8080:toaddr=
rich-rule=rule family="ipv4" source address="192.0.2.0/24" port port="9000" protocol="tcp" accept
rich-rule=rule service name="nfs" log prefix="x y" accept
rich-rule=rule family="ipv4" source address="198.51.100.9" drop
`)
	c := lfwWeb()
	c.Backend, c.OnlyListed = "firewalld", true
	s := settingNamed(t, compileLFW(t, c), "Linux firewall: nothing else")
	if _, line := h.check(s); !strings.HasPrefix(line, "drift: firewalld zone public also allows service cockpit, port 3306/tcp, forward-port port=81") || strings.Contains(line, "dhcpv6") || strings.Contains(line, "198.51.100.9") {
		t.Errorf("check: %s", line)
	}
	h.fix(s)
	if _, line := h.check(s); line != "ok" {
		t.Errorf("after the fix: %s", line)
	}
	got, _ := os.ReadFile(filepath.Join(h.root, "state/allowed"))
	if want := `service=ssh
service=dhcpv6-client
port=514/udp
rich-rule=rule family="ipv4" source address="198.51.100.9" drop
rich-rule=rule family="ipv4" source address="10.0.0.0/8" port port="443" protocol="tcp" accept
port=8000-8100/tcp
`; string(got) != want {
		t.Errorf("left:\n%swant:\n%s", got, want)
	}

	// A policy without SSH takes it away too.
	off := false
	c.AllowSSH = &off
	if _, line := h.check(settingNamed(t, compileLFW(t, c), "Linux firewall: nothing else")); line != "drift: firewalld zone public also allows service ssh" {
		t.Errorf("without SSH: %s", line)
	}
}
