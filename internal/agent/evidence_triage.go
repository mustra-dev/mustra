package agent

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"time"

	"github.com/mustra-dev/mustra/internal/proto"
)

// The triage bundle: what a responder asks for first on a machine they
// suspect, collected in one go. It is a fixed set per OS, defined here and
// nowhere else; a triage job carries no paths or commands of its own, so
// asking for one can never run anything an operator typed.
//
// Logs bigger than triageTailBytes are cut to their last part (where the
// incident is), and the manifest says so for each.

const (
	triageTailBytes     = 64 << 20
	triageCommandOutput = 32 << 20
	triageCommandTime   = 2 * time.Minute
	triageMaxFiles      = 5000
)

// triageCommand is one fixed command. File, when set, is an output file
// the command writes (wevtutil epl, reg export) instead of stdout; {out}
// in Args is replaced by its path in the work directory.
type triageCommand struct {
	Name string
	Args []string
	// Else is run where the program of Args is not installed.
	Else []string
	File string
	// Newest marks output that ends with the newest entry: over the limit,
	// its last part is kept and not its first.
	Newest bool
}

type triageSpec struct {
	Files    []string
	Commands []triageCommand
}

func triageFor(goos string, days int) triageSpec {
	hours := strconv.Itoa(days * 24)
	switch goos {
	case "windows":
		ms := strconv.FormatInt(int64(days)*24*3600*1000, 10)
		q := "/q:*[System[TimeCreated[timediff(@SystemTime) <= " + ms + "]]]"
		var cmds []triageCommand
		for _, log := range []string{"Security", "System", "Application", "Microsoft-Windows-PowerShell/Operational",
			"Windows PowerShell", "Microsoft-Windows-TaskScheduler/Operational", "Microsoft-Windows-Sysmon/Operational",
			"Microsoft-Windows-Windows Defender/Operational", "Microsoft-Windows-TerminalServices-LocalSessionManager/Operational",
			"Microsoft-Windows-WMI-Activity/Operational"} {
			file := "eventlogs/" + strings.NewReplacer("/", "_", " ", "_").Replace(log) + ".evtx"
			cmds = append(cmds, triageCommand{Name: "wevtutil " + log, File: file,
				Args: []string{"wevtutil.exe", "epl", log, "{out}", q, "/ow:true"}})
		}
		for _, key := range []string{
			`HKLM\Software\Microsoft\Windows\CurrentVersion\Run`, `HKLM\Software\Microsoft\Windows\CurrentVersion\RunOnce`,
			`HKLM\Software\WOW6432Node\Microsoft\Windows\CurrentVersion\Run`, `HKLM\Software\Microsoft\Windows NT\CurrentVersion\Winlogon`,
			`HKLM\Software\Microsoft\Windows NT\CurrentVersion\Image File Execution Options`, `HKLM\System\CurrentControlSet\Services`,
			`HKU\.DEFAULT\Software\Microsoft\Windows\CurrentVersion\Run`,
		} {
			cmds = append(cmds, triageCommand{Name: "reg export " + key, File: "registry/" + strings.NewReplacer(`\`, "_", " ", "_").Replace(key) + ".reg",
				Args: []string{"reg.exe", "export", key, "{out}", "/y"}})
		}
		cmds = append(cmds,
			triageCommand{Name: "scheduled tasks", Args: []string{"schtasks.exe", "/query", "/fo", "csv", "/v"}},
			triageCommand{Name: "services", Args: []string{"sc.exe", "queryex", "type=", "service", "state=", "all"}},
			triageCommand{Name: "network connections", Args: []string{"netstat.exe", "-anob"}},
			triageCommand{Name: "dns cache", Args: []string{"ipconfig.exe", "/displaydns"}},
			triageCommand{Name: "local users", Args: []string{"net.exe", "user"}},
			triageCommand{Name: "local administrators", Args: []string{"net.exe", "localgroup", "administrators"}},
			triageCommand{Name: "sessions", Args: []string{"query.exe", "user"}},
		)
		return triageSpec{
			Files: []string{
				`C:\Windows\System32\drivers\etc\hosts`,
				`C:\Users\*\AppData\Roaming\Microsoft\Windows\PowerShell\PSReadLine\ConsoleHost_history.txt`,
				`C:\Users\*\AppData\Roaming\Microsoft\Windows\Start Menu\Programs\Startup\*`,
				`C:\ProgramData\Microsoft\Windows\Start Menu\Programs\StartUp\*`,
				`C:\Windows\System32\Tasks\*`,
				`C:\Windows\System32\Tasks\*\*`,
				`C:\Windows\Prefetch\*.pf`,
				`C:\Windows\System32\LogFiles\Firewall\pfirewall.log`,
			},
			Commands: cmds,
		}
	case "darwin":
		return triageSpec{
			Files: []string{
				"/etc/hosts", "/etc/sudoers", "/etc/sudoers.d/*", "/etc/ssh/sshd_config", "/etc/profile", "/etc/zshrc",
				"/Library/LaunchAgents/*", "/Library/LaunchDaemons/*", "/Users/*/Library/LaunchAgents/*",
				"/Library/StartupItems/*", "/usr/lib/cron/tabs/*", "/private/var/at/tabs/*", "/etc/periodic/*/*",
				"/var/root/.zsh_history", "/var/root/.bash_history", "/Users/*/.zsh_history", "/Users/*/.bash_history",
				"/Users/*/.zsh_sessions/*", "/Users/*/.ssh/authorized_keys", "/var/root/.ssh/authorized_keys",
				"/var/log/system.log", "/var/log/install.log", "/var/log/wifi.log",
			},
			Commands: []triageCommand{
				{Name: "unified log (last " + hours + "h)", Args: []string{"log", "show", "--last", hours + "h", "--style", "ndjson",
					"--predicate", `process == "sshd" OR process == "sudo" OR process == "loginwindow" OR process == "authd" OR subsystem == "com.apple.securityd" OR process == "launchd"`}, Newest: true},
				{Name: "launchctl list", Args: []string{"launchctl", "list"}},
				{Name: "network connections", Args: []string{"lsof", "-nP", "-i"}},
				{Name: "logins", Args: []string{"last"}},
				{Name: "kernel extensions", Args: []string{"kmutil", "showloaded"}},
				{Name: "system extensions", Args: []string{"systemextensionsctl", "list"}},
			},
		}
	case "freebsd": // OPNsense and TrueNAS CORE as well
		return triageSpec{
			Files: []string{
				"/etc/passwd", "/etc/group", "/usr/local/etc/sudoers", "/usr/local/etc/sudoers.d/*", "/etc/hosts", "/etc/resolv.conf",
				"/etc/rc.conf", "/etc/rc.conf.local", "/etc/rc.conf.d/*", "/usr/local/etc/rc.conf.d/*", "/etc/rc.local",
				"/usr/local/etc/rc.d/*", "/usr/local/etc/rc.syshook.d/*/*", "/boot/loader.conf", "/boot/loader.conf.local",
				"/etc/sysctl.conf", "/etc/ttys", "/etc/pf.conf", "/etc/devd/*", "/usr/local/etc/devd/*",
				"/etc/ssh/sshd_config", "/usr/local/etc/ssh/sshd_config", "/root/.ssh/authorized_keys", "/home/*/.ssh/authorized_keys",
				"/etc/crontab", "/etc/cron.d/*", "/usr/local/etc/cron.d/*", "/var/cron/tabs/*", "/var/at/jobs/*",
				"/etc/periodic.conf", "/etc/periodic.conf.local", "/usr/local/etc/periodic/*/*",
				"/etc/profile", "/etc/csh.cshrc", "/etc/csh.login", "/root/.cshrc", "/root/.login", "/root/.profile", "/root/.shrc",
				"/home/*/.cshrc", "/home/*/.login", "/home/*/.profile", "/home/*/.shrc", "/home/*/.bashrc",
				"/root/.history", "/root/.sh_history", "/root/.bash_history", "/root/.zsh_history",
				"/home/*/.history", "/home/*/.sh_history", "/home/*/.bash_history", "/home/*/.zsh_history",
				"/var/log/auth.log", "/var/log/auth.log.0*", "/var/log/messages", "/var/log/messages.0*", "/var/log/security",
				"/var/log/cron", "/var/log/userlog", "/var/log/utx.log", "/var/log/utx.lastlogin", "/var/log/dmesg.today",
				// OPNsense keeps a folder for each log.
				"/var/log/audit/*.log", "/var/log/system/*.log",
			},
			Commands: []triageCommand{
				{Name: "enabled services", Args: []string{"service", "-e"}},
				{Name: "network connections", Args: []string{"sockstat", "-46"}},
				{Name: "connection states", Args: []string{"netstat", "-an"}},
				{Name: "logins", Args: []string{"last"}},
				{Name: "kernel modules", Args: []string{"kldstat"}},
				{Name: "mounts", Args: []string{"mount"}},
				{Name: "jails", Args: []string{"jls"}},
				{Name: "packages", Args: []string{"pkg", "info"}},
				{Name: "pf rules", Args: []string{"pfctl", "-s", "rules"}},
				{Name: "ipfw", Args: []string{"ipfw", "list"}},
			},
		}
	default:
		return triageSpec{
			Files: []string{
				"/etc/passwd", "/etc/group", "/etc/sudoers", "/etc/sudoers.d/*", "/etc/hosts", "/etc/resolv.conf",
				"/etc/ld.so.preload", "/etc/rc.local", "/etc/profile", "/etc/profile.d/*", "/etc/bash.bashrc", "/etc/environment",
				"/etc/ssh/sshd_config", "/etc/ssh/sshd_config.d/*", "/root/.ssh/authorized_keys", "/home/*/.ssh/authorized_keys",
				"/etc/crontab", "/etc/cron.d/*", "/etc/cron.hourly/*", "/etc/cron.daily/*", "/etc/cron.weekly/*", "/etc/cron.monthly/*",
				"/var/spool/cron/*", "/var/spool/cron/crontabs/*", "/etc/anacrontab",
				"/etc/periodic/*/*", "/etc/local.d/*", "/etc/inittab", // Alpine
				"/etc/systemd/system/*.service", "/etc/systemd/system/*.timer", "/etc/systemd/system/*/*.service",
				"/usr/lib/systemd/system/*.service", "/home/*/.config/systemd/user/*",
				"/etc/init.d/*", "/etc/xdg/autostart/*", "/home/*/.config/autostart/*",
				"/root/.bash_history", "/root/.zsh_history", "/root/.ash_history", "/root/.python_history", "/root/.mysql_history",
				"/home/*/.bash_history", "/home/*/.zsh_history", "/home/*/.ash_history", "/home/*/.python_history",
				"/root/.bashrc", "/root/.profile", "/home/*/.bashrc", "/home/*/.profile",
				"/var/log/auth.log", "/var/log/auth.log.1", "/var/log/secure", "/var/log/secure.1", "/var/log/messages",
				"/var/log/syslog", "/var/log/audit/audit.log", "/var/log/wtmp", "/var/log/btmp", "/var/log/lastlog",
				"/var/log/apt/history.log", "/var/log/dnf.log", "/var/log/yum.log", "/var/log/kern.log",
			},
			Commands: []triageCommand{
				{Name: "journal (last " + hours + "h)", Args: []string{"journalctl", "--no-pager", "-o", "short-iso", "--since", "-" + hours + "h"}, Newest: true},
				{Name: "systemd units", Args: []string{"systemctl", "list-units", "--all", "--no-pager", "--plain"}},
				{Name: "systemd timers", Args: []string{"systemctl", "list-timers", "--all", "--no-pager"}},
				{Name: "openrc services", Args: []string{"rc-status", "--all"}},
				{Name: "network connections", Args: []string{"ss", "-tunap"}, Else: []string{"netstat", "-tunap"}},
				{Name: "logins", Args: []string{"last", "-F", "-w"}},
				{Name: "failed logins", Args: []string{"lastb", "-F", "-w"}},
				{Name: "kernel modules", Args: []string{"lsmod"}},
				{Name: "mounts", Args: []string{"findmnt", "-l"}, Else: []string{"mount"}},
				{Name: "firewall", Args: []string{"nft", "list", "ruleset"}},
				{Name: "iptables", Args: []string{"iptables-save"}},
			},
		}
	}
}

func collectTriage(ctx context.Context, job proto.EvidenceJob, dst, work string, man *proto.EvidenceManifest) (string, error) {
	days := job.Days
	if days <= 0 || days > 90 {
		days = 3
	}
	spec := triageFor(runtime.GOOS, days)
	maxFiles := job.MaxFiles
	if maxFiles <= 0 {
		maxFiles = triageMaxFiles
	}
	z, err := newEvidenceZip(dst, man, job.MaxBytes, maxFiles)
	if err != nil {
		return "", err
	}
	man.Notes = append(man.Notes, fmt.Sprintf("triage set for %s, event logs and journal from the last %d day(s)", runtime.GOOS, days))

	// Processes first: the most volatile thing on the machine.
	if procs, err := collectProcesses(ctx); err == nil {
		if b, err := json.MarshalIndent(procs, "", "  "); err == nil {
			z.addBytes("live/processes.json", "process list (agent)", b)
		}
	} else {
		z.skip("live/processes.json", err.Error())
	}

	if err := os.MkdirAll(work, 0o700); err != nil {
		z.close()
		return "", err
	}
	for i, c := range spec.Commands {
		if ctx.Err() != nil {
			break
		}
		runTriageCommand(ctx, z, work, i, c)
	}

	files, _ := expandEvidencePaths(spec.Files, newEvidenceWalk(ctx, job.MaxFiles, filepath.Dir(dst)))
	for _, f := range files {
		if ctx.Err() != nil {
			break
		}
		fi, err := os.Lstat(f)
		if err != nil || fi.IsDir() {
			continue
		}
		if ok, why := z.addFile(ctx, f, "files/"+archiveName(f), triageTailBytes); !ok {
			z.skip(f, why)
		}
	}
	if err := z.close(); err != nil {
		return "", err
	}
	if ctx.Err() != nil {
		return "", ctx.Err()
	}
	host := safeArtifactName(man.Hostname)
	if host == "evidence.bin" {
		host = "endpoint"
	}
	return "triage-" + host + "-" + time.Now().UTC().Format("20060102T150405Z") + ".zip", nil
}

// tailBuffer keeps the last max bytes written to it, from the start of a
// line.
type tailBuffer struct {
	buf      []byte
	max      int
	overflow bool
}

func (b *tailBuffer) Write(p []byte) (int, error) {
	n := len(p)
	if len(p) > b.max {
		p, b.overflow = p[len(p)-b.max:], true
	}
	if len(b.buf)+len(p) > 2*b.max {
		b.buf = b.buf[:copy(b.buf, b.buf[len(b.buf)-b.max:])]
		b.overflow = true
	}
	b.buf = append(b.buf, p...)
	return n, nil
}

func (b *tailBuffer) Bytes() []byte {
	out := b.buf
	if len(out) > b.max {
		out, b.overflow = out[len(out)-b.max:], true
	}
	if b.overflow {
		if i := bytes.IndexByte(out, '\n'); i >= 0 {
			out = out[i+1:]
		}
	}
	return out
}

// runTriageCommand runs one fixed command with a time limit and adds what
// it produced. A command that is not installed is recorded as skipped:
// not every machine has every tool, and that is not a failed triage.
func runTriageCommand(ctx context.Context, z *evidenceZip, work string, i int, c triageCommand) {
	name := "commands/" + strings.NewReplacer(" ", "_", "/", "_", "(", "", ")", "").Replace(c.Name) + ".txt"
	if _, err := exec.LookPath(c.Args[0]); err != nil && len(c.Else) > 0 {
		c.Args = c.Else
	}
	if _, err := exec.LookPath(c.Args[0]); err != nil {
		z.skip(c.Name, "not available on this endpoint")
		return
	}
	out := ""
	args := append([]string(nil), c.Args...)
	if c.File != "" {
		out = filepath.Join(work, fmt.Sprintf("%03d%s", i, filepath.Ext(c.File)))
		for j, a := range args {
			if a == "{out}" {
				args[j] = out
			}
		}
	}
	cctx, cancel := context.WithTimeout(ctx, triageCommandTime)
	defer cancel()
	cmd := exec.CommandContext(cctx, args[0], args[1:]...)
	var stdout, stderr cappedBuffer
	stdout.max, stderr.max = triageCommandOutput, 64<<10
	newest := tailBuffer{max: triageCommandOutput}
	cmd.Stdout, cmd.Stderr = &stdout, &stderr
	if c.Newest {
		cmd.Stdout = &newest
	}
	err := cmd.Run()
	if c.File != "" {
		if err != nil {
			z.skip(c.Name, strings.TrimSpace(err.Error()+" "+stderr.String()))
			return
		}
		if ok, why := z.addFile(ctx, out, c.File, 0); !ok {
			z.skip(c.Name, why)
		} else {
			z.man.Files[len(z.man.Files)-1].Path = c.File
			z.man.Files[len(z.man.Files)-1].Source = strings.Join(c.Args, " ")
		}
		_ = os.Remove(out)
		return
	}
	data := stdout.Bytes()
	if stdout.overflow {
		data = append(data, []byte("\n[output cut at the triage limit]\n")...)
		z.man.Notes = append(z.man.Notes, fmt.Sprintf("%s: only the first %d MB of its output were kept", c.Name, triageCommandOutput>>20))
	}
	if c.Newest {
		if data = newest.Bytes(); newest.overflow {
			data = append([]byte("[older output cut at the triage limit]\n"), data...)
			z.man.Notes = append(z.man.Notes, fmt.Sprintf("%s: only the last %d MB of its output were kept", c.Name, triageCommandOutput>>20))
		}
	}
	if err != nil {
		if errors.Is(cctx.Err(), context.DeadlineExceeded) {
			data = append(data, []byte("\n[stopped after "+triageCommandTime.String()+"]\n")...)
		} else if len(data) == 0 {
			z.skip(c.Name, strings.TrimSpace(err.Error()+" "+stderr.String()))
			return
		}
	}
	z.addBytes(name, strings.Join(c.Args, " "), data)
}
