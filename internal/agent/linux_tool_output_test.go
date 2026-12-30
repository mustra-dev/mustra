//go:build linux

package agent

import (
	"context"
	"strings"
	"testing"
)

// A system in another language has the same updates. The scripts answer as the
// real tools do with a French locale: apt's first line became a pending update
// called "En", and as no job could install that, every one failed.
func TestPendingUpdatesDoNotDependOnTheLanguage(t *testing.T) {
	t.Setenv("LANG", "fr_FR.UTF-8")
	t.Setenv("LC_ALL", "fr_FR.UTF-8")
	english := `case "${LC_ALL:-${LC_MESSAGES:-$LANG}}" in C*) `
	fakeTools(t, map[string]string{
		"apt": english + `echo "Listing..."; from="upgradable from: ";; *) echo "En train de lister…"; from="pouvant être mis à jour depuis : ";; esac
echo "bash/oldstable-security 5.2.15-2 amd64 [${from}5.2.10-1]"`,
		"apt-mark": "",
		"dnf": english + `echo "Last metadata expiration check: 0:00:01 ago on Tue Dec 29 21:54:05 2026.";; *) echo "Dernière vérification de l’expiration des métadonnées effectuée il y a 0:00:01";; esac
echo; echo "curl.x86_64   7.76.1-44.el9   baseos"; exit 100`,
	})
	apt, err := collectPatchesAPT(context.Background(), nil)
	if err != nil || len(apt) != 1 || apt[0].Name != "bash" || apt[0].CurrentVersion != "5.2.10-1" {
		t.Errorf("apt: %+v, %v", apt, err)
	}
	dnf, err := collectPatchesDNF(context.Background(), "dnf", nil)
	if err != nil || len(dnf) != 1 || dnf[0].Name != "curl.x86_64" {
		t.Errorf("dnf: %+v, %v", dnf, err)
	}
}

// The usual encrypted installs: LVM on LUKS (Debian, Ubuntu), where a device's
// parent goes by its kernel name, and btrfs subvolumes on LUKS (Fedora), where
// lsblk names only one of the mounts.
func TestEncryptedRootIsSeenThroughLVMAndBtrfs(t *testing.T) {
	for name, c := range map[string]struct {
		source, types, brief, tree string
		want                       bool
	}{
		"LVM on LUKS": {"/dev/mapper/vg-root", "lvm crypt part disk", `disk \npart /boot\npart \ncrypt \nlvm /\n`,
			`disk   sda\npart /boot sda sda1\npart  sda sda3\ncrypt  sda3 sda3_crypt\nlvm / dm-0 vg-root\n`, true},
		"btrfs on LUKS": {"/dev/mapper/luks-1", "crypt part disk", `disk \npart /boot\npart \ncrypt /home\n`,
			`disk   sda\npart /boot sda sda1\npart  sda sda3\ncrypt /home sda3 luks-1\n`, true},
		"only a data disk encrypted": {"/dev/sda1", "part disk", `disk \npart /\ndisk \ncrypt /data\n`,
			`disk   sda\npart / sda sda1\ndisk   sdb\ncrypt /data sdb data\n`, false},
	} {
		t.Run(name, func(t *testing.T) {
			fakeTools(t, map[string]string{
				"findmnt": `echo "` + c.source + `"`,
				"lsblk": `case "$*" in
"-rno TYPE,MOUNTPOINT") printf '` + c.brief + `';;
"-rno TYPE,MOUNTPOINT,PKNAME,NAME") printf '` + c.tree + `';;
"-nsro TYPE ` + c.source + `") printf '` + strings.ReplaceAll(c.types, " ", `\n`) + `\n';;
*) exit 1;; esac`,
			})
			p := collectPosturePlatform(context.Background())
			if p.EncryptionEngine != "luks" || p.OSVolumeEncrypted != c.want {
				t.Errorf("engine %q, OS volume encrypted %v, want %v", p.EncryptionEngine, p.OSVolumeEncrypted, c.want)
			}
		})
	}
}
