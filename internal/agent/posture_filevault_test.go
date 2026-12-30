package agent

import "testing"

func TestFileVaultWhileItEncryptsIsNotDone(t *testing.T) {
	for _, c := range []struct {
		out, status string
		percent     int
		protection  bool
	}{
		{"FileVault is On.\n", "FullyEncrypted", 100, true},
		{"FileVault is Off.\n", "FullyDecrypted", 0, false},
		{"FileVault is Off, but will be enabled after the next restart.\n", "FullyDecrypted", 0, false},
		{"FileVault is On.\nEncryption in progress: Percent completed = 34.52\n", "EncryptionInProgress", 34, true},
		{"FileVault is On.\nEncryption in progress: Percent completed = 0\n", "EncryptionInProgress", 0, true},
		{"FileVault is On.\nEncryption in progress\n", "EncryptionInProgress", 0, true},
		{"FileVault is Off.\nDecryption in progress: Percent completed = 80\n", "DecryptionInProgress", 20, false},
		{"FileVault is On.\nEncryption in progress: Percent completed = 999\n", "EncryptionInProgress", 100, true},
		{"", "FullyDecrypted", 0, false},
	} {
		v := fileVaultVolume(c.out)
		if v.Status != c.status || v.Percent != c.percent || v.ProtectionOn != c.protection {
			t.Errorf("%q: %+v", c.out, v)
		}
	}
}
