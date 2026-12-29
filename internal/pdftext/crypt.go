package pdftext

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/sha256"
	"crypto/sha512"
)

// Many encrypted PDFs open for everybody: they only ask a reader not to print
// or copy, and are encrypted with an empty password. Those with AES-256 are
// read here (ISO 32000-2, 7.6). One that needs a password is not, and no
// password is guessed. Nor is an older one: RC4 is part of all the methods
// before AES-256, if only to check the key.

// crypt has the file's key, and whether its streams and its strings are
// encrypted.
type crypt struct {
	key              []byte
	streams, strings bool
}

// newCrypt is nil for a file that does not open without a password, or is
// encrypted in a way this package does not know.
func (d *document) newCrypt(encrypt any) *crypt {
	e := d.dict(encrypt)
	if e == nil || d.resolve(e["Filter"]) != name("Standard") {
		return nil
	}
	if d.resolve(e["V"]) != 5.0 {
		return nil
	}
	text := func(key name) []byte { s, _ := d.resolve(e[key]).(str); return []byte(s) }
	filters := d.dict(e["CF"])
	use := func(key name) (encrypted, ok bool) {
		n, _ := d.resolve(e[key]).(name)
		if n == "" || n == "Identity" {
			return false, true
		}
		switch d.resolve(d.dict(filters[n])["CFM"]) {
		case name("AESV3"):
			return true, true
		case nil, name("None"):
			return false, true
		}
		return false, false
	}
	c := &crypt{}
	var ok1, ok2 bool
	c.streams, ok1 = use("StmF")
	c.strings, ok2 = use("StrF")
	user, wrapped := text("U"), text("UE")
	if !ok1 || !ok2 || len(user) < 48 || len(wrapped) < 32 {
		return nil
	}
	hash := hashR6
	switch d.resolve(e["R"]) {
	case 5.0:
		hash = func(salt []byte) []byte { h := sha256.Sum256(salt); return h[:] }
	case 6.0:
	default:
		return nil
	}
	if !bytes.Equal(hash(user[32:40]), user[:32]) {
		return nil
	}
	block, err := aes.NewCipher(hash(user[40:48]))
	if err != nil {
		return nil
	}
	c.key = make([]byte, 32)
	cipher.NewCBCDecrypter(block, make([]byte, aes.BlockSize)).CryptBlocks(c.key, wrapped[:32])
	return c
}

// hashR6 is the format's own slow hash of an empty password with a salt.
func hashR6(salt []byte) []byte {
	sum := sha256.Sum256(salt)
	k := sum[:]
	for i, last := 0, 0; i < 64 || last > i-32; i++ {
		block, err := aes.NewCipher(k[:16])
		if err != nil {
			return nil
		}
		e := bytes.Repeat(k, 64)
		cipher.NewCBCEncrypter(block, k[16:32]).CryptBlocks(e, e)
		// The first 16 bytes as a number, modulo 3: 256 is 1 modulo 3.
		mod := 0
		for _, b := range e[:16] {
			mod += int(b)
		}
		switch mod % 3 {
		case 0:
			s := sha256.Sum256(e)
			k = s[:]
		case 1:
			s := sha512.Sum384(e)
			k = s[:]
		default:
			s := sha512.Sum512(e)
			k = s[:]
		}
		last = int(e[len(e)-1])
	}
	return k[:32]
}

// open decrypts a stream or string. ok is false when some of it could not be.
func (c *crypt) open(b []byte) (out []byte, ok bool) {
	if len(b) == 0 {
		return nil, true
	}
	if len(b) < aes.BlockSize {
		return nil, false
	}
	block, err := aes.NewCipher(c.key)
	if err != nil {
		return nil, false
	}
	iv, body := b[:aes.BlockSize], b[aes.BlockSize:]
	ok = len(body)%aes.BlockSize == 0
	out = make([]byte, len(body)-len(body)%aes.BlockSize)
	cipher.NewCBCDecrypter(block, iv).CryptBlocks(out, body[:len(out)])
	if n := len(out); ok && n > 0 {
		if pad := int(out[n-1]); pad >= 1 && pad <= aes.BlockSize {
			out = out[:n-pad]
		}
	}
	return out, ok
}
