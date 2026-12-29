package pdftext

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/md5"
	"crypto/rc4"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/binary"
)

// Most encrypted PDFs open for everybody: they only ask a reader not to print
// or copy, and are encrypted with an empty password. Those are read here. One
// that needs a password is not, and no password is guessed.
//
// The ciphers are what the format prescribes (ISO 32000-2, 7.6), old ones
// included. Nothing is protected with them here.

type method int

const (
	plain method = iota
	rc4Method
	aesMethod    // a key per object
	aes256Method // the file's key
)

type crypt struct {
	key              []byte
	streams, strings method
}

// filler stands in for, or fills up, a password shorter than 32 bytes.
var filler = []byte("\x28\xBF\x4E\x5E\x4E\x75\x8A\x41\x64\x00\x4E\x56\xFF\xFA\x01\x08\x2E\x2E\x00\xB6\xD0\x68\x3E\x80\x2F\x0C\xA9\xFE\x64\x53\x69\x7A")

// newCrypt is nil for a file that does not open without a password, or is
// encrypted in a way this package does not know.
func (d *document) newCrypt(encrypt, id any) *crypt {
	e := d.dict(encrypt)
	if e == nil || d.resolve(e["Filter"]) != name("Standard") {
		return nil
	}
	number := func(key name, def float64) int64 {
		v, ok := d.resolve(e[key]).(float64)
		if !ok || !(v >= -1<<32 && v <= 1<<32) {
			v = def
		}
		return int64(v)
	}
	text := func(key name) []byte { s, _ := d.resolve(e[key]).(str); return []byte(s) }
	version, revision := number("V", 0), number("R", 0)
	owner, user := text("O"), text("U")

	c := &crypt{streams: rc4Method, strings: rc4Method}
	size := 5
	switch version {
	case 1:
	case 2, 3:
		size = int(min(max(number("Length", 40)/8, 5), 16))
	case 4, 5:
		size = 16
		filters := d.dict(e["CF"])
		use := func(key name) (method, bool) {
			n, _ := d.resolve(e[key]).(name)
			if n == "" || n == "Identity" {
				return plain, true
			}
			switch d.resolve(d.dict(filters[n])["CFM"]) {
			case name("V2"):
				return rc4Method, version == 4
			case name("AESV2"):
				return aesMethod, version == 4
			case name("AESV3"):
				return aes256Method, version == 5
			case nil, name("None"):
				return plain, true
			}
			return plain, false
		}
		var ok1, ok2 bool
		c.streams, ok1 = use("StmF")
		c.strings, ok2 = use("StrF")
		if !ok1 || !ok2 {
			return nil
		}
	default:
		return nil
	}

	if version == 5 {
		wrapped := text("UE")
		if len(user) < 48 || len(wrapped) < 32 {
			return nil
		}
		hash := hashR6
		switch revision {
		case 5:
			hash = func(salt []byte) []byte { h := sha256.Sum256(salt); return h[:] }
		case 6:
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

	if revision < 2 || revision > 4 || len(owner) < 32 || len(user) < 32 {
		return nil
	}
	ids := d.list(id)
	var fileID str
	if len(ids) > 0 {
		fileID, _ = d.resolve(ids[0]).(str)
	}
	h := md5.New()
	h.Write(filler)
	h.Write(owner[:32])
	h.Write(binary.LittleEndian.AppendUint32(nil, uint32(number("P", 0)&0xffffffff)))
	h.Write([]byte(fileID))
	if open, ok := d.resolve(e["EncryptMetadata"]).(bool); ok && !open && revision >= 4 {
		h.Write([]byte{0xff, 0xff, 0xff, 0xff})
	}
	key := h.Sum(nil)
	if revision >= 3 {
		for range 50 {
			sum := md5.Sum(key[:size])
			key = sum[:]
		}
	}
	c.key = key[:size]

	// The user entry is made with the key, which is how a wrong one shows.
	if revision == 2 {
		if !bytes.Equal(withRC4(c.key, filler), user[:32]) {
			return nil
		}
		return c
	}
	sum := md5.Sum(append(bytes.Clone(filler), fileID...))
	check := sum[:]
	for i := range 20 {
		k := bytes.Clone(c.key)
		for j := range k {
			k[j] ^= byte(i)
		}
		check = withRC4(k, check)
	}
	if !bytes.Equal(check, user[:16]) {
		return nil
	}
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

func withRC4(key, b []byte) []byte {
	c, err := rc4.NewCipher(key)
	if err != nil {
		return nil
	}
	out := make([]byte, len(b))
	c.XORKeyStream(out, b)
	return out
}

// open decrypts what belongs to an object. ok is false when some of it could
// not be.
func (c *crypt) open(m method, num, gen int, b []byte) (out []byte, ok bool) {
	key := c.key
	switch m {
	case plain:
		return b, true
	case rc4Method, aesMethod:
		k := append(bytes.Clone(key), byte(num), byte(num>>8), byte(num>>16), byte(gen), byte(gen>>8))
		if m == aesMethod {
			k = append(k, "sAlT"...)
		}
		sum := md5.Sum(k)
		key = sum[:min(len(c.key)+5, 16)]
	}
	if m == rc4Method {
		return withRC4(key, b), true
	}
	if len(b) == 0 {
		return nil, true
	}
	if len(b) < aes.BlockSize {
		return nil, false
	}
	block, err := aes.NewCipher(key)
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
