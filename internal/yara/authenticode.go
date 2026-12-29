package yara

import (
	"bytes"
	"crypto"
	"crypto/dsa" //nolint:staticcheck // old files are signed with it; only verified here
	"crypto/ecdsa"
	_ "crypto/md5" // for crypto.MD5
	"crypto/rsa"
	"crypto/sha1"
	_ "crypto/sha256" // for crypto.SHA256
	_ "crypto/sha512" // for crypto.SHA384 and crypto.SHA512
	"crypto/x509"
	"encoding/asn1"
	"encoding/hex"
	"fmt"
	"math/big"
	"strings"
	"time"
	"unicode/utf16"

	"golang.org/x/crypto/cryptobyte"
	cbasn1 "golang.org/x/crypto/cryptobyte/asn1"
)

// The signatures of a PE file, as the pe module of libyara reports them.
//
// "Verified" has libyara's meaning: the signature belongs to this file and
// was made with the key of the certificate it names. Whether that
// certificate is trusted, expired or revoked is a question for the operating
// system; a rule can look at its issuer and thumbprint.
//
// Certificates are read here and not by crypto/x509, which refuses some that
// signed real malware, such as those with a negative serial number.

const (
	// A file has one signature or two. Nested ones and time stamps are
	// lists in a part of the file that no signature covers, so anyone can
	// add to them.
	maxNested       = 16
	maxSignatures   = 32
	maxCertificates = 200 // of one signature
	maxIssuers      = 100
	maxNameLine     = 255
	maxKeyBits      = 16384
	maxVerified     = 64 // public key operations for one file; the rest count as not verified
)

var (
	oidSignedData      = "1.2.840.113549.1.7.2"
	oidIndirectData    = "1.3.6.1.4.1.311.2.1.4"
	oidOpusInfo        = "1.3.6.1.4.1.311.2.1.12"
	oidNestedSignature = "1.3.6.1.4.1.311.2.4.1"
	oidMSCountersign   = "1.3.6.1.4.1.311.3.3.1"
	oidCountersign     = "1.2.840.113549.1.9.6"
	oidMessageDigest   = "1.2.840.113549.1.9.4"
	oidSigningTime     = "1.2.840.113549.1.9.5"
	oidTimeStampInfo   = "1.2.840.113549.1.9.16.1.4"
	oidAuthorityKey    = "2.5.29.35"
	oidSubjectKey      = "2.5.29.14"
)

// digests are the algorithms that signatures name, as OpenSSL calls them.
var digests = map[string]struct {
	name string
	hash crypto.Hash
}{
	"1.2.840.113549.2.5":     {"md5", crypto.MD5},
	"1.3.14.3.2.26":          {"sha1", crypto.SHA1},
	"2.16.840.1.101.3.4.2.1": {"sha256", crypto.SHA256},
	"2.16.840.1.101.3.4.2.2": {"sha384", crypto.SHA384},
	"2.16.840.1.101.3.4.2.3": {"sha512", crypto.SHA512},
	"2.16.840.1.101.3.4.2.4": {"sha224", crypto.SHA224},
	"1.2.840.113549.2.2":     {"md2", 0},
	"1.2.840.113549.2.4":     {"md4", 0},
}

var signatureAlgorithms = map[string]string{
	"1.2.840.113549.1.1.2":   "md2WithRSAEncryption",
	"1.2.840.113549.1.1.3":   "md4WithRSAEncryption",
	"1.2.840.113549.1.1.4":   "md5WithRSAEncryption",
	"1.2.840.113549.1.1.5":   "sha1WithRSAEncryption",
	"1.2.840.113549.1.1.10":  "rsassaPss",
	"1.2.840.113549.1.1.11":  "sha256WithRSAEncryption",
	"1.2.840.113549.1.1.12":  "sha384WithRSAEncryption",
	"1.2.840.113549.1.1.13":  "sha512WithRSAEncryption",
	"1.2.840.113549.1.1.14":  "sha224WithRSAEncryption",
	"1.3.14.3.2.29":          "sha1WithRSA",
	"1.2.840.10040.4.3":      "dsaWithSHA1",
	"2.16.840.1.101.3.4.3.1": "dsa_with_SHA224",
	"2.16.840.1.101.3.4.3.2": "dsa_with_SHA256",
	"1.2.840.10045.4.1":      "ecdsa-with-SHA1",
	"1.2.840.10045.4.3.1":    "ecdsa-with-SHA224",
	"1.2.840.10045.4.3.2":    "ecdsa-with-SHA256",
	"1.2.840.10045.4.3.3":    "ecdsa-with-SHA384",
	"1.2.840.10045.4.3.4":    "ecdsa-with-SHA512",
	"1.3.101.112":            "ED25519",
	"1.3.101.113":            "ED448",
}

// nameParts are OpenSSL's short names for the parts of a certificate's
// subject and issuer.
var nameParts = map[string]string{
	"2.5.4.3": "CN", "2.5.4.4": "SN", "2.5.4.5": "serialNumber", "2.5.4.6": "C", "2.5.4.7": "L", "2.5.4.8": "ST",
	"2.5.4.9": "street", "2.5.4.10": "O", "2.5.4.11": "OU", "2.5.4.12": "title", "2.5.4.13": "description",
	"2.5.4.15": "businessCategory", "2.5.4.16": "postalAddress", "2.5.4.17": "postalCode", "2.5.4.18": "postOfficeBox",
	"2.5.4.20": "telephoneNumber", "2.5.4.41": "name", "2.5.4.42": "GN", "2.5.4.43": "initials",
	"2.5.4.44": "generationQualifier", "2.5.4.45": "x500UniqueIdentifier", "2.5.4.46": "dnQualifier",
	"2.5.4.51": "houseIdentifier", "2.5.4.65": "pseudonym", "2.5.4.72": "role", "2.5.4.97": "organizationIdentifier",
	"1.2.840.113549.1.9.1": "emailAddress", "1.2.840.113549.1.9.2": "unstructuredName", "1.2.840.113549.1.9.8": "unstructuredAddress",
	"0.9.2342.19200300.100.1.1": "UID", "0.9.2342.19200300.100.1.3": "mail", "0.9.2342.19200300.100.1.25": "DC",
	"1.3.6.1.4.1.311.60.2.1.1": "jurisdictionL", "1.3.6.1.4.1.311.60.2.1.2": "jurisdictionST", "1.3.6.1.4.1.311.60.2.1.3": "jurisdictionC",
}

// certificate is one of a signature's certificates.
type certificate struct {
	raw                 []byte
	fields              mapStruct
	serial              []byte
	issuer, subject     []byte // DER
	issuerKey, ownKey   []byte // identifiers of keys, where given
	key                 []byte // SubjectPublicKeyInfo
	notBefore, notAfter time.Time
}

func (c *certificate) field(name string) val { return c.fields[name] }

func parseCertificate(raw []byte) (*certificate, bool) {
	c := &certificate{raw: raw, fields: mapStruct{}}
	in := cryptobyte.String(raw)
	var cert, tbs, alg, inner, validity, spki, sub, iss cryptobyte.String
	var serial cryptobyte.String
	version := int64(0)
	if !in.ReadASN1(&cert, cbasn1.SEQUENCE) || !cert.ReadASN1(&tbs, cbasn1.SEQUENCE) || !cert.ReadASN1(&alg, cbasn1.SEQUENCE) {
		return nil, false
	}
	var v cryptobyte.String
	var has bool
	if !tbs.ReadOptionalASN1(&v, &has, cbasn1.Tag(0).ContextSpecific().Constructed()) || (has && !v.ReadASN1Integer(&version)) {
		return nil, false
	}
	if !tbs.ReadASN1(&serial, cbasn1.INTEGER) || !tbs.ReadASN1(&inner, cbasn1.SEQUENCE) || !tbs.ReadASN1Element(&iss, cbasn1.SEQUENCE) ||
		!tbs.ReadASN1(&validity, cbasn1.SEQUENCE) || !tbs.ReadASN1Element(&sub, cbasn1.SEQUENCE) || !tbs.ReadASN1Element(&spki, cbasn1.SEQUENCE) {
		return nil, false
	}
	c.serial, c.issuer, c.subject, c.key = serial, iss, sub, spki
	sum := sha1.Sum(raw)
	c.fields["thumbprint"] = textVal(hex.EncodeToString(sum[:]))
	c.fields["issuer"], c.fields["subject"] = textVal(nameLine(iss)), textVal(nameLine(sub))
	c.fields["version"] = intVal(version + 1)
	if oid := readOID(&alg); oid != "" {
		name := signatureAlgorithms[oid]
		if name == "" {
			name = "undefined"
		}
		c.fields["algorithm"], c.fields["algorithm_oid"] = textVal(name), textVal(oid)
	}
	// Longer ones are not allowed, and libyara leaves them out.
	if len(serial) > 0 && len(serial) <= 20 {
		parts := make([]string, len(serial))
		for i, b := range serial {
			parts[i] = fmt.Sprintf("%02x", b)
		}
		c.fields["serial"] = textVal(strings.Join(parts, ":"))
	}
	for _, f := range []struct {
		name string
		to   *time.Time
	}{{"not_before", &c.notBefore}, {"not_after", &c.notAfter}} {
		if t, ok := readTime(&validity); ok {
			*f.to = t
			c.fields[f.name] = intVal(t.Unix())
		}
	}
	c.extensions(tbs)
	return c, true
}

// extensions reads the identifiers that connect a certificate to the one
// that signed it.
func (c *certificate) extensions(tbs cryptobyte.String) {
	var outer, list cryptobyte.String
	tbs.SkipOptionalASN1(cbasn1.Tag(1).ContextSpecific())
	tbs.SkipOptionalASN1(cbasn1.Tag(2).ContextSpecific())
	if !tbs.ReadASN1(&outer, cbasn1.Tag(3).ContextSpecific().Constructed()) || !outer.ReadASN1(&list, cbasn1.SEQUENCE) {
		return
	}
	for !list.Empty() {
		var ext, value cryptobyte.String
		if !list.ReadASN1(&ext, cbasn1.SEQUENCE) {
			return
		}
		oid := readOID(&ext)
		ext.SkipOptionalASN1(cbasn1.BOOLEAN)
		if !ext.ReadASN1(&value, cbasn1.OCTET_STRING) {
			return
		}
		var id cryptobyte.String
		switch oid {
		case oidSubjectKey:
			if value.ReadASN1(&id, cbasn1.OCTET_STRING) {
				c.ownKey = id
			}
		case oidAuthorityKey:
			var seq cryptobyte.String
			if value.ReadASN1(&seq, cbasn1.SEQUENCE) && seq.ReadASN1(&id, cbasn1.Tag(0).ContextSpecific()) {
				c.issuerKey = id
			}
		}
	}
}

func (c *certificate) issued(by *certificate) bool {
	return sameDN(c.issuer, by.subject) && (c.issuerKey == nil || by.ownKey == nil || bytes.Equal(c.issuerKey, by.ownKey))
}

// chainOf follows a certificate to those that issued it, as far as they are
// in the file. That says who claims to have issued it: the claim itself is
// not checked, and there is nothing to check the last one against.
func chainOf(first *certificate, among []*certificate) []*certificate {
	chain := []*certificate{first}
	left := make([]*certificate, 0, len(among))
	for _, c := range among {
		if c != first && !bytes.Equal(c.raw, first.raw) {
			left = append(left, c)
		}
	}
	now := time.Now()
	for c := first; len(chain) < maxIssuers && !c.issued(c); {
		best := -1
		for i, o := range left {
			if !c.issued(o) {
				continue
			}
			valid := now.After(o.notBefore) && now.Before(o.notAfter)
			if valid {
				best = i
				break
			}
			if best < 0 || o.notAfter.After(left[best].notAfter) {
				best = i
			}
		}
		if best < 0 {
			break
		}
		c = left[best]
		chain = append(chain, c)
		left = append(left[:best], left[best+1:]...)
	}
	return chain
}

// sameDN compares two names, without regard to case and spacing.
func sameDN(a, b []byte) bool {
	if bytes.Equal(a, b) {
		return true
	}
	fold := func(der []byte) string {
		var s strings.Builder
		eachNamePart(der, func(oid string, _ cbasn1.Tag, value []byte) bool {
			fmt.Fprintf(&s, "%s=%s\x00", oid, strings.Join(strings.Fields(strings.ToLower(string(value))), " "))
			return true
		})
		return s.String()
	}
	fa := fold(a)
	return fa != "" && fa == fold(b)
}

func eachNamePart(der []byte, f func(oid string, tag cbasn1.Tag, value []byte) bool) {
	in := cryptobyte.String(der)
	var seq cryptobyte.String
	if !in.ReadASN1(&seq, cbasn1.SEQUENCE) {
		return
	}
	for !seq.Empty() {
		var set cryptobyte.String
		if !seq.ReadASN1(&set, cbasn1.SET) {
			return
		}
		for !set.Empty() {
			var part, value cryptobyte.String
			var tag cbasn1.Tag
			if !set.ReadASN1(&part, cbasn1.SEQUENCE) {
				return
			}
			oid := readOID(&part)
			if !part.ReadAnyASN1(&value, &tag) || !f(oid, tag, value) {
				return
			}
		}
	}
}

// nameLine writes a name the way rules have it, /C=US/O=Example. It is what
// OpenSSL's X509_NAME_oneline gives for a buffer of 256 bytes, so a part
// that does not fit and all after it are left out.
func nameLine(der []byte) string {
	var out strings.Builder
	eachNamePart(der, func(oid string, tag cbasn1.Tag, value []byte) bool {
		name := nameParts[oid]
		if name == "" {
			name = oid
		}
		part := "/" + name + "="
		// Four bytes per character of which only the last is used.
		skip := tag == cbasn1.GeneralString && len(value)%4 == 0
		for i, b := range value {
			skip = skip && (i%4 == 3 || b == 0)
		}
		for i, b := range value {
			switch {
			case len(part) > maxNameLine:
				return false
			case skip && i%4 != 3:
			case b < ' ' || b > '~':
				part += fmt.Sprintf("\\x%02X", b)
			case b == '+': // since OpenSSL 3
				part += "\\+"
			default:
				part += string(rune(b))
			}
		}
		if out.Len()+len(part) > maxNameLine {
			return false
		}
		out.WriteString(part)
		return true
	})
	return out.String()
}

func readOID(s *cryptobyte.String) string {
	var oid asn1.ObjectIdentifier
	if !s.ReadASN1ObjectIdentifier(&oid) {
		return ""
	}
	return oid.String()
}

func readTime(s *cryptobyte.String) (time.Time, bool) {
	var raw cryptobyte.String
	var tag cbasn1.Tag
	if !s.ReadAnyASN1(&raw, &tag) {
		return time.Time{}, false
	}
	text := string(raw)
	var layouts []string
	switch tag {
	case cbasn1.UTCTime:
		layouts = []string{"060102150405Z0700", "0601021504Z0700"}
	case cbasn1.GeneralizedTime:
		// A fraction of a second is accepted after the seconds.
		layouts = []string{"20060102150405Z0700", "200601021504Z0700"}
	}
	for _, l := range layouts {
		if t, err := time.Parse(l, text); err == nil {
			// Two digits from 50 on are of the last century.
			if tag == cbasn1.UTCTime && t.Year() >= 2050 {
				t = t.AddDate(-100, 0, 0)
			}
			return t.UTC(), true
		}
	}
	return time.Time{}, false
}

// signedData is a PKCS #7 or CMS message with one signer that matters.
type signedData struct {
	version     int64
	contentType string
	content     cryptobyte.String // what is inside the explicit tag
	certs       []*certificate
	signer      *signerInfo
}

type signerInfo struct {
	issuer    []byte // DER, with serial
	serial    []byte
	keyID     []byte // or this
	digestOID string
	signed    []byte // the attributes, as the set that is signed
	attrs     map[string]cryptobyte.String
	signature []byte
	unsigned  map[string]cryptobyte.String
}

func parseSignedData(der []byte) (*signedData, bool) {
	in := cryptobyte.String(der)
	var outer, body, sd, inner cryptobyte.String
	if !in.ReadASN1(&outer, cbasn1.SEQUENCE) || readOID(&outer) != oidSignedData ||
		!outer.ReadASN1(&body, cbasn1.Tag(0).ContextSpecific().Constructed()) || !body.ReadASN1(&sd, cbasn1.SEQUENCE) {
		return nil, false
	}
	s := &signedData{}
	if !sd.ReadASN1Integer(&s.version) || !sd.SkipASN1(cbasn1.SET) || !sd.ReadASN1(&inner, cbasn1.SEQUENCE) {
		return nil, false
	}
	if s.contentType = readOID(&inner); s.contentType == "" {
		return nil, false
	}
	var has bool
	if !inner.ReadOptionalASN1(&s.content, &has, cbasn1.Tag(0).ContextSpecific().Constructed()) {
		return nil, false
	}
	var certs, signers cryptobyte.String
	if !sd.ReadOptionalASN1(&certs, &has, cbasn1.Tag(0).ContextSpecific().Constructed()) {
		return nil, false
	}
	for !certs.Empty() && len(s.certs) < maxCertificates {
		var raw cryptobyte.String
		var tag cbasn1.Tag
		if !certs.ReadAnyASN1Element(&raw, &tag) {
			return nil, false
		}
		if tag != cbasn1.SEQUENCE {
			continue // an attribute certificate
		}
		c, ok := parseCertificate(raw)
		if !ok {
			return nil, false
		}
		s.certs = append(s.certs, c)
	}
	if !sd.SkipOptionalASN1(cbasn1.Tag(1).ContextSpecific().Constructed()) || !sd.ReadASN1(&signers, cbasn1.SET) {
		return nil, false
	}
	if !signers.Empty() {
		var raw cryptobyte.String
		if !signers.ReadASN1Element(&raw, cbasn1.SEQUENCE) {
			return nil, false
		}
		var ok bool
		if s.signer, ok = parseSignerInfo(raw); !ok {
			return nil, false
		}
	}
	return s, true
}

func parseSignerInfo(der []byte) (*signerInfo, bool) {
	in := cryptobyte.String(der)
	var body, who, alg, sig cryptobyte.String
	var version int64
	if !in.ReadASN1(&body, cbasn1.SEQUENCE) || !body.ReadASN1Integer(&version) {
		return nil, false
	}
	s := &signerInfo{}
	if body.PeekASN1Tag(cbasn1.SEQUENCE) {
		var issuer, serial cryptobyte.String
		if !body.ReadASN1(&who, cbasn1.SEQUENCE) || !who.ReadASN1Element(&issuer, cbasn1.SEQUENCE) || !who.ReadASN1(&serial, cbasn1.INTEGER) {
			return nil, false
		}
		s.issuer, s.serial = issuer, serial
	} else {
		if !body.ReadASN1(&who, cbasn1.Tag(0).ContextSpecific()) {
			return nil, false
		}
		s.keyID = who
	}
	if !body.ReadASN1(&alg, cbasn1.SEQUENCE) {
		return nil, false
	}
	if s.digestOID = readOID(&alg); s.digestOID == "" {
		return nil, false
	}
	var ok bool
	if body.PeekASN1Tag(cbasn1.Tag(0).ContextSpecific().Constructed()) {
		var element cryptobyte.String
		if !body.ReadASN1Element(&element, cbasn1.Tag(0).ContextSpecific().Constructed()) {
			return nil, false
		}
		// What is signed is the set itself, without the tag it has here.
		s.signed = append([]byte{byte(cbasn1.SET)}, element[1:]...)
		if s.attrs, ok = parseAttributes(element); !ok {
			return nil, false
		}
	}
	if !body.SkipASN1(cbasn1.SEQUENCE) || !body.ReadASN1(&sig, cbasn1.OCTET_STRING) {
		return nil, false
	}
	s.signature = sig
	if body.PeekASN1Tag(cbasn1.Tag(1).ContextSpecific().Constructed()) {
		var element cryptobyte.String
		if !body.ReadASN1Element(&element, cbasn1.Tag(1).ContextSpecific().Constructed()) {
			return nil, false
		}
		if s.unsigned, ok = parseAttributes(element); !ok {
			return nil, false
		}
	}
	return s, true
}

// parseAttributes gives the values of each attribute, the first where one
// is there twice.
func parseAttributes(element cryptobyte.String) (map[string]cryptobyte.String, bool) {
	var list cryptobyte.String
	var tag cbasn1.Tag
	if !element.ReadAnyASN1(&list, &tag) {
		return nil, false
	}
	out := map[string]cryptobyte.String{}
	for !list.Empty() {
		var attr, values cryptobyte.String
		if !list.ReadASN1(&attr, cbasn1.SEQUENCE) {
			return nil, false
		}
		oid := readOID(&attr)
		if oid == "" || !attr.ReadASN1(&values, cbasn1.SET) {
			return nil, false
		}
		if _, dup := out[oid]; !dup {
			out[oid] = values
		}
	}
	return out, true
}

func (s *signerInfo) messageDigest() []byte {
	v := s.attrs[oidMessageDigest]
	var d cryptobyte.String
	if !v.ReadASN1(&d, cbasn1.OCTET_STRING) {
		return nil
	}
	return d
}

func (s *signerInfo) certificate(among []*certificate) *certificate {
	for _, c := range among {
		if s.keyID != nil {
			if bytes.Equal(c.ownKey, s.keyID) {
				return c
			}
		} else if bytes.Equal(c.serial, s.serial) && sameDN(c.issuer, s.issuer) {
			return c
		}
	}
	return nil
}

// verifies says whether the signature was made with the certificate's key,
// over the attributes, and these over content.
func (p *peFile) verifies(s *signerInfo, c *certificate, content []byte) bool {
	if p.keysUsed++; p.keysUsed > maxVerified {
		return false
	}
	d := digests[s.digestOID]
	return d.hash != 0 && s.signed != nil && bytes.Equal(digest(d.hash, content), s.messageDigest()) &&
		keyVerifies(c.key, d.hash, digest(d.hash, s.signed), s.signature)
}

func digest(h crypto.Hash, b []byte) []byte {
	w := h.New()
	w.Write(b)
	return w.Sum(nil)
}

func keyVerifies(spki []byte, h crypto.Hash, sum, sig []byte) bool {
	key, err := x509.ParsePKIXPublicKey(spki)
	if err != nil {
		return false
	}
	switch k := key.(type) {
	case *rsa.PublicKey:
		if k.N.BitLen() > maxKeyBits {
			return false
		}
		if rsa.VerifyPKCS1v15(k, h, sum, sig) == nil {
			return true
		}
		// Some old time stamps sign the digest without saying which it is.
		return rsa.VerifyPKCS1v15(k, 0, sum, sig) == nil
	case *ecdsa.PublicKey:
		return ecdsa.VerifyASN1(k, sum, sig)
	case *dsa.PublicKey:
		var rs struct{ R, S *big.Int }
		if rest, err := asn1.Unmarshal(sig, &rs); err != nil || len(rest) > 0 || k.P.BitLen() > maxKeyBits {
			return false
		}
		if n := k.Q.BitLen() / 8; len(sum) > n {
			sum = sum[:n]
		}
		return dsa.Verify(k, sum, rs.R, rs.S)
	}
	return false
}

// peSignature is one signature of a file, with its fields. What needs a
// digest of the file waits until a rule asks for it.
type peSignature struct {
	p      *peFile
	fields mapStruct
	digest []byte
	hash   crypto.Hash
	sound  bool // the signature fits its certificate and the digest in it
}

func (s *peSignature) field(name string) val {
	switch name {
	case "verified":
		return boolVal(s.verified())
	case "file_digest":
		if sum := s.p.signedDigest(s.hash); sum != nil && s.digest != nil {
			return textVal(hex.EncodeToString(sum))
		}
		return undef
	}
	return s.fields[name]
}

func (s *peSignature) verified() bool {
	return s.sound && s.digest != nil && bytes.Equal(s.p.signedDigest(s.hash), s.digest)
}

func certList(l []*certificate) val {
	out := make(listVal, len(l))
	for i, c := range l {
		out[i] = c
	}
	return val{obj: out, def: true}
}

// signedDigest is the digest of the file without the parts a signature
// changes: the checksum, and where and what the signatures are.
func (p *peFile) signedDigest(h crypto.Hash) []byte {
	if h == 0 {
		return nil
	}
	if sum, ok := p.signDigests[h]; ok {
		return sum
	}
	checksum := p.opt + 64
	dir := p.opt + 128
	if p.is64 {
		dir += 16
	}
	var sum []byte
	if end := int64(p.u32(dir)); end >= dir+8 && end <= int64(len(p.d)) {
		w := h.New()
		w.Write(p.d[:checksum])
		w.Write(p.d[checksum+4 : dir])
		w.Write(p.d[dir+8 : end])
		sum = w.Sum(nil)
	}
	if p.signDigests == nil {
		p.signDigests = map[crypto.Hash][]byte{}
	}
	p.signDigests[h] = sum
	return sum
}

// signed parses the signatures when a rule first asks for them.
func (p *peFile) signed() []*peSignature {
	if p.signaturesRead {
		return p.signatures
	}
	p.signaturesRead = true
	at, size := p.directory(4) // unlike the others this is a place in the file
	if at == 0 || int64(at)+int64(size) > int64(len(p.d)) || size < 8 || !p.fits(int64(at), 8) {
		return nil
	}
	n := int64(p.u32(int64(at)))
	if n < 8 || !p.fits(int64(at), n) {
		return nil
	}
	left := maxSignatures
	p.signature(p.d[int64(at)+8:int64(at)+n], &left)
	return p.signatures
}

func (p *peFile) signature(der []byte, left *int) {
	if *left--; *left < 0 {
		return
	}
	sd, ok := parseSignedData(der)
	if !ok {
		return
	}
	s := &peSignature{p: p, fields: mapStruct{}}
	place := len(p.signatures)
	p.signatures = append(p.signatures, s)
	certs := sd.certs
	var counters listVal
	defer func() {
		s.fields["number_of_certificates"], s.fields["certificates"] = intVal(int64(len(certs))), certList(certs)
		s.fields["number_of_countersignatures"], s.fields["countersignatures"] = intVal(int64(len(counters))), val{obj: counters, def: true}
	}()

	content := sd.content
	var indirect, info, alg, sum cryptobyte.String
	if sd.contentType != oidIndirectData || !content.ReadASN1(&indirect, cbasn1.SEQUENCE) {
		return
	}
	signedContent := []byte(indirect)
	if !indirect.SkipASN1(cbasn1.SEQUENCE) || !indirect.ReadASN1(&info, cbasn1.SEQUENCE) || !info.ReadASN1(&alg, cbasn1.SEQUENCE) ||
		!info.ReadASN1(&sum, cbasn1.OCTET_STRING) {
		return
	}
	d := digests[readOID(&alg)]
	s.digest, s.hash = sum, d.hash
	s.fields["digest"], s.fields["digest_alg"] = textVal(hex.EncodeToString(sum)), algorithmVal(d.name)

	si := sd.signer
	var signer *certificate
	if si != nil {
		signer = si.certificate(sd.certs)
		values := si.unsigned[oidNestedSignature]
		eachValue(values, func(der []byte) { p.signature(der, left) })
		eachValue(si.unsigned[oidCountersign], func(der []byte) {
			counters = append(counters, p.countersignature(der, sd.certs, si.signature))
		})
		eachValue(si.unsigned[oidMSCountersign], func(der []byte) {
			c, extra := p.timeStamp(der, si.signature)
			counters = append(counters, c)
			certs = append(certs[:len(certs):len(certs)], extra...)
		})
	}
	if signer == nil {
		// libyara does not list a signature without its signer.
		p.signatures = append(p.signatures[:place], p.signatures[place+1:]...)
		return
	}
	for n, v := range signer.fields {
		s.fields[n] = v
	}
	chain := chainOf(signer, sd.certs)
	who := mapStruct{"length_of_chain": intVal(int64(len(chain))), "chain": certList(chain)}
	s.fields["signer_info"] = val{obj: who, def: true}
	md := si.messageDigest()
	if md == nil {
		return
	}
	who["digest"], who["digest_alg"] = textVal(hex.EncodeToString(md)), algorithmVal(digests[si.digestOID].name)
	if name, ok := programName(si.attrs[oidOpusInfo]); ok {
		who["program_name"] = textVal(name)
	}
	s.sound = p.verifies(si, signer, signedContent)
}

func algorithmVal(name string) val {
	if name == "" {
		name = "undefined"
	}
	return textVal(name)
}

func eachValue(values cryptobyte.String, f func(der []byte)) {
	for range maxNested {
		var v cryptobyte.String
		var tag cbasn1.Tag
		if !values.ReadAnyASN1Element(&v, &tag) {
			return
		}
		f(v)
	}
}

// programName is what the signer calls the program.
func programName(v cryptobyte.String) (string, bool) {
	var seq, outer, text cryptobyte.String
	var tag cbasn1.Tag
	if !v.ReadASN1(&seq, cbasn1.SEQUENCE) || !seq.ReadASN1(&outer, cbasn1.Tag(0).ContextSpecific().Constructed()) || !outer.ReadAnyASN1(&text, &tag) {
		return "", false
	}
	var units []uint16
	switch tag {
	case cbasn1.Tag(0).ContextSpecific(): // UTF-16
		for i := 0; i+1 < len(text); i += 2 {
			units = append(units, uint16(text[i])<<8|uint16(text[i+1]))
		}
	case cbasn1.Tag(1).ContextSpecific(): // one byte each
		for _, b := range text {
			units = append(units, uint16(b))
		}
	default:
		return "", false
	}
	name, _, _ := strings.Cut(string(utf16.Decode(units)), "\x00")
	return name, true
}

func newCountersignature() mapStruct {
	return mapStruct{"verified": intVal(0), "sign_time": intVal(0), "length_of_chain": intVal(0), "chain": certList(nil)}
}

func (m mapStruct) setChain(first *certificate, among []*certificate) {
	chain := chainOf(first, among)
	m["length_of_chain"], m["chain"] = intVal(int64(len(chain))), certList(chain)
}

// countersignature is a time stamp of the older kind: a second signer of
// the signature's own bytes, whose certificate is among the file's.
func (p *peFile) countersignature(der []byte, certs []*certificate, signature []byte) mapStruct {
	out := newCountersignature()
	si, ok := parseSignerInfo(der)
	if !ok {
		return out
	}
	d := digests[si.digestOID]
	out["digest_alg"] = algorithmVal(d.name)
	at := si.attrs[oidSigningTime]
	t, ok := readTime(&at)
	if !ok {
		return out
	}
	out["sign_time"] = intVal(t.Unix())
	signer := si.certificate(certs)
	if signer == nil {
		return out
	}
	out.setChain(signer, certs)
	md := si.messageDigest()
	if len(md) == 0 {
		return out
	}
	out["digest"] = textVal(hex.EncodeToString(md))
	out["verified"] = boolVal(p.verifies(si, signer, signature))
	return out
}

// timeStamp is one of the newer kind: a message of its own (RFC 3161), with
// certificates of its own.
func (p *peFile) timeStamp(der []byte, signature []byte) (mapStruct, []*certificate) {
	out := newCountersignature()
	sd, ok := parseSignedData(der)
	if !ok || sd.contentType != oidTimeStampInfo {
		return out, nil
	}
	content := sd.content
	var token, info, imprint, alg, sum cryptobyte.String
	if !content.ReadASN1(&token, cbasn1.OCTET_STRING) {
		return out, nil
	}
	signed := []byte(token)
	if !token.ReadASN1(&info, cbasn1.SEQUENCE) || !info.SkipASN1(cbasn1.INTEGER) || !info.SkipASN1(cbasn1.OBJECT_IDENTIFIER) ||
		!info.ReadASN1(&imprint, cbasn1.SEQUENCE) || !info.SkipASN1(cbasn1.INTEGER) {
		return out, nil
	}
	t, ok := readTime(&info)
	if !ok {
		return out, nil
	}
	out["sign_time"] = intVal(t.Unix())
	if sd.signer == nil {
		return out, nil
	}
	signer := sd.signer.certificate(sd.certs)
	if signer == nil {
		return out, nil
	}
	out.setChain(signer, sd.certs)
	if !imprint.ReadASN1(&alg, cbasn1.SEQUENCE) || !imprint.ReadASN1(&sum, cbasn1.OCTET_STRING) {
		return out, sd.certs
	}
	d := digests[readOID(&alg)]
	out["digest_alg"] = algorithmVal(d.name)
	if len(sum) == 0 {
		return out, sd.certs
	}
	out["digest"] = textVal(hex.EncodeToString(sum))
	out["verified"] = boolVal(d.hash != 0 && bytes.Equal(digest(d.hash, signature), sum) && p.verifies(sd.signer, signer, signed))
	return out, sd.certs
}
