package directory

import (
	"context"
	"encoding/binary"
	"fmt"
	"net"
	"strings"
	"testing"
	"time"

	ber "github.com/go-asn1-ber/asn1-ber"
	"github.com/go-ldap/ldap/v3"
)

// fakeDC answers binds and searches the way a domain controller does: at most
// pageSize values of a group's member attribute at once, under an attribute
// name that says which.
type fakeDC struct {
	members  []string
	pageSize int
	// broken, when set, names the range attribute answered to every request
	// for a further range.
	broken string
	// gone answers further ranges with noSuchObject.
	gone bool
}

const (
	fakeBase  = "DC=example,DC=test"
	fakeGroup = "CN=Everyone Here," + fakeBase
)

func fakeSID(rid uint32) string {
	b := []byte{1, 5, 0, 0, 0, 0, 0, 5}
	for _, v := range []uint32{21, 1, 2, 3, rid} {
		b = binary.LittleEndian.AppendUint32(b, v)
	}
	return string(b)
}

func fakeUserDN(i int) string { return fmt.Sprintf("CN=user%d,%s", i, fakeBase) }

func (f *fakeDC) serve(t *testing.T) Config {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go f.handle(c)
		}
	}()
	return Config{URL: "ldap://" + ln.Addr().String(), BindDN: "CN=reader," + fakeBase, BindPassword: "x", BaseDN: fakeBase,
		AllowInsecure: true, Timeout: 5 * time.Second}
}

func str(v string) *ber.Packet {
	return ber.NewString(ber.ClassUniversal, ber.TypePrimitive, ber.TagOctetString, v, "")
}

func (f *fakeDC) handle(c net.Conn) {
	defer c.Close()
	for {
		req, err := ber.ReadPacket(c)
		if err != nil || len(req.Children) < 2 {
			return
		}
		id, op := req.Children[0].Value.(int64), req.Children[1]
		send := func(op *ber.Packet) {
			m := ber.Encode(ber.ClassUniversal, ber.TypeConstructed, ber.TagSequence, nil, "")
			m.AppendChild(ber.NewInteger(ber.ClassUniversal, ber.TypePrimitive, ber.TagInteger, id, ""))
			m.AppendChild(op)
			_, _ = c.Write(m.Bytes())
		}
		done := func(tag ber.Tag, code int) {
			r := ber.Encode(ber.ClassApplication, ber.TypeConstructed, tag, nil, "")
			r.AppendChild(ber.NewInteger(ber.ClassUniversal, ber.TypePrimitive, ber.TagEnumerated, code, ""))
			r.AppendChild(str(""))
			r.AppendChild(str(""))
			send(r)
		}
		entry := func(dn string, attrs map[string][]string) {
			e := ber.Encode(ber.ClassApplication, ber.TypeConstructed, 4, nil, "")
			e.AppendChild(str(dn))
			list := ber.Encode(ber.ClassUniversal, ber.TypeConstructed, ber.TagSequence, nil, "")
			for name, values := range attrs {
				a := ber.Encode(ber.ClassUniversal, ber.TypeConstructed, ber.TagSequence, nil, "")
				a.AppendChild(str(name))
				set := ber.Encode(ber.ClassUniversal, ber.TypeConstructed, ber.TagSet, nil, "")
				for _, v := range values {
					set.AppendChild(str(v))
				}
				a.AppendChild(set)
				list.AppendChild(a)
			}
			e.AppendChild(list)
			send(e)
		}
		switch op.Tag {
		case 0: // bind
			done(1, 0)
		case 3: // search
			base := op.Children[0].Value.(string)
			filter := string(op.Children[6].Bytes())
			var attrs []string
			for _, a := range op.Children[7].Children {
				attrs = append(attrs, a.Value.(string))
			}
			switch {
			case base == fakeGroup && f.gone:
				done(5, 32)
				continue
			case base == fakeGroup:
				var from int
				_, _ = fmt.Sscanf(attrs[0], "member;range=%d-*", &from)
				entry(fakeGroup, f.rangeFrom(from, true))
			case strings.Contains(filter, "person"):
				for i := range f.members {
					entry(fakeUserDN(i), map[string][]string{"objectSid": {fakeSID(uint32(2000 + i))}, "sAMAccountName": {fmt.Sprintf("user%d", i)}})
				}
			case strings.Contains(filter, "group"):
				attrs := f.rangeFrom(0, false)
				attrs["objectSid"], attrs["sAMAccountName"] = []string{fakeSID(1000)}, []string{"Everyone Here"}
				entry(fakeGroup, attrs)
			}
			done(5, 0)
		default:
			return
		}
	}
}

func (f *fakeDC) rangeFrom(from int, further bool) map[string][]string {
	if further && f.broken != "" {
		return map[string][]string{f.broken: f.members[:1]}
	}
	if from >= len(f.members) {
		return map[string][]string{}
	}
	rest := f.members[from:]
	if len(rest) <= f.pageSize {
		if from == 0 {
			return map[string][]string{"member": rest}
		}
		return map[string][]string{fmt.Sprintf("member;range=%d-*", from): rest}
	}
	// The plain attribute comes along empty.
	return map[string][]string{"member": {}, fmt.Sprintf("member;range=%d-%d", from, from+f.pageSize-1): rest[:f.pageSize]}
}

func newFakeDC(members int) *fakeDC {
	f := &fakeDC{pageSize: 15}
	for i := range members {
		f.members = append(f.members, fakeUserDN(i))
	}
	return f
}

// A domain controller hands out a large group's members in parts, under
// another attribute name; such a group was synced with no members at all.
func TestSyncReadsEveryMemberOfALargeGroup(t *testing.T) {
	for _, n := range []int{0, 14, 15, 16, 30, 31, 100} {
		res, err := Sync(context.Background(), newFakeDC(n).serve(t))
		if err != nil {
			t.Fatalf("%d members: %v", n, err)
		}
		if len(res.Members) != n || res.Unresolved != 0 {
			t.Errorf("%d members: synced %d, unresolved %d", n, len(res.Members), res.Unresolved)
		}
	}
}

// A sync replaces what is stored, so one that could not read a group's
// members has to fail rather than leave some out; it must also end.
func TestSyncRefusesBrokenMemberRanges(t *testing.T) {
	for _, broken := range []string{"member;range=0-14", "member;range=15-3", "member;range=15-x", "member;range=99999999999999999999-*", "member", "other"} {
		dc := newFakeDC(40)
		dc.broken = broken
		if _, err := Sync(context.Background(), dc.serve(t)); err == nil {
			t.Errorf("%q was accepted", broken)
		}
	}
}

func TestSyncOfAGroupDeletedMeanwhile(t *testing.T) {
	dc := newFakeDC(40)
	dc.gone = true
	if _, err := Sync(context.Background(), dc.serve(t)); err != nil {
		t.Fatal(err)
	}
}

func FuzzMemberRange(f *testing.F) {
	for _, name := range []string{"member", "member;range=0-1499", "Member;Range=1500-*", "member;range=-1-*", "member;range=5-2", "member;range=", "member;range=0-9223372036854775807"} {
		f.Add(name)
	}
	f.Fuzz(func(t *testing.T, name string) {
		e := &ldap.Entry{Attributes: []*ldap.EntryAttribute{{Name: name, Values: []string{"CN=a"}}}}
		values, first, last, ranged, err := memberRange(e)
		if err != nil || !ranged {
			if len(values) != 0 {
				t.Errorf("%q: values without a range", name)
			}
			return
		}
		if first < 0 || (last != -1 && last < first) || len(values) != 1 {
			t.Errorf("%q: %d to %d, %d values", name, first, last, len(values))
		}
	})
}
