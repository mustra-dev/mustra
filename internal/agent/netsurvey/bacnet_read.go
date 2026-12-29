package netsurvey

import (
	"context"
	"encoding/binary"
	"net/netip"
	"strings"
	"sync"
	"time"
	"unicode"
	"unicode/utf16"
	"unicode/utf8"
)

// The properties of a BACnet device object that say what it is.
const (
	bacnetFirmware   = 44
	bacnetModelName  = 70
	bacnetObjectName = 77
	bacnetVendorName = 121
)

var bacnetIdentity = []byte{bacnetVendorName, bacnetModelName, bacnetFirmware, bacnetObjectName}

// bacnetReadProperty asks for one property of the device object with this
// instance: BVLC Original-Unicast-NPDU, NPDU version 1 that expects a reply,
// a confirmed request that takes no segments and up to 1476 bytes, service
// 12 (ReadProperty).
func bacnetReadProperty(instance int, invoke, property byte) []byte {
	b := []byte{0x81, 0x0A, 0x00, 0x11, 0x01, 0x04, 0x00, 0x05, invoke, 0x0C, 0x0C, 0, 0, 0, 0, 0x19, property}
	binary.BigEndian.PutUint32(b[11:], 8<<22|uint32(instance)&0x3FFFFF)
	return b
}

// parseBACnetRead decodes the answer to a ReadProperty; an error, a refusal
// or a value that is not text answers with "". ok is false for a frame that
// is something else, so that it is tried as an I-Am.
func parseBACnetRead(b []byte) (invoke byte, text string, ok bool) {
	if len(b) < 7 || b[0] != 0x81 || b[1] != 0x0A || int(binary.BigEndian.Uint16(b[2:])) != len(b) || b[4] != 0x01 {
		return 0, "", false
	}
	// No destination or source network: it is from the device itself.
	if b[5]&0xA8 != 0 {
		return 0, "", false
	}
	p := b[6:]
	if t := p[0] >> 4; len(p) >= 3 && t >= 5 && t <= 7 { // Error, Reject, Abort
		return p[1], "", true
	}
	// Complex-ACK, not segmented, of service 12; the device object; the
	// property; its value between an opening and a closing tag.
	if len(p) < 11 || p[0] != 0x30 || p[2] != 0x0C || p[3] != 0x0C || p[4]>>6 != 0 || binary.BigEndian.Uint32(p[4:])>>22 != 8 ||
		p[8] != 0x19 || p[10] != 0x3E || int(p[1]) < 1 || int(p[1]) > len(bacnetIdentity) || p[9] != bacnetIdentity[p[1]-1] {
		return 0, "", false
	}
	return p[1], bacnetText(p[11:]), true
}

// bacnetText decodes an application-tagged character string.
func bacnetText(p []byte) string {
	if len(p) < 1 || p[0]&0xF8 != 0x70 {
		return ""
	}
	n := int(p[0] & 0x07)
	p = p[1:]
	if n == 5 { // the length follows, in one byte or in three
		if len(p) < 1 {
			return ""
		}
		n, p = int(p[0]), p[1:]
		if n == 254 {
			if len(p) < 2 {
				return ""
			}
			n, p = int(binary.BigEndian.Uint16(p)), p[2:]
		} else if n == 255 {
			return ""
		}
	}
	if n < 1 || n > len(p) {
		return ""
	}
	set, raw := p[0], p[1:n]
	text := ""
	switch set {
	case 0: // UTF-8
		if !utf8.Valid(raw) {
			return ""
		}
		text = string(raw)
	case 4: // UCS-2
		units := make([]uint16, len(raw)/2)
		for i := range units {
			units[i] = binary.BigEndian.Uint16(raw[2*i:])
		}
		text = string(utf16.Decode(units))
	case 5: // ISO 8859-1
		runes := make([]rune, len(raw))
		for i, c := range raw {
			runes[i] = rune(c)
		}
		text = string(runes)
	default:
		return ""
	}
	text = strings.TrimSpace(strings.Map(func(r rune) rune {
		if unicode.IsControl(r) {
			return -1
		}
		return r
	}, text))
	if r := []rune(text); len(r) > 200 {
		text = string(r[:200])
	}
	return text
}

func (s *bacnetSession) answered(r bacnetRead, text string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if ch := s.reads[r]; ch != nil {
		delete(s.reads, r)
		ch <- text
	}
}

// identify reads what each device that answered is called.
func (s *bacnetSession) identify(ctx context.Context, lim *Limiter, wait time.Duration) {
	s.mu.Lock()
	devices := make([]bacnetFound, 0, len(s.found))
	for _, d := range s.found {
		devices = append(devices, d)
	}
	s.mu.Unlock()
	slots := make(chan struct{}, 16)
	var wg sync.WaitGroup
	for _, d := range devices {
		slots <- struct{}{}
		wg.Add(1)
		go func() {
			defer func() { <-slots; wg.Done() }()
			texts := map[byte]string{}
			// The invoke ID says which property an answer is for.
			for i, property := range bacnetIdentity {
				text, ok := s.readProperty(ctx, lim, d.from, d.Instance, byte(i+1), property, wait)
				if !ok {
					break
				}
				texts[property] = text
			}
			s.mu.Lock()
			d.texts = texts
			s.found[d.from.Addr()] = d
			s.mu.Unlock()
		}()
	}
	wg.Wait()
}

func (s *bacnetSession) readProperty(ctx context.Context, lim *Limiter, to netip.AddrPort, instance int, invoke, property byte, wait time.Duration) (string, bool) {
	if lim.Wait(ctx) != nil {
		return "", false
	}
	r, ch := bacnetRead{to, invoke}, make(chan string, 1)
	s.mu.Lock()
	s.reads[r] = ch
	s.mu.Unlock()
	defer func() {
		s.mu.Lock()
		delete(s.reads, r)
		s.mu.Unlock()
	}()
	if _, err := s.conn.WriteToUDPAddrPort(bacnetReadProperty(instance, invoke, property), to); err != nil {
		return "", false
	}
	t := time.NewTimer(wait)
	defer t.Stop()
	select {
	case text := <-ch:
		return text, true
	case <-t.C:
	case <-ctx.Done():
	}
	return "", false
}
