package yara

import (
	"bytes"
	"crypto"
	"crypto/md5"
	"encoding/binary"
	"encoding/hex"
	"strconv"
	"strings"
)

// The pe module follows libyara's own reading of a file rather than
// debug/pe: the standard library refuses many files that malware makes
// slightly wrong on purpose, and rules are written against what YARA says
// of those. Everything here comes from the file being scanned, so every
// offset is checked and every list is bounded.

const (
	peMaxSections = 96
	peMaxImports  = 16384
	peMaxExports  = 16384
	peMaxNames    = 512
	peMaxResource = 65536
	peMaxPath     = 4096
	// headerWork bounds the entries looked at in one file. Files with the
	// largest known tables stay far below it; a file where tables point
	// at each other does not.
	headerWork = 400_000
)

func peModule() *modType {
	version := func() *modType { return structOf(map[string]*modType{}).add(tInteger, "major minor") }
	functions := arrayOf(map[string]*modType{})
	functions.elem.add(tInteger, "ordinal rva").add(tString, "name")
	imports := arrayOf(map[string]*modType{"functions": functions})
	imports.elem.add(tInteger, "number_of_functions").add(tString, "library_name")
	array := func(ints, texts string) *modType {
		t := arrayOf(map[string]*modType{})
		t.elem.add(tInteger, ints).add(tString, texts)
		return t
	}
	cert := func(more map[string]*modType) map[string]*modType {
		structOf(more).add(tInteger, "version not_before not_after").
			add(tString, "thumbprint issuer subject algorithm algorithm_oid serial")
		return more
	}
	rich := func(match func(id uint32, a []val) bool) func(of structVal, a []val) val {
		return func(of structVal, a []val) val {
			clear := of.field("clear_data")
			if !clear.def || len(clear.s) < 16 {
				return undef
			}
			n := int64(0)
			for d := clear.s[16:]; len(d) >= 8; d = d[8:] {
				if match(binary.LittleEndian.Uint32([]byte(d[:4])), a) {
					n += int64(binary.LittleEndian.Uint32([]byte(d[4:8])))
				}
			}
			return intVal(n)
		}
	}
	version0 := func(id uint32, a []val) bool { return int64(id&0xFFFF) == a[0].i }
	tool0 := func(id uint32, a []val) bool { return int64(id>>16) == a[0].i }
	delayed := arrayOf(map[string]*modType{"functions": functions})
	delayed.elem.add(tInteger, "number_of_functions").add(tString, "library_name")
	t := structOf(map[string]*modType{
		"delayed_import_details": delayed,
		"rich_signature": structOf(map[string]*modType{
			"version": fn(method("i", rich(version0)),
				method("ii", rich(func(id uint32, a []val) bool { return version0(id, a) && tool0(id, a[1:]) }))),
			"toolid": fn(method("i", rich(tool0)),
				method("ii", rich(func(id uint32, a []val) bool { return tool0(id, a) && version0(id, a[1:]) }))),
		}).add(tInteger, "offset length key").add(tString, "raw_data clear_data version_data"),
		"signatures": arrayOf(cert(map[string]*modType{
			"verified": tInteger, "digest_alg": tString, "digest": tString, "file_digest": tString,
			"number_of_certificates": tInteger, "certificates": arrayOf(cert(map[string]*modType{})),
			"signer_info": structOf(map[string]*modType{"chain": arrayOf(cert(map[string]*modType{}))}).
				add(tString, "program_name digest digest_alg").add(tInteger, "length_of_chain"),
			"number_of_countersignatures": tInteger,
			"countersignatures": arrayOf(map[string]*modType{
				"verified": tInteger, "sign_time": tInteger, "digest_alg": tString, "digest": tString,
				"length_of_chain": tInteger, "chain": arrayOf(cert(map[string]*modType{})),
			}),
			"valid_on": fn(method("i", func(of structVal, a []val) val {
				from, to := of.field("not_before"), of.field("not_after")
				if !from.def || !to.def {
					return undef
				}
				return boolVal(a[0].i >= from.i && a[0].i <= to.i)
			})),
		})),
		"linker_version": version(), "os_version": version(), "image_version": version(),
		"subsystem_version": version(), "resource_version": version(),
		"overlay":           structOf(map[string]*modType{}).add(tInteger, "offset size"),
		"version_info":      tDict,
		"version_info_list": array("", "key value"),
		"data_directories":  array("virtual_address size", ""),
		"sections": array(`characteristics virtual_address virtual_size raw_data_offset raw_data_size
			pointer_to_relocations pointer_to_line_numbers number_of_relocations number_of_line_numbers`, "name full_name"),
		"export_details": array("offset ordinal rva", "name forward_name"),
		"import_details": imports,
		"resources":      array("rva offset length type id language", "type_string name_string language_string"),

		"calculate_checksum": peFunc("", kInt, (*peFile).checksum),
		"imphash":            peFunc("", kText, (*peFile).imphash),
		"section_index": fn(
			peForm("s", kInt, func(p *peFile, _ *evalCtx, a []val) val { return p.sectionNamed(a[0].s) }),
			peForm("i", kInt, func(p *peFile, _ *evalCtx, a []val) val { return p.sectionAt(a[0].i) })),
		"exports": fn(
			peForm("s", kInt, func(p *peFile, c *evalCtx, a []val) val { return boolVal(p.exportNamed(c, a[0].s) >= 0) }),
			peForm("r", kInt, func(p *peFile, c *evalCtx, a []val) val { return boolVal(p.exportLike(c, a[0]) >= 0) }),
			peForm("i", kInt, func(p *peFile, _ *evalCtx, a []val) val { return boolVal(p.exportOrdinal(a[0].i) >= 0) })),
		"exports_index": fn(
			peForm("s", kInt, func(p *peFile, c *evalCtx, a []val) val { return indexVal(p.exportNamed(c, a[0].s)) }),
			peForm("r", kInt, func(p *peFile, c *evalCtx, a []val) val { return indexVal(p.exportLike(c, a[0])) }),
			peForm("i", kInt, func(p *peFile, _ *evalCtx, a []val) val { return indexVal(p.exportOrdinal(a[0].i)) })),
		"imports": fn(
			peImported("ss", func(a []val) (dll, f func(string) bool, ord int64) { return sameName(a[0].s), sameName(a[1].s), -1 }),
			peImported("si", func(a []val) (dll, f func(string) bool, ord int64) { return sameName(a[0].s), nil, a[1].i }),
			peImported("s", func(a []val) (dll, f func(string) bool, ord int64) { return sameName(a[0].s), nil, -1 }),
			peImported("rr", func(a []val) (dll, f func(string) bool, ord int64) {
				return regexOf(a[0]).MatchString, regexOf(a[1]).MatchString, -1
			}),
			peImported("iss", func(a []val) (dll, f func(string) bool, ord int64) { return sameName(a[1].s), sameName(a[2].s), -1 }),
			peImported("isi", func(a []val) (dll, f func(string) bool, ord int64) { return sameName(a[1].s), nil, a[2].i }),
			peImported("is", func(a []val) (dll, f func(string) bool, ord int64) { return sameName(a[1].s), nil, -1 }),
			peImported("irr", func(a []val) (dll, f func(string) bool, ord int64) {
				return regexOf(a[1]).MatchString, regexOf(a[2]).MatchString, -1
			})),
		"import_rva":         peImportRVA(func(p *peFile) []*peDLL { return p.dlls }),
		"delayed_import_rva": peImportRVA(func(p *peFile) []*peDLL { return p.delayed }),
		"locale":             fn(peForm("i", kInt, func(p *peFile, c *evalCtx, a []val) val { return p.hasLanguage(c, a[0].i, 0xFFFF) })),
		"language":           fn(peForm("i", kInt, func(p *peFile, c *evalCtx, a []val) val { return p.hasLanguage(c, a[0].i, 0xFF) })),
		"is_dll": peFunc("", kInt, func(p *peFile, _ *evalCtx) val {
			return intVal(p.fields["characteristics"].i & 0x2000)
		}),
		"is_32bit": peFunc("", kInt, func(p *peFile, _ *evalCtx) val { return boolVal(!p.is64) }),
		"is_64bit": peFunc("", kInt, func(p *peFile, _ *evalCtx) val { return boolVal(p.is64) }),
		"rva_to_offset": fn(peForm("i", kInt, func(p *peFile, _ *evalCtx, a []val) val {
			return offsetVal(p.offset(uint64(a[0].i)))
		})),
	})
	t.add(tInteger, `is_pe machine number_of_sections timestamp pointer_to_symbol_table number_of_symbols
		size_of_optional_header characteristics entry_point entry_point_raw image_base number_of_rva_and_sizes
		number_of_version_infos opthdr_magic size_of_code size_of_initialized_data size_of_uninitialized_data
		base_of_code base_of_data section_alignment file_alignment win32_version_value size_of_image
		size_of_headers checksum subsystem dll_characteristics size_of_stack_reserve size_of_stack_commit
		size_of_heap_reserve size_of_heap_commit loader_flags number_of_imports number_of_imported_functions
		number_of_exports export_timestamp resource_timestamp number_of_resources is_signed number_of_signatures
		number_of_delayed_imports number_of_delayed_imported_functions`)
	t.add(tString, "dll_name pdb_path")
	t.fields["imports"].level4 = []string{"iss", "isi", "is", "irr"}
	t.level4 = strings.Fields(`rich_signature signatures number_of_signatures is_signed delayed_import_details
		delayed_import_rva number_of_delayed_imports number_of_delayed_imported_functions
		IMPORT_DELAYED IMPORT_STANDARD IMPORT_ANY`)
	t.constants(map[string]int64{"IMPORT_STANDARD": importStandard, "IMPORT_DELAYED": importDelayed, "IMPORT_ANY": -1})
	return t.constants(peConstants)
}

const importStandard, importDelayed = 1, 2

// peImported is one form of pe.imports. pick gives what the names of the
// library and the function have to be; an ordinal instead of a name if it is
// not negative. The forms with a number in front say which imports are
// meant, the others mean the ordinary ones.
func peImported(args string, pick func(a []val) (dll, f func(string) bool, ord int64)) modFunc {
	return peForm(args, kInt, func(p *peFile, c *evalCtx, a []val) val {
		which := int64(importStandard)
		if args[0] == 'i' {
			which = a[0].i
		}
		dll, f, ord := pick(a)
		is := func(i *peImport) bool { return true }
		limit := int64(0)
		switch {
		case args[len(args)-1] == 'i':
			is, limit = func(i *peImport) bool { return i.byOrdinal && int64(i.ordinal) == ord }, 1
		case f != nil:
			is = func(i *peImport) bool { return f(i.name) }
			if args[len(args)-1] == 's' {
				limit = 1
			}
		}
		n := int64(0)
		for _, l := range []struct {
			flag int64
			dlls []*peDLL
		}{{importStandard, p.dlls}, {importDelayed, p.delayed}} {
			if which&l.flag != 0 && (limit == 0 || n < limit) {
				_, more := imported(c, l.dlls, dll, is, limit)
				n += more
			}
		}
		return intVal(n)
	})
}

func peImportRVA(from func(p *peFile) []*peDLL) *modType {
	return fn(
		peForm("ss", kInt, func(p *peFile, c *evalCtx, a []val) val {
			return rvaVal(imported(c, from(p), sameName(a[0].s), func(f *peImport) bool { return strings.EqualFold(f.name, a[1].s) }, 1))
		}),
		peForm("si", kInt, func(p *peFile, c *evalCtx, a []val) val {
			return rvaVal(imported(c, from(p), sameName(a[0].s), func(f *peImport) bool { return f.byOrdinal && int64(f.ordinal) == a[1].i }, 1))
		}))
}

// peForm is one form of a function that is undefined unless the file is a
// PE.
func peForm(args string, ret exprKind, f func(p *peFile, c *evalCtx, a []val) val) modFunc {
	return modFunc{args, ret, func(c *evalCtx, a []val) val {
		p := c.peFile()
		if p == nil || !p.ok {
			return undef
		}
		return f(p, c, a)
	}}
}

func peFunc(args string, ret exprKind, f func(p *peFile, c *evalCtx) val) *modType {
	return fn(peForm(args, ret, func(p *peFile, c *evalCtx, _ []val) val { return f(p, c) }))
}

func indexVal(i int) val {
	if i < 0 {
		return undef
	}
	return intVal(int64(i))
}

func offsetVal(o int64) val {
	if o < 0 {
		return undef
	}
	return intVal(o)
}

func rvaVal(f *peImport, _ int64) val {
	if f == nil || f.rva == 0 {
		return undef
	}
	return intVal(int64(f.rva))
}

func sameName(want string) func(string) bool {
	return func(s string) bool { return strings.EqualFold(s, want) }
}

// headers reads numbers out of an untrusted file and keeps count of the
// work done.
type headers struct {
	d      []byte
	order  binary.ByteOrder
	left   int
	tooBig bool
}

func (h *headers) fits(off, n int64) bool {
	return off >= 0 && n >= 0 && n <= int64(len(h.d)) && off <= int64(len(h.d))-n
}

// work takes one entry off what may still be read.
func (h *headers) work(n int) bool {
	if h.left -= n; h.left < 0 {
		h.tooBig = true
		return false
	}
	return true
}

// The readers give 0 outside of the file; callers check fits where the
// difference matters.
func (h *headers) u16(off int64) uint16 {
	if !h.fits(off, 2) {
		return 0
	}
	return h.order.Uint16(h.d[off:])
}

func (h *headers) u32(off int64) uint32 {
	if !h.fits(off, 4) {
		return 0
	}
	return h.order.Uint32(h.d[off:])
}

func (h *headers) u64(off int64) uint64 {
	if !h.fits(off, 8) {
		return 0
	}
	return h.order.Uint64(h.d[off:])
}

// cstr is the text at off up to a zero byte, at most limit bytes long.
func (h *headers) cstr(off int64, limit int) []byte {
	if !h.fits(off, 0) {
		return nil
	}
	b := h.d[off:]
	if len(b) > limit {
		b = b[:limit]
	}
	if i := bytes.IndexByte(b, 0); i >= 0 {
		b = b[:i]
	}
	return b
}

type peSection struct {
	vaddr, vsize, raw, rawSize uint32
}

type peImport struct {
	name      string
	ordinal   uint16
	byOrdinal bool
	rva       uint64
}

func (f *peImport) field(name string) val {
	switch name {
	case "name":
		return textVal(f.name)
	case "ordinal":
		if f.byOrdinal {
			return intVal(int64(f.ordinal))
		}
	case "rva":
		if f.rva != 0 {
			return intVal(int64(f.rva))
		}
	}
	return undef
}

type peImports []peImport

func (l peImports) size() int    { return len(l) }
func (l peImports) at(i int) val { return val{obj: &l[i], def: true} }

type peDLL struct {
	name  string
	funcs peImports
}

func (d *peDLL) field(name string) val {
	switch name {
	case "library_name":
		return textVal(d.name)
	case "number_of_functions":
		return intVal(int64(len(d.funcs)))
	case "functions":
		return val{obj: d.funcs, def: true}
	}
	return undef
}

type peExport struct {
	ordinal, rva  uint32
	offset        int64 // -1 when the address is not in the file
	name, forward []byte
	forwarded     bool
}

func (e *peExport) field(name string) val {
	switch {
	case name == "ordinal":
		return intVal(int64(e.ordinal))
	case name == "rva":
		return intVal(int64(e.rva))
	case name == "offset" && !e.forwarded:
		return offsetVal(e.offset)
	case name == "forward_name" && e.forwarded:
		return textVal(string(e.forward))
	case name == "name" && e.name != nil:
		return textVal(string(e.name))
	}
	return undef
}

// peName is what identifies a resource at one level of the tree: a number
// or a text.
type peName struct {
	id   int32
	text []byte
	isID bool
}

type peResource struct {
	rva, length    uint32
	offset         int64
	typ, id, lang_ peName
}

func (r *peResource) field(name string) val {
	of := func(n peName, text bool) val {
		switch {
		case text && !n.isID:
			return textVal(string(n.text))
		case !text && n.isID && n.id != -1:
			return intVal(int64(n.id))
		}
		return undef
	}
	switch name {
	case "rva":
		return intVal(int64(r.rva))
	case "offset":
		return offsetVal(r.offset)
	case "length":
		return intVal(int64(r.length))
	case "type":
		return of(r.typ, false)
	case "id":
		return of(r.id, false)
	case "language":
		return of(r.lang_, false)
	case "type_string":
		return of(r.typ, true)
	case "name_string":
		return of(r.id, true)
	case "language_string":
		return of(r.lang_, true)
	}
	return undef
}

type peFile struct {
	headers
	ok     bool // a PE file
	is64   bool
	fields mapStruct

	opt         int64 // offset of the optional header
	sections    []peSection
	names       []string // of sections
	sectionsCut bool     // the section table runs past the end of the file
	dlls        []*peDLL
	delayed     []*peDLL // loaded when first used
	exports     []*peExport
	resources   []*peResource
	info        dictVal
	infoList    listVal
	imphashed   val
	summed      val

	signatures     []*peSignature
	signaturesRead bool
	keysUsed       int
	signDigests    map[crypto.Hash][]byte
}

// field is one of the module. The signatures are read when a rule asks for
// them, since that takes more than reading headers.
func (p *peFile) field(name string) val {
	if !p.ok {
		return p.fields[name]
	}
	switch name {
	case "signatures":
		list := listVal{}
		for _, s := range p.signed() {
			list = append(list, s)
		}
		return val{obj: list, def: true}
	case "number_of_signatures":
		return intVal(int64(len(p.signed())))
	case "is_signed":
		for _, s := range p.signed() {
			if s.verified() {
				return intVal(1)
			}
		}
		return intVal(0)
	}
	return p.fields[name]
}

// peFile parses the file's headers once. Nil means that this could not be
// done within bounds; the condition is then abandoned.
func (c *evalCtx) peFile() *peFile {
	if c.b.pe == nil {
		c.b.pe = parsePE(c.b.data)
	}
	if c.b.pe.tooBig {
		c.abort = reasonHeaders
		return nil
	}
	return c.b.pe
}

func parsePE(d []byte) *peFile {
	p := &peFile{headers: headers{d: d, order: binary.LittleEndian, left: headerWork},
		fields: mapStruct{"is_pe": intVal(0)}}
	if !p.fits(0, 64) || p.u16(0) != 0x5A4D {
		return p
	}
	nt := int64(p.u32(0x3C))
	if nt > 0x7FFFFFFF || p.u32(nt) != 0x4550 || !p.fits(nt, 24+224) {
		return p
	}
	p.opt = nt + 24
	p.is64 = p.u16(p.opt) == 0x20B
	if p.is64 && !p.fits(p.opt, 240) {
		return p
	}
	p.ok = true
	p.header(nt)
	p.debug()
	p.richSignature(nt)
	p.imports()
	p.delayedImports()
	p.exportTable()
	return p
}

func (p *peFile) set(name string, v uint64) { p.fields[name] = intVal(int64(v)) }

// optional reads a field of the optional header whose place differs
// between the 32-bit and the 64-bit form.
func (p *peFile) optional(at32, at64 int64) uint64 {
	if p.is64 {
		return p.u64(p.opt + at64)
	}
	return uint64(p.u32(p.opt + at32))
}

func (p *peFile) directory(i int64) (rva, size uint32) {
	at := p.opt + 96
	if p.is64 {
		at = p.opt + 112
	}
	return p.u32(at + i*8), p.u32(at + i*8 + 4)
}

func (p *peFile) header(nt int64) {
	p.set("is_pe", 1)
	p.set("machine", uint64(p.u16(nt+4)))
	count := p.u16(nt + 6)
	p.set("number_of_sections", uint64(count))
	p.set("timestamp", uint64(p.u32(nt+8)))
	symbols, nsymbols := p.u32(nt+12), p.u32(nt+16)
	p.set("pointer_to_symbol_table", uint64(symbols))
	p.set("number_of_symbols", uint64(nsymbols))
	optSize := p.u16(nt + 20)
	p.set("size_of_optional_header", uint64(optSize))
	p.set("characteristics", uint64(p.u16(nt+22)))

	table := p.opt + int64(optSize)
	for i := range int64(min(count, peMaxSections)) {
		at := table + i*40
		if !p.fits(at, 40) {
			p.sectionsCut = true
			break
		}
		p.sections = append(p.sections, peSection{vsize: p.u32(at + 8), vaddr: p.u32(at + 12), rawSize: p.u32(at + 16), raw: p.u32(at + 20)})
	}

	for _, f := range []struct {
		name string
		off  int64
		size int
	}{
		{"opthdr_magic", 0, 2}, {"size_of_code", 4, 4}, {"size_of_initialized_data", 8, 4}, {"size_of_uninitialized_data", 12, 4},
		{"entry_point_raw", 16, 4}, {"base_of_code", 20, 4}, {"section_alignment", 32, 4}, {"file_alignment", 36, 4},
		{"win32_version_value", 52, 4}, {"size_of_image", 56, 4}, {"size_of_headers", 60, 4}, {"checksum", 64, 4},
		{"subsystem", 68, 2}, {"dll_characteristics", 70, 2},
	} {
		if f.size == 2 {
			p.set(f.name, uint64(p.u16(p.opt+f.off)))
		} else {
			p.set(f.name, uint64(p.u32(p.opt+f.off)))
		}
	}
	pair := func(name string, major, minor uint64) {
		p.fields[name] = val{obj: mapStruct{"major": intVal(int64(major)), "minor": intVal(int64(minor))}, def: true}
	}
	pair("linker_version", uint64(p.d[p.opt+2]), uint64(p.d[p.opt+3]))
	pair("os_version", uint64(p.u16(p.opt+40)), uint64(p.u16(p.opt+42)))
	pair("image_version", uint64(p.u16(p.opt+44)), uint64(p.u16(p.opt+46)))
	pair("subsystem_version", uint64(p.u16(p.opt+48)), uint64(p.u16(p.opt+50)))
	if !p.is64 {
		p.set("base_of_data", uint64(p.u32(p.opt+24)))
	}
	p.set("image_base", p.optional(28, 24))
	p.set("size_of_stack_reserve", p.optional(72, 72))
	p.set("size_of_stack_commit", p.optional(76, 80))
	p.set("size_of_heap_reserve", p.optional(80, 88))
	p.set("size_of_heap_commit", p.optional(84, 96))
	flagsAt := p.opt + 88
	if p.is64 {
		flagsAt = p.opt + 104
	}
	p.set("loader_flags", uint64(p.u32(flagsAt)))
	dirs := p.u32(flagsAt + 4)
	p.set("number_of_rva_and_sizes", uint64(dirs))
	// Undefined would be the better answer for an entry point outside of
	// the file, but -1 is what libyara gives.
	p.fields["entry_point"] = intVal(p.offset(uint64(p.u32(p.opt + 16))))

	var list listVal
	for i := range int64(min(dirs, 16)) {
		rva, size := p.directory(i)
		list = append(list, mapStruct{"virtual_address": intVal(int64(rva)), "size": intVal(int64(size))})
	}
	p.fields["data_directories"] = val{obj: list, def: true}

	p.info.m = map[string]string{}
	p.resourceTree()
	p.set("number_of_resources", uint64(len(p.resources)))
	p.set("number_of_version_infos", uint64(len(p.infoList)))
	p.fields["version_info"] = val{obj: p.info, def: true}
	p.fields["version_info_list"] = val{obj: p.infoList, def: true}
	res := make(listVal, len(p.resources))
	for i, r := range p.resources {
		res[i] = r
	}
	p.fields["resources"] = val{obj: res, def: true}

	p.sectionTable(table, symbols, nsymbols)
}

func (p *peFile) sectionTable(table int64, symbols, nsymbols uint32) {
	var list listVal
	var lastOff, lastSize uint64
	for i, s := range p.sections {
		at := table + int64(i)*40
		name := bytes.TrimRight(p.d[at:at+8], "\x00")
		p.names = append(p.names, string(p.cstr(at, 8)))
		sec := mapStruct{"name": textVal(string(name))}
		if full, ok := p.fullName(name, symbols, nsymbols); ok {
			sec["full_name"] = textVal(string(full))
		}
		for _, f := range []struct {
			name string
			v    uint32
		}{
			{"characteristics", p.u32(at + 36)}, {"virtual_address", s.vaddr}, {"virtual_size", s.vsize},
			{"raw_data_offset", s.raw}, {"raw_data_size", s.rawSize},
			{"pointer_to_relocations", p.u32(at + 24)}, {"pointer_to_line_numbers", p.u32(at + 28)},
			{"number_of_relocations", uint32(p.u16(at + 32))}, {"number_of_line_numbers", uint32(p.u16(at + 34))},
		} {
			sec[f.name] = intVal(int64(f.v))
		}
		list = append(list, sec)
		if end := uint64(s.raw + s.rawSize); end > lastOff+lastSize { // wraps at 32 bits, as in libyara
			lastOff, lastSize = uint64(s.raw), uint64(s.rawSize)
		}
	}
	p.fields["sections"] = val{obj: list, def: true}
	// What follows the last section's data.
	over := mapStruct{"offset": intVal(0), "size": intVal(0)}
	if end := lastOff + lastSize; end > 0 && uint64(len(p.d)) > end {
		over["offset"], over["size"] = intVal(int64(end)), intVal(int64(uint64(len(p.d))-end))
	}
	p.fields["overlay"] = val{obj: over, def: true}
}

// fullName follows a section name of the form /123 into the string table.
func (p *peFile) fullName(name []byte, symbols, nsymbols uint32) ([]byte, bool) {
	if symbols == 0 || len(name) == 0 || name[0] != '/' {
		return name, true
	}
	off := int64(symbols) + int64(nsymbols)*18
	idx := int64(0)
	for _, c := range name[1:] {
		if c < '0' || c > '9' {
			break
		}
		idx = idx*10 + int64(c-'0')
	}
	off += idx
	if !p.fits(off, 1) {
		return nil, false
	}
	for i, c := range p.d[off:] {
		if c == 0 {
			return p.d[off : off+int64(i)], true
		}
		if c < 0x20 || c > 0x7E || !p.work(1) {
			break
		}
	}
	return nil, false
}

// offset is where in the file an address relative to the image base is, or
// -1.
func (p *peFile) offset(rva uint64) int64 {
	if p.sectionsCut {
		return -1
	}
	lowest := uint32(0xFFFFFFFF)
	var vaddr, raw, rawSize uint32
	for _, s := range p.sections {
		lowest = min(lowest, s.vaddr)
		// The larger of the two sizes: the virtual size usually is, but
		// not always.
		if rva < uint64(s.vaddr) || rva-uint64(s.vaddr) >= uint64(max(s.vsize, s.rawSize)) || vaddr > s.vaddr {
			continue
		}
		vaddr, raw, rawSize = s.vaddr, s.raw, s.rawSize
		if align := min(p.u32(p.opt+36), 0x200); align > 0 {
			raw -= raw % align
		}
		if p.u32(p.opt+32) >= 0x1000 {
			raw &^= 0x1FF
		}
	}
	if rva < uint64(lowest) {
		// Before the first section the file is mapped as it is.
		vaddr, raw = 0, 0
		rawSize = uint32(min(uint64(len(p.d)), 0xFFFFFFFF))
	}
	in := rva - uint64(vaddr)
	if in >= uint64(rawSize) {
		return -1
	}
	if off := int64(raw) + int64(in); off < int64(len(p.d)) {
		return off
	}
	return -1
}

// --- resources -------------------------------------------------------------

func (p *peFile) resourceTree() {
	rva, _ := p.directory(2)
	if rva == 0 {
		return
	}
	base := p.offset(uint64(rva))
	if base < 0 || !p.fits(base, 16) {
		return
	}
	p.set("resource_timestamp", uint64(p.u32(base+4)))
	p.fields["resource_version"] = val{obj: mapStruct{"major": intVal(int64(p.u16(base + 8))), "minor": intVal(int64(p.u16(base + 10)))}, def: true}
	none := peName{id: -1, isID: true}
	// The three levels are type, id and language. A leaf higher up keeps
	// the numbers, but not the texts, last seen for the levels below.
	ids := [3]peName{none, none, none}
	p.resourceDir(base, base, 0, &ids, [3][]byte{})
}

func (p *peFile) resourceDir(base, dir int64, level int, ids *[3]peName, texts [3][]byte) {
	named, numbered := p.u16(dir+12), p.u16(dir+14)
	if p.u32(dir) != 0 || named > 32768 || numbered > 32768 {
		return
	}
	n := int64(named) + int64(numbered)
	if !p.fits(dir+16, n*8) {
		return
	}
	for i := range n {
		if !p.work(1) {
			return
		}
		at := dir + 16 + i*8
		name, to := p.u32(at), p.u32(at+4)
		if to == 0 {
			return // libyara does not get past such an entry
		}
		ids[level].id = int32(name)
		texts[level] = p.resourceName(base, name)
		next := base + int64(to&0x7FFFFFFF)
		if to&0x80000000 != 0 && level < 2 {
			if p.fits(next, 16) {
				p.resourceDir(base, next, level+1, ids, texts)
			}
			continue
		}
		size := p.u32(next + 4)
		if !p.fits(next, 16) || size == 0 || size > 0x3FFFFFFF || len(p.resources) >= peMaxResource {
			continue
		}
		r := &peResource{rva: p.u32(next), length: size}
		r.offset = p.offset(uint64(r.rva))
		for l, dst := range []*peName{&r.typ, &r.id, &r.lang_} {
			*dst = peName{id: ids[l].id, text: texts[l], isID: texts[l] == nil}
		}
		p.resources = append(p.resources, r)
		if ids[0].id == 16 && r.offset >= 0 {
			p.versionInfo(r.offset)
		}
	}
}

// resourceName is the UTF-16 name an entry points to, or nil for one that
// has a number.
func (p *peFile) resourceName(base int64, name uint32) []byte {
	if name&0x80000000 == 0 {
		return nil
	}
	at := base + int64(name&0x7FFFFFFF)
	n := int64(p.u16(at))
	if !p.fits(at, 2) || n > 1000 || !p.fits(at, 2+n*2) {
		return nil
	}
	return p.d[at+2 : at+2+n*2 : at+2+n*2]
}

// wide reads UTF-16 text up to its terminator as one byte per character.
// n is its length in characters; ok is false when it does not end within
// the file.
func (p *peFile) wide(off int64) (low []byte, n int64, ok bool) {
	for p.fits(off, 2) && p.work(1) {
		if p.d[off] == 0 && p.d[off+1] == 0 {
			return low, n, true
		}
		if len(low) < 256 {
			low = append(low, p.d[off])
		}
		off += 2
		n++
	}
	return nil, 0, false
}

// versionText is what libyara keeps of a key or value: the low bytes, cut
// at limit and at the first that is zero.
func versionText(low []byte, limit int) string {
	low = low[:min(len(low), limit)]
	if i := bytes.IndexByte(low, 0); i >= 0 {
		low = low[:i]
	}
	return string(low)
}

func align4(n int64) int64 { return (n + 3) &^ 3 }

func (p *peFile) versionInfo(at int64) {
	const head = 6 // length, value length, type
	is := func(at int64, key string) bool {
		if !p.fits(at+head, int64(len(key)+1)*2) {
			return false
		}
		return bytes.Equal(p.d[at+head:at+head+int64(len(key)+1)*2], widen(append([]byte(key), 0)))
	}
	if !is(at, "VS_VERSION_INFO") {
		return
	}
	at += align4(head + 86)
	for is(at, "VarFileInfo") && p.u16(at) != 0 && p.work(1) {
		at += align4(int64(p.u16(at)))
	}
	for is(at, "StringFileInfo") && p.u16(at) != 0 && p.work(1) {
		table := at + align4(head+30)
		at += align4(int64(p.u16(at)))
		for p.fits(table, head) && table < at && p.u16(table) != 0 {
			_, n, ok := p.wide(table + head)
			if !ok {
				break
			}
			s := table + align4(head+2*(n+1))
			table += align4(int64(p.u16(table)))
			for p.fits(s, head) && s < table && p.u16(s) != 0 {
				key, n, ok := p.wide(s + head)
				if !ok {
					break
				}
				if v, _, ok := p.wide(s + align4(head+2*(n+1))); ok {
					k, value := versionText(key, 63), versionText(v, 255)
					if p.u16(s+2) == 0 {
						value = ""
					}
					if _, dup := p.info.m[k]; !dup {
						p.info.keys = append(p.info.keys, k)
					}
					p.info.m[k] = value
					p.infoList = append(p.infoList, mapStruct{"key": textVal(k), "value": textVal(value)})
				}
				s += align4(int64(p.u16(s)))
			}
		}
	}
}

func (p *peFile) hasLanguage(c *evalCtx, want, mask int64) val {
	if !c.spend(int64(len(p.resources))) {
		return undef
	}
	for _, r := range p.resources {
		if v := r.field("language"); v.def && v.i&mask == want {
			return intVal(1)
		}
	}
	return intVal(0)
}

// --- debug directory -------------------------------------------------------

func (p *peFile) debug() {
	rva, size := p.directory(6)
	if rva == 0 || size == 0 {
		return
	}
	base := p.offset(uint64(rva))
	if base < 0 {
		return
	}
	for i := range int64(size / 28) {
		at := base + i*28
		if !p.fits(at, 28) || !p.work(1) {
			return
		}
		if p.u32(at+12) != 2 { // CodeView
			continue
		}
		cv := int64(0)
		if a := p.u32(at + 20); a != 0 {
			cv = p.offset(uint64(a))
		}
		if raw := p.u32(at + 24); cv <= 0 && raw != 0 {
			cv = int64(raw)
		}
		if cv <= 0 || !p.fits(cv, 8) {
			continue
		}
		name, known := map[uint32]int64{0x3031424E: 16, 0x53445352: 24, 0x434F544D: 20}[p.u32(cv)]
		if !known || !p.fits(cv, name+1) {
			continue
		}
		if path := p.cstr(cv+name, peMaxPath); len(path) < peMaxPath {
			p.fields["pdb_path"] = textVal(string(path))
			return
		}
	}
}

// --- imports and exports -----------------------------------------------------

func validDLLName(b []byte) bool {
	for _, c := range b {
		if c < ' ' || c > 0x7E || strings.IndexByte(`"*<>?|`, c) >= 0 {
			return false
		}
	}
	return len(b) > 0
}

func validFunctionName(b []byte) bool {
	for _, c := range b {
		if !isAlnum(c) && strings.IndexByte("._?@$()<>", c) < 0 {
			return false
		}
	}
	return len(b) > 0
}

func (p *peFile) imports() {
	p.set("number_of_imports", 0)
	p.set("number_of_imported_functions", 0)
	total := 0
	defer func() {
		list := make(listVal, len(p.dlls))
		for i, d := range p.dlls {
			list[i] = d
		}
		p.fields["import_details"] = val{obj: list, def: true}
		p.set("number_of_imports", uint64(len(p.dlls)))
		p.set("number_of_imported_functions", uint64(total))
	}()
	rva, _ := p.directory(1)
	if rva == 0 {
		return
	}
	base := p.offset(uint64(rva))
	if base < 0 {
		return
	}
	for i := range int64(peMaxImports) {
		at := base + i*20
		if !p.fits(at, 20) || p.u32(at+12) == 0 || !p.work(1) {
			return
		}
		off := p.offset(uint64(p.u32(at + 12)))
		if off < 0 {
			continue
		}
		// Longer than 255 characters, or without an end, is no name.
		limit := min(int64(len(p.d))-off, 256)
		name := p.cstr(off, int(limit))
		if int64(len(name)) >= limit || !validDLLName(name) {
			continue
		}
		dll := &peDLL{name: string(name)}
		dll.funcs = p.importedFunctions(at, dll.name, &total)
		if len(dll.funcs) > 0 {
			p.dlls = append(p.dlls, dll)
		}
	}
}

func (p *peFile) importedFunctions(desc int64, dll string, total *int) (out peImports) {
	at := p.offset(uint64(p.u32(desc)))
	if at <= 0 {
		at = p.offset(uint64(p.u32(desc + 16)))
	}
	if at < 0 {
		return nil
	}
	size, flag := int64(4), uint64(1)<<31
	if p.is64 {
		size, flag = 8, 1<<63
	}
	for i := range int64(peMaxImports) {
		entry := at + i*size
		thunk := uint64(p.u32(entry))
		if p.is64 {
			thunk = p.u64(entry)
		}
		if !p.fits(entry, size) || thunk == 0 || (!p.is64 && *total >= peMaxImports) || !p.work(1) {
			break
		}
		f := peImport{rva: uint64(p.u32(desc+16)) + uint64(i*size)}
		if !p.is64 {
			f.rva &= 0xFFFFFFFF
		}
		if thunk&flag == 0 {
			off := p.offset(thunk)
			if off < 0 || !p.fits(off, 3) {
				continue
			}
			name := p.cstr(off+2, peMaxNames)
			if !validFunctionName(name) {
				continue
			}
			f.name = string(name)
		} else {
			if thunk&^flag > 0xFFFF {
				continue
			}
			f.ordinal, f.byOrdinal = uint16(thunk&0xFFFF), true
			f.name = ordinalName(dll, f.ordinal)
		}
		*total++
		out = append(out, f)
	}
	return out
}

// delayedImports are those of libraries that are loaded when first used.
func (p *peFile) delayedImports() {
	total := 0
	defer func() {
		list := make(listVal, len(p.delayed))
		for i, d := range p.delayed {
			list[i] = d
		}
		p.fields["delayed_import_details"] = val{obj: list, def: true}
		p.set("number_of_delayed_imports", uint64(len(p.delayed)))
		p.set("number_of_delayed_imported_functions", uint64(total))
	}()
	rva, _ := p.directory(13)
	if rva == 0 {
		return
	}
	base := p.offset(uint64(rva))
	if base < 0 {
		return
	}
	imageBase, imageSize := uint64(p.fields["image_base"].i), uint64(p.u32(p.opt+56))
	// Compilers up to Visual C++ 6 wrote addresses that include the image
	// base, and left the lowest attribute bit clear.
	relative := func(v uint64) uint64 {
		if v > imageBase {
			v -= imageBase
		}
		return v
	}
	size, flag := uint64(4), uint64(1)<<31
	if p.is64 {
		size, flag = 8, 1<<63
	}
	pointer := func(rva uint64) (uint64, bool) {
		off := p.offset(rva)
		if off < 0 || !p.fits(off, int64(size)) {
			return 0, false
		}
		if p.is64 {
			return p.u64(off), true
		}
		return uint64(p.u32(off)), true
	}
	for at := base; p.fits(at, 32) && p.work(1); at += 32 {
		attributes := p.u32(at)
		if attributes > 1 || bytes.Equal(p.d[at:at+32], make([]byte, 32)) {
			return
		}
		name, addresses, names := uint64(p.u32(at+4)), uint64(p.u32(at+12)), uint64(p.u32(at+16))
		if !p.is64 && attributes == 0 {
			name, addresses, names = relative(name)&0xFFFFFFFF, relative(addresses)&0xFFFFFFFF, relative(names)&0xFFFFFFFF
		}
		if names >= imageSize || addresses >= imageSize || name < 64 || names < 64 {
			return
		}
		off := p.offset(name)
		if off < 0 {
			continue
		}
		limit := min(len(p.d)-int(off), peMaxPath)
		text := p.cstr(off, limit)
		if len(text) >= limit || !validDLLName(text) {
			continue
		}
		dll := &peDLL{name: string(text)}
		for ; p.work(1); names, addresses = names+size, addresses+size {
			entry, ok := pointer(names)
			to, ok2 := pointer(addresses)
			if !ok || !ok2 || entry == 0 || to == 0 {
				break
			}
			f := peImport{rva: addresses}
			if entry&flag == 0 {
				if attributes == 0 {
					entry = relative(entry)
				}
				off := p.offset(entry + 2)
				if off < 0 {
					continue
				}
				f.name = string(p.cstr(off, peMaxNames))
			} else {
				f.ordinal, f.byOrdinal = uint16(entry&0xFFFF), true
				f.name = ordinalName(dll.name, f.ordinal)
			}
			total++
			dll.funcs = append(dll.funcs, f)
		}
		p.delayed = append(p.delayed, dll)
	}
}

// richSignature reads what Microsoft's linker leaves between the DOS stub
// and the header: which compilers made how many of the parts, combined with
// a key that follows the word Rich.
func (p *peFile) richSignature(nt int64) {
	rich := mapStruct{}
	p.fields["rich_signature"] = val{obj: rich, def: true}
	end, key := int64(0), uint32(0)
	at := nt - 4
	for ; at >= 64; at -= 4 {
		if p.u32(at) == 0x68636952 { // Rich
			end, key = at, p.u32(at+4)
			at -= 4
			break
		}
	}
	if key == 0 {
		return
	}
	for ; at >= 64 && p.u32(at)^key != 0x536E6144; at -= 4 { // DanS
	}
	if at < 64 {
		return
	}
	raw := p.d[at:end]
	clear := make([]byte, 0, len(raw))
	for i := 0; i < len(raw); i += 4 {
		clear = binary.LittleEndian.AppendUint32(clear, binary.LittleEndian.Uint32(raw[i:])^key)
	}
	rich["offset"], rich["length"], rich["key"] = intVal(at), intVal(int64(len(raw))), intVal(int64(key))
	rich["raw_data"], rich["clear_data"] = textVal(string(raw)), textVal(string(clear))
	if len(clear) >= 16 {
		var versions []byte
		for d := clear[16:]; len(d) >= 8; d = d[8:] {
			versions = append(versions, d[:4]...)
		}
		rich["version_data"] = textVal(string(versions))
	}
}

func ordinalName(dll string, ordinal uint16) string {
	dll = foldText(dll)
	name := ""
	switch {
	case strings.HasPrefix(dll, "ws2_32.dll"), strings.HasPrefix(dll, "wsock32.dll"):
		name = ws2Ordinals[ordinal]
	case strings.HasPrefix(dll, "oleaut32.dll"):
		name = oleautOrdinals[ordinal]
	}
	if name == "" {
		name = "ord" + strconv.Itoa(int(ordinal))
	}
	return name
}

// imported looks through the imports for functions of matching libraries.
// It gives the first and how many there are, up to limit unless that is 0.
func imported(c *evalCtx, dlls []*peDLL, dll func(string) bool, f func(*peImport) bool, limit int64) (first *peImport, n int64) {
	for _, d := range dlls {
		if !c.spend(1) {
			return first, n
		}
		if !dll(d.name) {
			continue
		}
		for i := range d.funcs {
			if !c.spend(1) {
				return first, n
			}
			if f(&d.funcs[i]) {
				if n++; first == nil {
					first = &d.funcs[i]
				}
				if n == limit {
					return first, n
				}
			}
		}
	}
	return first, n
}

func (p *peFile) imphash(_ *evalCtx) val {
	if p.imphashed.def {
		return p.imphashed
	}
	h := md5.New()
	first := true
	for _, d := range p.dlls {
		name := foldText(d.name)
		if i := strings.LastIndexByte(name, '.'); i >= 0 {
			if ext := name[i:]; strings.HasPrefix(ext, ".dll") || strings.HasPrefix(ext, ".ocx") || strings.HasPrefix(ext, ".sys") {
				name = name[:i]
			}
		}
		for _, f := range d.funcs {
			if !first {
				h.Write([]byte{','})
			}
			first = false
			h.Write([]byte(name + "." + foldText(f.name)))
		}
	}
	p.imphashed = textVal(hex.EncodeToString(h.Sum(nil)))
	return p.imphashed
}

func (p *peFile) exportTable() {
	p.set("number_of_exports", 0)
	defer func() {
		list := make(listVal, len(p.exports))
		for i, e := range p.exports {
			list[i] = e
		}
		p.fields["export_details"] = val{obj: list, def: true}
		p.set("number_of_exports", uint64(len(p.exports)))
	}()
	rva, size := p.directory(0)
	if rva == 0 {
		return
	}
	at := p.offset(uint64(rva))
	if at < 0 || !p.fits(at, 40) {
		return
	}
	end := at + int64(size)
	count := int64(min(p.u32(at+20), peMaxExports))
	p.set("export_timestamp", uint64(p.u32(at+4)))
	off := p.offset(uint64(p.u32(at + 12)))
	if off > 0 {
		p.fields["dll_name"] = textVal(string(p.cstr(off, len(p.d))))
	}
	if count*4 > int64(len(p.d))-off {
		return
	}
	names := int64(-1)
	nnames := int64(p.u32(at + 24))
	if nnames > 0 {
		names = p.offset(uint64(p.u32(at + 32)))
		if names < 0 || !p.fits(names, nnames*4) {
			return
		}
	}
	ordinals := p.offset(uint64(p.u32(at + 36)))
	funcs := p.offset(uint64(p.u32(at + 28)))
	if ordinals < 0 || !p.fits(ordinals, count*2) || funcs < 0 || !p.fits(funcs, count*4) {
		return
	}
	// The table of ordinals says which function each name is for.
	nameOf := map[uint16]int64{}
	for j := range min(nnames, count) {
		if o := p.u16(ordinals + j*2); names >= 0 {
			if _, dup := nameOf[o]; !dup {
				nameOf[o] = j
			}
		}
	}
	for i := range count {
		e := &peExport{ordinal: p.u32(at+16) + uint32(i), rva: p.u32(funcs + i*4)}
		e.offset = p.offset(uint64(e.rva))
		// An address inside the export table is the name of a function
		// of another library.
		if e.offset > at && e.offset < end {
			e.forwarded, e.forward = true, p.cstr(e.offset, peMaxNames)
		}
		if j, ok := nameOf[uint16(i)]; ok {
			if off := p.offset(uint64(p.u32(names + j*4))); off > 0 {
				if e.name = p.cstr(off, peMaxNames); e.name == nil {
					e.name = []byte{}
				}
			}
		}
		p.exports = append(p.exports, e)
	}
}

func (p *peFile) exportWhere(c *evalCtx, f func([]byte) bool) int {
	for i, e := range p.exports {
		if !c.spend(1 + int64(len(e.name)/16)) {
			return -1
		}
		if e.name != nil && f(e.name) {
			return i
		}
	}
	return -1
}

func (p *peFile) exportNamed(c *evalCtx, name string) int {
	return p.exportWhere(c, func(b []byte) bool { return strings.EqualFold(string(b), name) })
}

func (p *peFile) exportLike(c *evalCtx, re val) int {
	return p.exportWhere(c, regexOf(re).Match)
}

func (p *peFile) exportOrdinal(o int64) int {
	if o == 0 || o > int64(len(p.exports)) {
		return -1
	}
	for i, e := range p.exports {
		if int64(e.ordinal) == o {
			return i
		}
	}
	return -1
}

// --- sections and checksum ---------------------------------------------------

func (p *peFile) sectionNamed(name string) val {
	for i, n := range p.names {
		if n == name {
			return intVal(int64(i))
		}
	}
	return undef
}

func (p *peFile) sectionAt(off int64) val {
	for i, s := range p.sections {
		if off >= int64(s.raw) && off < int64(s.raw)+int64(s.rawSize) {
			return intVal(int64(i))
		}
	}
	return undef
}

// checksum is what the checksum field should hold.
func (p *peFile) checksum(c *evalCtx) val {
	if p.summed.def {
		return p.summed
	}
	if !c.spend(int64(len(p.d) / 16)) {
		return undef
	}
	var sum uint64
	skip := p.opt + 64
	whole := int64(len(p.d)) &^ 3
	for i := int64(0); i < whole; i += 4 {
		if i == skip {
			continue // the field itself
		}
		sum += uint64(binary.LittleEndian.Uint32(p.d[i:]))
		sum = sum&0xFFFFFFFF + sum>>32
	}
	for i, b := range p.d[whole:] {
		sum += uint64(b) << (8 * i)
	}
	sum = sum&0xFFFFFFFF + sum>>32
	sum = sum&0xFFFF + sum>>16
	sum += sum >> 16
	p.summed = intVal(int64(sum&0xFFFF) + int64(len(p.d)))
	return p.summed
}
