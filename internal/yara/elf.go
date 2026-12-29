package yara

import (
	"crypto/md5"
	"encoding/binary"
	"encoding/hex"
	"slices"
	"strings"
)

// Like the pe module, the elf module reads the file as libyara does and
// takes nothing in it for granted. The tables are read when a rule asks
// for an entry, because a symbol table can be as large as the file.

func elfModule() *modType {
	array := func(ints, texts string) *modType {
		t := arrayOf(map[string]*modType{})
		t.elem.add(tInteger, ints).add(tString, texts)
		return t
	}
	t := structOf(map[string]*modType{
		"sections": array("type flags address size offset", "name"),
		"segments": array("type flags offset virtual_address physical_address file_size memory_size alignment", ""),
		"dynamic":  array("type val", ""),
		"symtab":   array("value size type bind shndx", "name"),
		"dynsym":   array("value size type bind shndx", "name"),
	})
	t.add(tInteger, `type machine entry_point number_of_sections sh_offset sh_entry_size number_of_segments
		ph_offset ph_entry_size dynamic_section_entries symtab_entries dynsym_entries`)
	t.fields["import_md5"] = fn(modFunc{"", kText, func(c *evalCtx, _ []val) val {
		if f := c.elfFile(); f != nil {
			return f.importHash(c)
		}
		return undef
	}})
	t.missing, t.level4 = []string{"telfhash"}, []string{"import_md5"}
	return t.constants(elfConstants)
}

type elfFile struct {
	headers
	is64     bool
	fields   mapStruct
	imported val
}

// importHash is the MD5 of the names of the symbols the file takes from
// elsewhere.
func (f *elfFile) importHash(c *evalCtx) val {
	if f.imported.def {
		return f.imported
	}
	table, ok := f.fields["dynsym"].obj.(*elfTable)
	if !ok {
		if table, ok = f.fields["symtab"].obj.(*elfTable); !ok {
			return undef
		}
	}
	var names []string
	for i := range table.size() {
		at := table.base + int64(i)*table.size_
		if !c.spend(1) {
			return undef
		}
		if f.u16(at+f.at(14, 6)) != 0 {
			continue
		}
		name := table.name(f.u32(at))
		// Many symbols can share one long name.
		if !c.spend(int64(len(name.s))) {
			return undef
		}
		if name.s != "" {
			names = append(names, foldText(name.s))
		}
	}
	if len(names) == 0 {
		return undef
	}
	slices.Sort(names)
	sum := md5.Sum([]byte(strings.Join(names, ",")))
	f.imported = textVal(hex.EncodeToString(sum[:]))
	return f.imported
}

func (c *evalCtx) elfFile() *elfFile {
	if c.b.elf == nil {
		c.b.elf = parseELF(c.b.data)
	}
	if c.b.elf.tooBig {
		c.abort = reasonHeaders
		return nil
	}
	return c.b.elf
}

// addr reads a number that is as wide as the file's addresses.
func (f *elfFile) addr(off int64) uint64 {
	if f.is64 {
		return f.u64(off)
	}
	return uint64(f.u32(off))
}

// at is a layout's offset for this file's class.
func (f *elfFile) at(off32, off64 int64) int64 {
	if f.is64 {
		return off64
	}
	return off32
}

func (f *elfFile) set(name string, v uint64) { f.fields[name] = intVal(int64(v)) }

func parseELF(d []byte) *elfFile {
	f := &elfFile{headers: headers{d: d, order: binary.LittleEndian, left: headerWork}, fields: mapStruct{}}
	if len(d) < 16 || string(d[:4]) != "\x7fELF" || (d[4] != 1 && d[4] != 2) || (d[5] != 1 && d[5] != 2) {
		return f
	}
	f.is64 = d[4] == 2
	if d[5] == 2 {
		f.order = binary.BigEndian
	}
	if int64(len(d)) <= f.at(52, 64) {
		return f
	}
	typ := f.u16(16)
	f.set("type", uint64(typ))
	f.set("machine", uint64(f.u16(18)))
	entry := f.addr(24)
	phoff, shoff := f.addr(f.at(28, 32)), f.addr(f.at(32, 40))
	tail := f.at(42, 54) // where the 16-bit sizes and counts start
	phnum, shnum, shstr := f.u16(tail+2), f.u16(tail+6), f.u16(tail+8)
	f.set("sh_offset", shoff)
	f.set("sh_entry_size", uint64(f.u16(tail+4)))
	f.set("number_of_sections", uint64(shnum))
	f.set("ph_offset", phoff)
	f.set("ph_entry_size", uint64(f.u16(tail)))
	f.set("number_of_segments", uint64(phnum))

	segments := &elfTable{f: f, size_: f.at(32, 56), entry: (*elfFile).segment}
	segOK := f.table(segments, phoff, uint64(phnum))
	sections := &elfTable{f: f, size_: f.at(40, 64), entry: (*elfFile).section}
	secOK := f.table(sections, shoff, uint64(shnum))
	if entry != 0 {
		if off, ok := f.fileOffset(entry, typ == 2, segments, segOK && phoff != 0, sections, secOK && shoff != 0); ok {
			f.set("entry_point", off)
		}
	}
	if secOK && shnum < 0xFF00 && shstr < shnum {
		f.sectionTable(sections, int64(shstr))
	}
	if segOK && phnum > 0 && phnum < 0xFFFF {
		f.fields["segments"] = val{obj: segments, def: true}
		for i := range segments.n {
			at := segments.base + i*segments.size_
			if !f.work(1) {
				return f
			}
			if f.u32(at) == 2 {
				f.dynamic(f.addr(at + f.at(4, 8)))
			}
		}
	}
	return f
}

// elfTable is an array of fixed-size entries, read on demand.
type elfTable struct {
	f              *elfFile
	base, size_, n int64
	entry          func(f *elfFile, at int64, t *elfTable) structVal
	// names is the string table for the entries' names.
	names, namesEnd int64
	hasNames        bool
}

func (t *elfTable) size() int { return int(t.n) }
func (t *elfTable) at(i int) val {
	return val{obj: t.entry(t.f, t.base+int64(i)*t.size_, t), def: true}
}

// table places a table of n entries at off, if all of it is in the file.
func (f *elfFile) table(t *elfTable, off, n uint64) bool {
	if off >= uint64(len(f.d)) || n > uint64(len(f.d)) || !f.fits(int64(off), int64(n)*t.size_) {
		return false
	}
	t.base, t.n = int64(off), int64(n)
	return true
}

// lazyEntry reads an entry's fields when they are asked for.
type lazyEntry func(name string) val

func (e lazyEntry) field(name string) val { return e(name) }

// name is an entry of a string table. A table that does not start with a
// zero byte, or a name that runs to its end, is taken for damaged.
func (t *elfTable) name(idx uint32) val {
	if !t.hasNames || t.names >= t.namesEnd || t.f.d[t.names] != 0 || int64(idx) >= t.namesEnd-t.names {
		return undef
	}
	at := t.names + int64(idx)
	// Longer names than this do not occur; reading on would let one file
	// make every lookup as long as the file.
	limit := min(t.namesEnd-at, 1<<16)
	b := t.f.cstr(at, int(limit))
	if int64(len(b)) == limit {
		return undef
	}
	return textVal(string(b))
}

func (f *elfFile) section(at int64, t *elfTable) structVal {
	return lazyEntry(func(name string) val {
		switch name {
		case "name":
			return t.name(f.u32(at))
		case "type":
			return intVal(int64(f.u32(at + 4)))
		case "flags":
			return intVal(int64(f.addr(at + 8)))
		case "address":
			return intVal(int64(f.addr(at + f.at(12, 16))))
		case "offset":
			return intVal(int64(f.addr(at + f.at(16, 24))))
		case "size":
			return intVal(int64(f.addr(at + f.at(20, 32))))
		}
		return undef
	})
}

func (f *elfFile) segment(at int64, _ *elfTable) structVal {
	return lazyEntry(func(name string) val {
		switch name {
		case "type":
			return intVal(int64(f.u32(at)))
		case "flags":
			return intVal(int64(f.u32(at + f.at(24, 4))))
		case "offset":
			return intVal(int64(f.addr(at + f.at(4, 8))))
		case "virtual_address":
			return intVal(int64(f.addr(at + f.at(8, 16))))
		case "physical_address":
			return intVal(int64(f.addr(at + f.at(12, 24))))
		case "file_size":
			return intVal(int64(f.addr(at + f.at(16, 32))))
		case "memory_size":
			return intVal(int64(f.addr(at + f.at(20, 40))))
		case "alignment":
			return intVal(int64(f.addr(at + f.at(28, 48))))
		}
		return undef
	})
}

func (f *elfFile) symbol(at int64, t *elfTable) structVal {
	return lazyEntry(func(name string) val {
		switch name {
		case "name":
			return t.name(f.u32(at))
		case "value":
			return intVal(int64(f.addr(at + f.at(4, 8))))
		case "size":
			return intVal(int64(f.addr(at + f.at(8, 16))))
		case "type":
			return intVal(int64(f.d[at+f.at(12, 4)] & 0xF))
		case "bind":
			return intVal(int64(f.d[at+f.at(12, 4)] >> 4))
		case "shndx":
			return intVal(int64(f.u16(at + f.at(14, 6))))
		}
		return undef
	})
}

func (f *elfFile) sectionTable(sections *elfTable, shstr int64) {
	field := func(i int64, off32, off64 int64) uint64 {
		return f.addr(sections.base + i*sections.size_ + f.at(off32, off64))
	}
	if off := field(shstr, 16, 24); off > 0 && off < uint64(len(f.d)) {
		sections.names, sections.namesEnd, sections.hasNames = int64(off), int64(len(f.d)), true
	}
	f.fields["sections"] = val{obj: sections, def: true}
	for i := range sections.n {
		if !f.work(1) {
			return
		}
		typ := f.u32(sections.base + i*sections.size_ + 4)
		name := map[uint32]string{2: "symtab", 11: "dynsym"}[typ]
		link := int64(f.u32(sections.base + i*sections.size_ + f.at(24, 40)))
		if name == "" || link >= sections.n || f.u32(sections.base+link*sections.size_+4) != 3 {
			continue
		}
		// With several such sections the last one counts.
		symbols := &elfTable{f: f, size_: f.at(16, 24), entry: (*elfFile).symbol}
		off, size := field(i, 16, 24), field(i, 20, 32)
		strOff, strSize := field(link, 16, 24), field(link, 20, 32)
		all := uint64(len(f.d))
		if off > all || size > all-off || strOff > all || strSize > all-strOff {
			delete(f.fields, name)
			delete(f.fields, name+"_entries")
			continue
		}
		symbols.base, symbols.n = int64(off), int64(size)/symbols.size_
		symbols.names, symbols.namesEnd, symbols.hasNames = int64(strOff), int64(strOff+strSize), true
		f.fields[name] = val{obj: symbols, def: true}
		f.set(name+"_entries", uint64(symbols.n))
	}
}

func (f *elfFile) dynamic(off uint64) {
	t := &elfTable{f: f, size_: f.at(8, 16), entry: func(f *elfFile, at int64, _ *elfTable) structVal {
		return lazyEntry(func(name string) val {
			switch name {
			case "type":
				return intVal(int64(f.addr(at)))
			case "val":
				return intVal(int64(f.addr(at + f.at(4, 8))))
			}
			return undef
		})
	}}
	if off < uint64(len(f.d)) {
		t.base = int64(off)
		for at := t.base; f.fits(at, t.size_) && f.work(1); at += t.size_ {
			t.n++
			if f.addr(at) == 0 {
				break
			}
		}
	}
	f.fields["dynamic"] = val{obj: t, def: true}
	f.set("dynamic_section_entries", uint64(t.n))
}

// fileOffset is where in the file an address is: by segment for a program,
// by section for anything else.
func (f *elfFile) fileOffset(addr uint64, program bool, seg *elfTable, segOK bool, sec *elfTable, secOK bool) (uint64, bool) {
	t, ok, start, size, offset := sec, secOK, f.at(12, 16), f.at(20, 32), f.at(16, 24)
	if program {
		t, ok, start, size, offset = seg, segOK, f.at(8, 16), f.at(20, 40), f.at(4, 8)
	}
	if !ok {
		return 0, false
	}
	for i := range t.n {
		at := t.base + i*t.size_
		if !program {
			if typ := f.u32(at + 4); typ == 0 || typ == 8 {
				continue
			}
		}
		// Unsigned arithmetic that wraps, as in libyara.
		from, n := f.addr(at+start), f.addr(at+size)
		end := from + n
		if !f.is64 {
			end &= 0xFFFFFFFF
		}
		if addr >= from && addr < end {
			return f.addr(at+offset) + (addr - from), true
		}
	}
	return 0, false
}
