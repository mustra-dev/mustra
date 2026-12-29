package yara

import (
	"bytes"
	"encoding/json"
	"os"
	"reflect"
	"strings"
	"testing"
	"time"
)

func testFile(t testing.TB, name string) []byte {
	t.Helper()
	b, err := os.ReadFile("testdata/" + name)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// dump gives everything a module says about a file, functions aside.
// Bytes are shown as the characters of the same number.
func dump(t *modType, v val) any {
	text := func(s string) string {
		var b strings.Builder
		for i := range len(s) {
			b.WriteRune(rune(s[i]))
		}
		return b.String()
	}
	if !v.def {
		return nil
	}
	switch t.k {
	case kInt:
		return float64(v.i)
	case kText:
		return text(v.s)
	case kDict:
		m := map[string]any{}
		for k, s := range v.obj.(dictVal).m {
			m[text(k)] = text(s)
		}
		return m
	case kArray:
		var l []any
		a := v.obj.(arrayVal)
		for i := range a.size() {
			l = append(l, dump(t.elem, a.at(i)))
		}
		return l
	case kStruct:
		m := map[string]any{}
		for n, ft := range t.fields {
			if ft.k != kFunc && ft.konst == nil {
				if x := dump(ft, v.obj.(structVal).field(n)); x != nil {
					m[n] = x
				}
			}
		}
		return m
	}
	return nil
}

func dumpModule(name string, data []byte) any {
	c := &evalCtx{b: NewBuffer(data)}
	return dump(modules[name], (&modRoot{name: name, t: modules[name]}).eval(c))
}

// drop removes what is empty, which libyara's output does not have.
func drop(v any) any {
	switch x := v.(type) {
	case map[string]any:
		for k, e := range x {
			if e = drop(e); e == nil {
				delete(x, k)
			}
		}
		if len(x) == 0 {
			return nil
		}
	case []any:
		if len(x) == 0 {
			return nil
		}
		for i := range x {
			drop(x[i])
		}
	}
	return v
}

// The .json files are what libyara 4.5.2 says of the .bin files next to
// them. pe32.bin and pe64.bin are small libraries put together by hand, with
// imports by name and by ordinal, a forwarded and an unnamed export, named
// resources, a version block, a debug path and data after the last section;
// elf64.bin is a shared library with one function and one variable. pe32d.bin,
// pe32old.bin and pe64d.bin have delayed imports, of the older kind in
// pe32old.bin, and the linker's mark. signed32.bin and signed64.bin are two
// of them signed with throwaway keys: one with a time stamp, one with a SHA-1
// signature and a nested one made with an elliptic curve.
func TestModulesAgainstLibyara(t *testing.T) {
	for _, name := range []string{"pe32", "pe64", "elf64", "pe32d", "pe32old", "pe64d", "signed32", "signed64"} {
		var want any
		if err := json.Unmarshal(testFile(t, name+".json"), &want); err != nil {
			t.Fatal(err)
		}
		got := drop(dumpModule(map[bool]string{true: "elf", false: "pe"}[name == "elf64"], testFile(t, name+".bin")))
		if !reflect.DeepEqual(got, want) {
			g, _ := json.MarshalIndent(got, "", " ")
			t.Errorf("%s: got\n%s", name, g)
		}
	}
}

// What libyara 4.5.2 answers.
func TestSignaturesAndDelayedImports(t *testing.T) {
	for _, c := range []struct {
		file, cond string
		want       bool
	}{
		{"signed32", `pe.is_signed and pe.number_of_signatures == 1 and pe.signatures[0].verified`, true},
		{"signed32", `for any s in pe.signatures : ( s.issuer contains "Code Signing CA" and s.serial == "0a:1b:2c" )`, true},
		{"signed32", `for any i in (0..pe.number_of_signatures - 1) : ( pe.signatures[i].subject startswith "/C=DE/ST=Baden-W\\xC3\\xBCrttemberg/" )`, true},
		{"signed32", `pe.signatures[0].valid_on(pe.signatures[0].countersignatures[0].sign_time)`, true},
		{"signed32", `pe.signatures[0].valid_on(0)`, false},
		{"signed32", `defined pe.signatures[1].valid_on(0)`, false},
		{"signed32", `pe.signatures[0].countersignatures[0].verified and pe.signatures[0].signer_info.chain[2].subject contains "Root \\+ Co"`, true},
		{"signed64", `pe.is_signed and pe.signatures[1].digest_alg == "sha384" and pe.signatures[0].digest_alg == "sha1"`, true},
		{"signed64", `pe.signatures[1].file_digest == pe.signatures[1].digest`, true},
		{"pe32d", `pe.is_signed or pe.number_of_signatures > 0 or defined pe.signatures[0].issuer`, false},
		{"elf64", `defined pe.is_signed or defined pe.number_of_signatures or defined pe.rich_signature.key`, false},
		{"pe32d", `pe.rich_signature.key == 0x5A17C3E9 and pe.rich_signature.offset == 0x80 and pe.rich_signature.length == 48`, true},
		{"pe32d", `pe.rich_signature.version(30795) == 22 and pe.rich_signature.version(30795, 0x104) == 7`, true},
		{"pe32d", `pe.rich_signature.toolid(0x104) == 8 and pe.rich_signature.toolid(0x104, 27412) == 1`, true},
		{"pe32d", `pe.rich_signature.version(1) == 0`, true},
		{"pe32", `defined pe.rich_signature.version(1) or defined pe.rich_signature.key`, false},
		{"pe32d", `pe.imports(pe.IMPORT_DELAYED, "version.dll", "VerQueryValueW") and not pe.imports("version.dll", "VerQueryValueW")`, true},
		{"pe32d", `pe.imports(pe.IMPORT_ANY, "VERSION.dll") == 2 and pe.imports(pe.IMPORT_STANDARD, "version.dll") == 0`, true},
		{"pe32d", `pe.imports(pe.IMPORT_DELAYED, "oleaut32.dll", 2) and pe.imports(pe.IMPORT_DELAYED, "oleaut32.dll", "SysAllocString")`, true},
		{"pe32d", `pe.imports(pe.IMPORT_DELAYED | pe.IMPORT_STANDARD, /./, /./) == 4`, true},
		{"pe32", `pe.imports(pe.IMPORT_STANDARD, "kernel32.dll") == 2 and pe.imports(pe.IMPORT_ANY, "ws2_32.dll", 115)`, true},
		{"pe32", `pe.imports(pe.IMPORT_DELAYED, "kernel32.dll") > 0`, false},
		{"pe32d", `pe.delayed_import_rva("version.dll", "VerQueryValueW") == 0x11a0 and pe.delayed_import_rva("oleaut32.dll", 0x1234) == 0x11e4`, true},
		{"pe32d", `defined pe.delayed_import_rva("oleaut32.dll", "nope") or defined pe.import_rva("version.dll", "VerQueryValueW")`, false},
		{"pe32old", `pe.number_of_delayed_imports == 2 and pe.delayed_import_details[0].functions[1].name == "Get$Odd Name"`, true},
		{"elf64", `defined elf.import_md5()`, false},
	} {
		if got := len(scanNames(t, allModules+"rule r { condition: "+c.cond+" }", string(testFile(t, c.file+".bin")))) > 0; got != c.want {
			t.Errorf("%s: %s: got %v, want %v", c.file, c.cond, got, c.want)
		}
	}
}

// A signature that does not fit the file is still listed, but not verified.
func TestChangedAfterSigning(t *testing.T) {
	for _, c := range []struct {
		name, file, cond string
		change           func(b []byte) []byte
	}{
		{"code", "signed32.bin", `pe.number_of_signatures == 1 and not pe.is_signed and not pe.signatures[0].verified
			and pe.signatures[0].digest != pe.signatures[0].file_digest and pe.signatures[0].countersignatures[0].verified`,
			func(b []byte) []byte { b[0x410] ^= 1; return b }},
		{"the program's name, which is signed", "signed32.bin", `pe.number_of_signatures == 1 and not pe.is_signed
			and pe.signatures[0].digest == pe.signatures[0].file_digest`,
			func(b []byte) []byte { return bytes.Replace(b, []byte("Example Pr"), []byte("Example Fr"), 1) }},
		{"the signer to one that is not there", "signed32.bin", `not pe.is_signed and pe.number_of_signatures == 0`,
			func(b []byte) []byte { b[bytes.LastIndex(b, []byte("\x02\x03\x0a\x1b\x2c"))+4]++; return b }},
		{"the checksum, which is not signed", "signed64.bin", `pe.is_signed`,
			func(b []byte) []byte { b[0x100+24+64] ^= 1; return b }},
		{"cut off", "signed32.bin", `pe.number_of_signatures == 0 and not pe.is_signed and pe.is_pe`,
			func(b []byte) []byte { return b[:len(b)-600] }},
	} {
		b := c.change(append([]byte(nil), testFile(t, c.file)...))
		if len(scanNames(t, allModules+"rule r { condition: "+c.cond+" }", string(b))) == 0 {
			t.Errorf("changed %s: %v", c.name, drop(dumpModule("pe", b)).(map[string]any)["signatures"])
		}
	}
}

func TestELFImportHash(t *testing.T) {
	b := append([]byte(nil), testFile(t, "elf64.bin")...)
	f := parseELF(b)
	symbols := f.fields["dynsym"].obj.(*elfTable)
	n := 0
	for i := range symbols.n {
		if at := symbols.base + i*symbols.size_; symbols.name(f.u32(at)).s != "" {
			b[at+6], b[at+7] = 0, 0 // undefined: it comes from another file
			n++
		}
	}
	if n != 1 || len(scanNames(t, allModules+`rule r { condition: elf.import_md5() == hash.md5("bump") }`, string(b))) == 0 {
		c := &evalCtx{b: NewBuffer(b)}
		t.Errorf("%d symbols, %q", n, c.elfFile().importHash(c).s)
	}
}

func TestModuleFunctions(t *testing.T) {
	pe, elf := string(testFile(t, "pe32.bin")), string(testFile(t, "elf64.bin"))
	for _, c := range []struct {
		data, cond string
		want       bool
	}{
		// From the documentation of the pe module.
		{pe, `pe.exports("Alpha")`, true},
		{pe, `pe.exports("alpha") and pe.exports(/^Bet/) and not pe.exports(/^Gam/)`, true},
		{pe, `pe.exports(5)`, false}, // libyara compares with the count first
		{pe, `pe.exports_index("beta") == 3`, true},
		{pe, `pe.exports_index("gamma") == 3 or defined pe.exports_index("gamma")`, false},
		{pe, `pe.imports("kernel32.dll", "CreateFileA")`, true},
		{pe, `pe.imports("KERNEL32.DLL") == 2`, true},
		{pe, `pe.imports("ws2_32.dll", 115)`, true},
		{pe, `pe.imports("ws2_32.dll", "WSAStartup")`, true},
		{pe, `pe.imports("ws2_32.dll", "connect")`, false},
		{pe, `pe.imports(/kernel32\.dll/i, /(Create|Exit)/) == 2`, true},
		{pe, `pe.import_rva("KERNEL32.dll", "ExitProcess") == 4156`, true},
		{pe, `pe.import_rva("WS2_32.dll", 115) == 4204`, true},
		{pe, `pe.imphash() == "db1f17f36887b6066e2562d1da5bb53b"`, true},
		{pe, `pe.language(0x0A) and pe.locale(0x0409) and not pe.language(0x0B)`, true},
		{pe, `pe.section_index(".text") == 0 and pe.section_index(0x500) == 0`, true},
		{pe, `defined pe.section_index("nope")`, false},
		{pe, `pe.rva_to_offset(0x1010) == 0x410`, true},
		{pe, `pe.version_info["CompanyName"] contains "Example"`, true},
		{pe, `defined pe.version_info["Nope"]`, false},
		{pe, `for any k, v in pe.version_info : ( k == "CompanyName" and v == "Example Corp" )`, true},
		{pe, `for any section in pe.sections : ( section.name == ".text" )`, true},
		{pe, `for any i in (0..pe.number_of_sections - 1) : ( pe.sections[i].name == ".text" )`, true},
		{pe, `pe.is_dll() and pe.is_32bit() and not pe.is_64bit()`, true},
		{pe, `pe.characteristics & pe.DLL and pe.machine == pe.MACHINE_I386`, true},
		{pe, `pe.data_directories[pe.IMAGE_DIRECTORY_ENTRY_EXPORT].size > 0`, true},
		{pe, `pe.linker_version.major == 14 and pe.pdb_path endswith ".pdb"`, true},
		{pe, `elf.type == elf.ET_DYN or defined elf.type`, false},
		{elf, `pe.is_pe or defined pe.machine or pe.is_dll() == 0`, false},
		// From the documentation of the elf module.
		{elf, `elf.type == elf.ET_DYN and elf.machine == elf.EM_X86_64`, true},
		{elf, `for any s in elf.sections : ( s.name == ".text" and s.type == elf.SHT_PROGBITS )`, true},
		{elf, `for any s in elf.dynsym : ( s.name == "bump" and s.bind == elf.STB_GLOBAL and s.type == elf.STT_FUNC )`, true},
		{elf, `for any s in elf.segments : ( s.type == elf.PT_LOAD and s.flags & elf.PF_X )`, true},
		{elf, `for any d in elf.dynamic : ( d.type == elf.DT_SONAME )`, true},
		// From the documentation of the math and hash modules.
		{"abcdefgh" + strings.Repeat("a", 24), `math.entropy(0, 8) == 3.0 and math.entropy(0, filesize) < 3.0`, true},
		{"dummy", `math.entropy("dummy") > 1.9 and math.entropy("dummy") < 2.0`, true},
		{"abc", `math.mean(0, filesize) == 98.0 and math.deviation("abc", 98.0) < 0.7 and math.mean("abc") < math.MEAN_BYTES`, true},
		{"abc", `math.in_range(math.mean(0, 3), 97.0, 99.0)`, true},
		{strings.Repeat("\x00\x00\x00\xff\xff\xff", 10), `math.monte_carlo_pi(0, filesize) > 0.27 and math.serial_correlation(0, filesize) > 0.3`, true},
		{"aab", `math.count(0x61) == 2 and math.count(0x61, 1, 2) == 1 and math.percentage(0x62) > 0.33 and math.mode() == 0x61`, true},
		{"x", `math.min(1, -1) == 1 and math.max(1, -1) == -1 and math.abs(-5) == 5 and math.to_number(1 == 1) == 1`, true},
		{"x", `math.to_string(255, 16) == "ff" and math.to_string(8, 8) == "10" and math.to_string(-12) == "-12"`, true},
		{"x", `defined math.to_string(8, 3) or defined math.count(256) or defined math.entropy(1, 1) or defined math.entropy(-1, 1)`, false},
		{"dummy", `hash.md5(0, filesize) == "275876e34cf609db118f3d84b799a790" and hash.md5("dummy") == hash.md5(0, 1000)`, true},
		{"dummy", `hash.sha1(0, filesize) == "829c3804401b0727f70f73d4415e162400cbe57b"`, true},
		{"dummy", `hash.sha256(0, filesize) == "b5a2c96250612366ea272ffac6d9744aaf4b45aacd96aa7cfcb931ee3b558259"`, true},
		{"dummy", `hash.checksum32(0, filesize) == 0x22c and hash.crc32("123456789") == 0xCBF43926`, true},
		{"dummy", `not hash.md5(filesize, 1) == "x"`, false},
	} {
		if got := len(scanNames(t, allModules+"rule r { condition: "+c.cond+" }", c.data)) > 0; got != c.want {
			t.Errorf("%s: got %v, want %v", c.cond, got, c.want)
		}
	}
}

// Everything a module does not have is refused by name.
func TestModuleRefusals(t *testing.T) {
	for cond, msg := range map[string]string{
		`elf.telfhash() == "x"`:                   "elf.telfhash is not supported",
		`pe.signatures[0].valid_on("x")`:          "valid_on takes (integer)",
		`pe.sectons[0].name == "x"`:               "pe has no field sectons",
		`pe.sections[0].nam == "x"`:               "pe.sections[…] has no field nam",
		`pe.sections.name == "x"`:                 "pe.sections is an array and has no field name",
		`pe.sections["x"].name == "x"`:            "needs a number between the brackets",
		`pe.version_info[1] == "x"`:               "needs a text between the brackets",
		`pe.machine[1] == 1`:                      "has no elements",
		`pe.sections`:                             "expected a condition, found an array",
		`pe.is_dll`:                               "needs ( )",
		`pe.is_dll(1)`:                            "pe.is_dll takes ()",
		`pe.machine()`:                            "is not a function",
		`pe.exports(1.5)`:                         "pe.exports takes (text) or (regular expression) or (integer)",
		`math.in_range(1, 2, 3)`:                  "takes (decimal, decimal, decimal)",
		`math.log(1)`:                             "math has no field log",
		`hash.sha512(0, 1) == "x"`:                "hash has no field sha512",
		`for any s in pe.linker_version : (true)`: "expected a range",
		`for any k in pe.version_info : (true)`:   "needs 2 variable(s)",
	} {
		if _, err := Compile(allModules + "rule r { condition: " + cond + " }"); err == nil || !strings.Contains(err.Error(), msg) {
			t.Errorf("%s\n got %v\nwant …%s…", cond, err, msg)
		}
	}
}

// Headers that would take an unreasonable amount of reading are given up
// on, and the rule reported as not evaluated.
func TestHostileHeaders(t *testing.T) {
	// Every import descriptor points to the same long list of functions.
	b := append([]byte(nil), testFile(t, "pe32.bin")...)
	b = append(b, make([]byte, 4<<20)...)
	const opt = 0x80 + 24
	put := func(off int, v uint32) {
		b[off], b[off+1], b[off+2], b[off+3] = byte(v), byte(v>>8), byte(v>>16), byte(v>>24)
	}
	const table = opt + 224
	put(table+8, 4<<20)  // virtual size
	put(table+16, 4<<20) // raw size
	rva := func(off int) uint32 { return uint32(off - 0x400 + 0x1000) }
	names, thunks, descs := 0x2000, 0x4000, 0x100000
	copy(b[names:], "a.dll\x00\x00\x00ab\x00")
	for i := range 100000 {
		put(thunks+4*i, rva(names+6))
	}
	for i := range 16000 {
		put(descs+20*i, rva(thunks))
		put(descs+20*i+12, rva(names))
	}
	put(opt+96+8, rva(descs))
	start := time.Now()
	res := mustCompile(t, "import \"pe\"\nrule r { condition: not pe.is_dll() }\nrule plain { condition: true }").Scan(b, ScanOptions{})
	if len(res.Matches) != 1 || len(res.NotEvaluated) != 1 || res.NotEvaluated[0].Reason != reasonHeaders {
		// 32-bit files stop at the total, so this one may simply be read.
		if len(res.Matches) != 1 || res.Matches[0].Rule != "plain" {
			t.Errorf("%+v", res)
		}
	}
	if d := time.Since(start); d > 5*time.Second {
		t.Errorf("took %s", d)
	}
}

func fuzzModule(f *testing.F, module string, files []string, conds ...string) {
	for _, name := range files {
		f.Add(testFile(f, name))
	}
	src := allModules
	for i, c := range conds {
		src += "rule r" + string(rune('a'+i)) + " { condition: " + c + " }\n"
	}
	rs, err := Compile(src)
	if err != nil {
		f.Fatal(err)
	}
	f.Fuzz(func(t *testing.T, data []byte) {
		if len(data) > 1<<20 {
			return
		}
		dumpModule(module, data)
		rs.Scan(data, ScanOptions{})
	})
}

func FuzzPE(f *testing.F) {
	fuzzModule(f, "pe", []string{"pe32.bin", "pe64.bin", "pe32d.bin", "pe32old.bin", "signed32.bin", "signed64.bin"},
		`pe.imports("a.dll", "b") or pe.imports("a.dll", 1) or pe.imports("a.dll") or pe.imports(/a/, /b/)`,
		`pe.exports("a") or pe.exports(/a/) or pe.exports(1) or pe.exports_index("a") > 1`,
		`pe.imphash() == "" or pe.calculate_checksum() == 0 or pe.language(9) or pe.locale(9)`,
		`pe.section_index("a") == 1 or pe.section_index(1) == 1 or pe.rva_to_offset(filesize) == 1 or pe.import_rva("a", "b") == 1`,
		`pe.is_signed or pe.rich_signature.version(1, 2) == 3 or pe.imports(pe.IMPORT_ANY, /a/, /b/) == 9 or pe.delayed_import_rva("a", 1) == 1`,
		`for any s in pe.signatures : ( s.valid_on(1) or s.verified )`)
}

func FuzzELF(f *testing.F) {
	fuzzModule(f, "elf", []string{"elf64.bin"},
		`for all s in elf.sections : ( s.name == "x" )`, `for all s in elf.symtab : ( s.name == "x" and s.value == 1 )`, `elf.import_md5() == ""`)
}
