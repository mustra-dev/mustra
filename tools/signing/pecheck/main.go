// Command pecheck checks that a signed Windows executable is still a
// well-formed PE file that carries an Authenticode signature and its Go
// build information. tools/signing/selftest.sh runs it after signing, on
// Linux, where the binary itself cannot be started.
package main

import (
	"debug/buildinfo"
	"debug/pe"
	"fmt"
	"os"
)

func main() {
	if len(os.Args) != 2 {
		fmt.Fprintln(os.Stderr, "usage: pecheck FILE.exe")
		os.Exit(2)
	}
	if err := check(os.Args[1]); err != nil {
		fmt.Fprintln(os.Stderr, "pecheck:", err)
		os.Exit(1)
	}
}

func check(path string) error {
	f, err := pe.Open(path)
	if err != nil {
		return err
	}
	defer f.Close()
	for _, s := range f.Sections {
		if _, err := s.Data(); err != nil {
			return fmt.Errorf("section %s: %w", s.Name, err)
		}
	}
	// The certificate table is data directory entry 4. Its address is a
	// file offset, and the signature sits at the end of the file.
	var dir pe.DataDirectory
	switch h := f.OptionalHeader.(type) {
	case *pe.OptionalHeader64:
		dir = h.DataDirectory[pe.IMAGE_DIRECTORY_ENTRY_SECURITY]
	case *pe.OptionalHeader32:
		dir = h.DataDirectory[pe.IMAGE_DIRECTORY_ENTRY_SECURITY]
	default:
		return fmt.Errorf("no optional header")
	}
	if dir.VirtualAddress == 0 || dir.Size == 0 {
		return fmt.Errorf("no certificate table: the file is not signed")
	}
	fi, err := os.Stat(path)
	if err != nil {
		return err
	}
	if int64(dir.VirtualAddress)+int64(dir.Size) > fi.Size() {
		return fmt.Errorf("the certificate table runs past the end of the file")
	}
	if _, err := buildinfo.ReadFile(path); err != nil {
		return fmt.Errorf("go build information: %w", err)
	}
	return nil
}
