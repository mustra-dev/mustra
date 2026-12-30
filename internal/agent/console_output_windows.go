//go:build windows

package agent

import "golang.org/x/sys/windows"

const cpOEM = 1 // CP_OEMCP: the console's code page on this system

func oemText(b []byte) string {
	if len(b) == 0 || len(b) > 16<<20 {
		return string(b)
	}
	size := int32(len(b))
	n, err := windows.MultiByteToWideChar(cpOEM, 0, &b[0], size, nil, 0)
	if err != nil || n <= 0 {
		return string(b)
	}
	wide := make([]uint16, n)
	if n, err = windows.MultiByteToWideChar(cpOEM, 0, &b[0], size, &wide[0], n); err != nil || n <= 0 {
		return string(b)
	}
	return windows.UTF16ToString(wide[:n])
}
