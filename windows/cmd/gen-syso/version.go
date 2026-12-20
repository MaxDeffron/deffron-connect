package main

import (
	"encoding/binary"
	"fmt"
	"unicode/utf16"
)

// Windows Explorer reads RT_VERSION separately from the assembly manifest.
// https://learn.microsoft.com/en-us/windows/win32/menurc/vs-versioninfo
func versionInfo() []byte {
	var major, minor, patch uint16
	if _, err := fmt.Sscanf(desktopVersion, "%d.%d.%d", &major, &minor, &patch); err != nil {
		panic(err)
	}
	ms, ls := uint32(major)<<16|uint32(minor), uint32(patch)<<16
	// VS_FIXEDFILEINFO with matching file and product versions, Win32 application.
	var fixed []byte
	for _, word := range []uint32{0xfeef04bd, 0x10000, ms, ls, ms, ls, 0x3f, 0, 0x40004, 1, 0, 0, 0} {
		fixed = binary.LittleEndian.AppendUint32(fixed, word)
	}
	text := func(key, value string) []byte { return versionBlock(key, 1, wideString(value)) }
	table := versionBlock("040904B0", 1, nil,
		text("CompanyName", "MaxDeffron"),
		text("FileDescription", "Deffron Connect"),
		text("FileVersion", desktopVersion+".0"),
		text("InternalName", "DeffronConnect"),
		text("OriginalFilename", "DeffronConnect.exe"),
		text("ProductName", "Deffron Connect"),
		text("ProductVersion", desktopVersion),
	)
	translation := versionBlock("Translation", 0, []byte{0x09, 0x04, 0xb0, 0x04})
	return versionBlock("VS_VERSION_INFO", 0, fixed,
		versionBlock("StringFileInfo", 1, nil, table),
		versionBlock("VarFileInfo", 1, nil, translation))
}

func wideString(s string) []byte {
	var data []byte
	for _, unit := range utf16.Encode([]rune(s + "\x00")) {
		data = binary.LittleEndian.AppendUint16(data, unit)
	}
	return data
}

// This resource format aligns values and children to DWORD boundaries.
// Text lengths count UTF-16 units. All other lengths count bytes.
func versionBlock(key string, kind uint16, value []byte, children ...[]byte) []byte {
	n := len(value)
	if kind == 1 {
		n /= 2
	}
	b := binary.LittleEndian.AppendUint16([]byte{0, 0}, uint16(n))
	b = binary.LittleEndian.AppendUint16(b, kind)
	b = append(b, wideString(key)...)
	add := func(data []byte) {
		for len(b)%4 != 0 {
			b = append(b, 0)
		}
		b = append(b, data...)
	}
	if len(value) > 0 {
		add(value)
	}
	for _, child := range children {
		add(child)
	}
	binary.LittleEndian.PutUint16(b, uint16(len(b)))
	return b
}
