package main

import (
	"bytes"
	"encoding/binary"
	"flag"
	"fmt"
	"os"
)

const desktopVersion = "1.2.1"

const winAppManifestXML = `<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<assembly xmlns="urn:schemas-microsoft-com:asm.v1" manifestVersion="1.0" xmlns:asmv3="urn:schemas-microsoft-com:asm.v3">
  <assemblyIdentity type="win32" name="VPN.Desktop.Client" version="` + desktopVersion + `.0" processorArchitecture="amd64"/>
  <dependency>
    <dependentAssembly>
      <assemblyIdentity type="win32" name="Microsoft.Windows.Common-Controls" version="6.0.0.0" processorArchitecture="*" publicKeyToken="6595b64144ccf1df" language="*"/>
    </dependentAssembly>
  </dependency>
  <trustInfo xmlns="urn:schemas-microsoft-com:asm.v3">
    <security>
      <requestedPrivileges>
        <requestedExecutionLevel level="asInvoker" uiAccess="false"/>
      </requestedPrivileges>
    </security>
  </trustInfo>
  <asmv3:application>
    <asmv3:windowsSettings>
      <dpiAware xmlns="http://schemas.microsoft.com/SMI/2005/WindowsSettings">true/pm</dpiAware>
      <dpiAwareness xmlns="http://schemas.microsoft.com/SMI/2016/WindowsSettings">PerMonitorV2,PerMonitor</dpiAwareness>
    </asmv3:windowsSettings>
  </asmv3:application>
</assembly>`

type icoFrame struct {
	dirHeader12 [12]byte
	rawBytes    []byte
}

// gen-syso компилирует многоразмерный .ico + Windows PerMonitorV2 манифест в COFF-файл rsrc_windows_amd64.syso
// с группой иконок ID=3 (совместимо одновременно с Проводником Windows, Панелью задач и заголовком окна Wails v2 AppIconID=3).
func main() {
	icoPath := flag.String("ico", "", "Путь к .ico файлу")
	outPath := flag.String("o", "rsrc_windows_amd64.syso", "Путь к выходному .syso файлу")
	flag.Parse()

	if *icoPath == "" {
		fmt.Fprintln(os.Stderr, "укажите -ico <path.ico>")
		os.Exit(2)
	}
	icoData, err := os.ReadFile(*icoPath)
	if err != nil {
		fmt.Fprintln(os.Stderr, "чтение ico:", err)
		os.Exit(1)
	}
	frames, grpBlob, err := parseICO(icoData)
	if err != nil {
		fmt.Fprintln(os.Stderr, "разбор ico:", err)
		os.Exit(1)
	}

	sysoBytes := buildAMD64COFF(frames, grpBlob, []byte(winAppManifestXML))
	if err := os.WriteFile(*outPath, sysoBytes, 0o644); err != nil {
		fmt.Fprintln(os.Stderr, "запись syso:", err)
		os.Exit(1)
	}
}

func parseICO(b []byte) ([]icoFrame, []byte, error) {
	if len(b) < 6 {
		return nil, nil, fmt.Errorf("слишком короткий .ico")
	}
	reserved := binary.LittleEndian.Uint16(b[0:2])
	icoType := binary.LittleEndian.Uint16(b[2:4])
	count := int(binary.LittleEndian.Uint16(b[4:6]))
	if reserved != 0 || icoType != 1 || count <= 0 || len(b) < 6+count*16 {
		return nil, nil, fmt.Errorf("некорректный заголовок .ico (type=%d, count=%d)", icoType, count)
	}

	var grp bytes.Buffer
	_ = binary.Write(&grp, binary.LittleEndian, uint16(0))
	_ = binary.Write(&grp, binary.LittleEndian, uint16(1))
	_ = binary.Write(&grp, binary.LittleEndian, uint16(count))

	frames := make([]icoFrame, count)
	for i := 0; i < count; i++ {
		ent := b[6+i*16 : 6+(i+1)*16]
		size := binary.LittleEndian.Uint32(ent[8:12])
		off := binary.LittleEndian.Uint32(ent[12:16])
		if uint64(off)+uint64(size) > uint64(len(b)) {
			return nil, nil, fmt.Errorf("кадр #%d выходит за пределы .ico", i+1)
		}
		copy(frames[i].dirHeader12[:], ent[0:12])
		frames[i].rawBytes = b[off : off+size]

		grp.Write(ent[0:12])
		_ = binary.Write(&grp, binary.LittleEndian, uint16(i+1))
	}
	return frames, grp.Bytes(), nil
}

func buildAMD64COFF(frames []icoFrame, grpBlob, manifestBlob []byte) []byte {
	nIcons := len(frames)
	totalLeaves := nIcons + 3 // Icons, group icon, version information and application manifest.

	const (
		highDirBit = uint32(0x80000000)
		rtIcon     = uint32(3)
		rtGrpIcon  = uint32(14)
		rtVersion  = uint32(16)
		rtManifest = uint32(24)
		langEnUS   = uint32(0x0409)
	)

	// Вычисляем смещения узлов внутри секции .rsrc
	offRoot := uint32(0)                             // 16 + 4*8 = 48 байт
	offSubIcons := offRoot + 16 + 4*8                // 16 + N*8 байт
	offSubGrp := offSubIcons + 16 + uint32(nIcons*8) // 16 + 1*8 = 24 байта
	offSubVer := offSubGrp + 24
	offSubMan := offSubVer + 24                            // 16 + 1*8 = 24 байта
	offLangBase := offSubMan + 24                          // totalLeaves * 24 байта
	offDataEntries := offLangBase + uint32(totalLeaves*24) // totalLeaves * 16 байт
	offPayloads := align8(offDataEntries + uint32(totalLeaves*16))

	payloads := make([][]byte, 0, totalLeaves)
	for _, f := range frames {
		payloads = append(payloads, f.rawBytes)
	}
	payloads = append(payloads, grpBlob, versionInfo(), manifestBlob)

	payloadOffsets := make([]uint32, totalLeaves)
	curPayOff := offPayloads
	for i, p := range payloads {
		payloadOffsets[i] = curPayOff
		curPayOff = align8(curPayOff + uint32(len(p)))
	}

	rsrc := make([]byte, curPayOff)

	writeDirHeader := func(off uint32, idEntries uint16) {
		binary.LittleEndian.PutUint16(rsrc[off+14:off+16], idEntries)
	}
	writeDirEntry := func(off uint32, id uint32, target uint32, isSubdir bool) {
		binary.LittleEndian.PutUint32(rsrc[off:off+4], id)
		if isSubdir {
			target |= highDirBit
		}
		binary.LittleEndian.PutUint32(rsrc[off+4:off+8], target)
	}

	// Level 1: Root
	writeDirHeader(offRoot, 4)
	writeDirEntry(offRoot+16+0*8, rtIcon, offSubIcons, true)
	writeDirEntry(offRoot+16+1*8, rtGrpIcon, offSubGrp, true)
	writeDirEntry(offRoot+16+2*8, rtVersion, offSubVer, true)
	writeDirEntry(offRoot+16+3*8, rtManifest, offSubMan, true)

	// Level 2: RT_ICON (ID 1..N), RT_GROUP_ICON (ID 3), RT_VERSION and RT_MANIFEST (ID 1)
	writeDirHeader(offSubIcons, uint16(nIcons))
	for i := 0; i < nIcons; i++ {
		writeDirEntry(offSubIcons+16+uint32(i*8), uint32(i+1), offLangBase+uint32(i*24), true)
	}
	writeDirHeader(offSubGrp, 1)
	writeDirEntry(offSubGrp+16, 3, offLangBase+uint32(nIcons*24), true) // ID=3 для Wails v2 и Explorer

	writeDirHeader(offSubVer, 1)
	writeDirEntry(offSubVer+16, 1, offLangBase+uint32((nIcons+1)*24), true)
	writeDirHeader(offSubMan, 1)
	writeDirEntry(offSubMan+16, 1, offLangBase+uint32((nIcons+2)*24), true)

	// Level 3 (Language) + Data Entries + Relocations + Payloads
	type coffReloc struct {
		virtAddr uint32
		symIdx   uint32
		relType  uint16
	}
	relocs := make([]coffReloc, totalLeaves)

	for k := 0; k < totalLeaves; k++ {
		lOff := offLangBase + uint32(k*24)
		dOff := offDataEntries + uint32(k*16)
		writeDirHeader(lOff, 1)
		writeDirEntry(lOff+16, langEnUS, dOff, false)

		binary.LittleEndian.PutUint32(rsrc[dOff:dOff+4], payloadOffsets[k])
		binary.LittleEndian.PutUint32(rsrc[dOff+4:dOff+8], uint32(len(payloads[k])))
		copy(rsrc[payloadOffsets[k]:], payloads[k])

		relocs[k] = coffReloc{
			virtAddr: dOff,
			symIdx:   0,
			relType:  0x0003, // IMAGE_REL_AMD64_ADDR32NB
		}
	}

	// Собираем итоговый COFF-объект (Machine = 0x8664 AMD64)
	var out bytes.Buffer
	rawDataPtr := uint32(20 + 40)
	relocPtr := rawDataPtr + uint32(len(rsrc))
	symPtr := relocPtr + uint32(len(relocs)*10)

	// COFF File Header (20 bytes)
	_ = binary.Write(&out, binary.LittleEndian, uint16(0x8664)) // IMAGE_FILE_MACHINE_AMD64
	_ = binary.Write(&out, binary.LittleEndian, uint16(1))      // NumberOfSections
	_ = binary.Write(&out, binary.LittleEndian, uint32(0))      // TimeDateStamp
	_ = binary.Write(&out, binary.LittleEndian, symPtr)         // PointerToSymbolTable
	_ = binary.Write(&out, binary.LittleEndian, uint32(1))      // NumberOfSymbols
	_ = binary.Write(&out, binary.LittleEndian, uint16(0))      // SizeOfOptionalHeader
	_ = binary.Write(&out, binary.LittleEndian, uint16(0))      // Characteristics

	// Section Header .rsrc (40 bytes)
	var secName [8]byte
	copy(secName[:], ".rsrc")
	out.Write(secName[:])
	_ = binary.Write(&out, binary.LittleEndian, uint32(0))           // VirtualSize
	_ = binary.Write(&out, binary.LittleEndian, uint32(0))           // VirtualAddress
	_ = binary.Write(&out, binary.LittleEndian, uint32(len(rsrc)))   // SizeOfRawData
	_ = binary.Write(&out, binary.LittleEndian, rawDataPtr)          // PointerToRawData
	_ = binary.Write(&out, binary.LittleEndian, relocPtr)            // PointerToRelocations
	_ = binary.Write(&out, binary.LittleEndian, uint32(0))           // PointerToLinenumbers
	_ = binary.Write(&out, binary.LittleEndian, uint16(len(relocs))) // NumberOfRelocations
	_ = binary.Write(&out, binary.LittleEndian, uint16(0))           // NumberOfLinenumbers
	_ = binary.Write(&out, binary.LittleEndian, uint32(0x40000040))  // CNT_INITIALIZED_DATA | MEM_READ

	// Section Raw Data
	out.Write(rsrc)

	// Relocations (10 bytes each)
	for _, r := range relocs {
		_ = binary.Write(&out, binary.LittleEndian, r.virtAddr)
		_ = binary.Write(&out, binary.LittleEndian, r.symIdx)
		_ = binary.Write(&out, binary.LittleEndian, r.relType)
	}

	// Symbol Table (1 symbol = 18 bytes): ".rsrc", Section 1, StorageClass STATIC (3)
	out.Write(secName[:])
	_ = binary.Write(&out, binary.LittleEndian, uint32(0)) // Value
	_ = binary.Write(&out, binary.LittleEndian, int16(1))  // SectionNumber
	_ = binary.Write(&out, binary.LittleEndian, uint16(0)) // Type
	out.WriteByte(3)                                       // IMAGE_SYM_CLASS_STATIC
	out.WriteByte(0)                                       // NumberOfAuxSymbols

	// Empty COFF String Table (4 bytes = length 4)
	_ = binary.Write(&out, binary.LittleEndian, uint32(4))
	return out.Bytes()
}

func align8(v uint32) uint32 {
	return (v + 7) &^ 7
}
