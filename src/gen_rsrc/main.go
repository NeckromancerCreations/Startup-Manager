// gen_rsrc writes rsrc_windows_amd64.syso, a COFF object holding the application
// manifest (visual styles, DPI awareness). Run: go run ./gen_rsrc ; then rebuild.
package main

import (
	"bytes"
	"encoding/binary"
	"os"
)

const manifest = `<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<assembly xmlns="urn:schemas-microsoft-com:asm.v1" manifestVersion="1.0">
<assemblyIdentity type="win32" name="StartupManager" version="1.0.0.0" processorArchitecture="*"/>
<description>Startup Manager</description>
<dependency><dependentAssembly><assemblyIdentity type="win32" name="Microsoft.Windows.Common-Controls" version="6.0.0.0" processorArchitecture="*" publicKeyToken="6595b64144ccf1df" language="*"/></dependentAssembly></dependency>
<trustInfo xmlns="urn:schemas-microsoft-com:asm.v3"><security><requestedPrivileges><requestedExecutionLevel level="asInvoker" uiAccess="false"/></requestedPrivileges></security></trustInfo>
<compatibility xmlns="urn:schemas-microsoft-com:compatibility.v1"><application><supportedOS Id="{8e0f7a12-bfb3-4fe8-b9a5-48fd50a15a9a}"/><supportedOS Id="{1f676c76-80e1-4239-95bb-83d0f6d0da78}"/></application></compatibility>
<application xmlns="urn:schemas-microsoft-com:asm.v3"><windowsSettings><dpiAware xmlns="http://schemas.microsoft.com/SMI/2005/WindowsSettings">true</dpiAware></windowsSettings></application>
</assembly>
`

func main() {
	le := binary.LittleEndian
	m := []byte(manifest)
	pad := (8 - len(m)%8) % 8
	data := append(m, make([]byte, pad)...)

	var sec bytes.Buffer
	w := func(v ...interface{}) {
		for _, x := range v {
			binary.Write(&sec, le, x)
		}
	}
	// root directory: one ID entry, RT_MANIFEST (24)
	w(uint32(0), uint32(0), uint16(0), uint16(0), uint16(0), uint16(1))
	w(uint32(24), uint32(0x80000000|24))
	// second level: resource id 1
	w(uint32(0), uint32(0), uint16(0), uint16(0), uint16(0), uint16(1))
	w(uint32(1), uint32(0x80000000|48))
	// third level: language 0x0409
	w(uint32(0), uint32(0), uint16(0), uint16(0), uint16(0), uint16(1))
	w(uint32(0x0409), uint32(72))
	// data entry at offset 72: RVA (fixed up by relocation), size, codepage, reserved
	w(uint32(88), uint32(len(m)), uint32(0), uint32(0))
	sec.Write(data)

	secBytes := sec.Bytes()
	var out bytes.Buffer
	o := func(v ...interface{}) {
		for _, x := range v {
			binary.Write(&out, le, x)
		}
	}
	symOff := uint32(20 + 40 + len(secBytes) + 10)
	// COFF file header
	o(uint16(0x8664), uint16(1), uint32(0), symOff, uint32(1), uint16(0), uint16(0))
	// section header
	name := [8]byte{'.', 'r', 's', 'r', 'c'}
	o(name, uint32(0), uint32(0), uint32(len(secBytes)), uint32(60), uint32(60+len(secBytes)), uint32(0), uint16(1), uint16(0), uint32(0xC0000040))
	out.Write(secBytes)
	// relocation: IMAGE_REL_AMD64_ADDR32NB at offset 72, symbol 0
	o(uint32(72), uint32(0), uint16(3))
	// symbol table: .rsrc section symbol
	o(name, uint32(0), uint16(1), uint16(0), uint8(3), uint8(0))
	// string table (empty)
	o(uint32(4))
	if err := os.WriteFile("rsrc_windows_amd64.syso", out.Bytes(), 0644); err != nil {
		panic(err)
	}
}
