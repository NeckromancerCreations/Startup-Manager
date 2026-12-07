//go:build windows

// Startup Manager scanning and enable/disable logic.
//
// Sources: registry Run keys (HKCU, HKLM, HKLM Wow6432Node), Startup folders,
// scheduled tasks with a logon or boot trigger, and auto start services.
// Run keys and Startup folder items are toggled with the StartupApproved
// mechanism Task Manager uses, so nothing is deleted and it is fully reversible.
package main

import (
	"encoding/binary"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"syscall"
	"time"
	"unsafe"
)

// ---------------------------------------------------------------- win32 glue

var (
	kernel32 = syscall.NewLazyDLL("kernel32.dll")
	advapi32 = syscall.NewLazyDLL("advapi32.dll")
	shell32  = syscall.NewLazyDLL("shell32.dll")

	procExpandEnvW      = kernel32.NewProc("ExpandEnvironmentStringsW")
	procRegEnumValueW   = advapi32.NewProc("RegEnumValueW")
	procRegSetValueExW  = advapi32.NewProc("RegSetValueExW")
	procRegCreateKeyExW = advapi32.NewProc("RegCreateKeyExW")
	procShellExecuteW   = shell32.NewProc("ShellExecuteW")
)

func u16(s string) *uint16 {
	p, _ := syscall.UTF16PtrFromString(s)
	return p
}

const (
	keyQueryValue = 0x0001
	keySetValue   = 0x0002
	keyRead       = 0x20019
	keyWrite      = 0x20006
)

// ----------------------------------------------------------------- registry

const (
	hkcu = uintptr(0x80000001)
	hklm = uintptr(0x80000002)
)

type regValue struct {
	Name string
	Type uint32
	Data []byte
}

func regOpen(root uintptr, sub string, access uint32) (syscall.Handle, error) {
	var h syscall.Handle
	if err := syscall.RegOpenKeyEx(syscall.Handle(root), u16(sub), 0, access, &h); err != nil {
		return 0, err
	}
	return h, nil
}

func regEnumValues(h syscall.Handle) []regValue {
	var out []regValue
	nameBuf := make([]uint16, 16384)
	dataBuf := make([]byte, 8192)
	for i := uint32(0); ; i++ {
		for {
			nameLen := uint32(len(nameBuf))
			dataLen := uint32(len(dataBuf))
			var typ uint32
			r, _, _ := procRegEnumValueW.Call(uintptr(h), uintptr(i),
				uintptr(unsafe.Pointer(&nameBuf[0])), uintptr(unsafe.Pointer(&nameLen)), 0,
				uintptr(unsafe.Pointer(&typ)),
				uintptr(unsafe.Pointer(&dataBuf[0])), uintptr(unsafe.Pointer(&dataLen)))
			if r == 234 { // ERROR_MORE_DATA
				dataBuf = make([]byte, int(dataLen)+2)
				continue
			}
			if r != 0 {
				return out
			}
			out = append(out, regValue{
				Name: syscall.UTF16ToString(nameBuf[:nameLen]),
				Type: typ,
				Data: append([]byte(nil), dataBuf[:dataLen]...),
			})
			break
		}
	}
}

func regQuery(h syscall.Handle, name string) ([]byte, uint32, bool) {
	var typ, n uint32
	if syscall.RegQueryValueEx(h, u16(name), nil, &typ, nil, &n) != nil {
		return nil, 0, false
	}
	if n == 0 {
		return nil, typ, true
	}
	buf := make([]byte, n+2)
	n2 := n
	if syscall.RegQueryValueEx(h, u16(name), nil, &typ, &buf[0], &n2) != nil {
		return nil, 0, false
	}
	return buf[:n2], typ, true
}

func regSetValue(h syscall.Handle, name string, typ uint32, data []byte) error {
	var p *byte
	if len(data) > 0 {
		p = &data[0]
	}
	r, _, _ := procRegSetValueExW.Call(uintptr(h), uintptr(unsafe.Pointer(u16(name))), 0,
		uintptr(typ), uintptr(unsafe.Pointer(p)), uintptr(len(data)))
	if r != 0 {
		return syscall.Errno(r)
	}
	return nil
}

func decodeString(b []byte) string {
	n := len(b) / 2
	u := make([]uint16, n)
	for i := 0; i < n; i++ {
		u[i] = uint16(b[2*i]) | uint16(b[2*i+1])<<8
	}
	return syscall.UTF16ToString(u)
}

func dword(b []byte) uint32 {
	if len(b) < 4 {
		return 0
	}
	return binary.LittleEndian.Uint32(b)
}

func expandEnv(s string) string {
	if !strings.Contains(s, "%") {
		return s
	}
	src := u16(s)
	n, _, _ := procExpandEnvW.Call(uintptr(unsafe.Pointer(src)), 0, 0)
	if n == 0 {
		return s
	}
	buf := make([]uint16, n)
	procExpandEnvW.Call(uintptr(unsafe.Pointer(src)), uintptr(unsafe.Pointer(&buf[0])), n)
	return syscall.UTF16ToString(buf)
}

// StartupApproved: the per item enabled flag Task Manager and Settings use.
const approvedBase = `Software\Microsoft\Windows\CurrentVersion\Explorer\StartupApproved\`

func readApproved(root uintptr, kind, name string) (found, enabled bool) {
	h, err := regOpen(root, approvedBase+kind, keyQueryValue)
	if err != nil {
		return
	}
	defer syscall.RegCloseKey(h)
	b, _, ok := regQuery(h, name)
	if !ok || len(b) == 0 {
		return
	}
	return true, b[0]&1 == 0
}

func approvedState(machine bool, kind, name string) bool {
	if f, e := readApproved(hkcu, kind, name); f {
		return e
	}
	if machine {
		if f, e := readApproved(hklm, kind, name); f {
			return e
		}
	}
	return true
}

func writeApproved(root uintptr, kind, name string, enabled bool) error {
	var h syscall.Handle
	var disp uint32
	r, _, _ := procRegCreateKeyExW.Call(root, uintptr(unsafe.Pointer(u16(approvedBase+kind))), 0, 0, 0,
		keyWrite, 0, uintptr(unsafe.Pointer(&h)), uintptr(unsafe.Pointer(&disp)))
	if r != 0 {
		return syscall.Errno(r)
	}
	defer syscall.RegCloseKey(h)
	data := make([]byte, 12)
	if enabled {
		data[0] = 2
	} else {
		data[0] = 3
		ft := uint64(time.Now().UnixNano()/100) + 116444736000000000
		binary.LittleEndian.PutUint64(data[4:], ft)
	}
	return regSetValue(h, name, 3, data)
}

// -------------------------------------------------------------------- model

type Item struct {
	Name      string
	Kind      string // Registry, Startup folder, Task, Service
	Command   string
	Loc       string
	Enabled   bool
	Microsoft bool

	machine  bool
	approved string // StartupApproved subkey: Run, Run32, StartupFolder
	valName  string // value name in Run key / file name in folder
	path     string // file or exe path used for "Open location"
	task     string // scheduled task URI
	svc      string // service key name
	regPath  string // full registry path for Open in Registry Editor
}

func windowsPath(cmd string) bool {
	l := strings.ToLower(strings.TrimLeft(strings.TrimSpace(cmd), `"`))
	l = strings.ReplaceAll(l, "/", `\`)
	wd := strings.ToLower(os.Getenv("SystemRoot"))
	if wd != "" && strings.HasPrefix(l, wd+`\`) {
		return true
	}
	return strings.HasPrefix(l, `\systemroot\`) || strings.HasPrefix(l, `system32\`) ||
		strings.HasPrefix(l, `%systemroot%`) || strings.Contains(l, `\windows\system32\`)
}

// exePath pulls the executable path out of a command line.
func exePath(cmd string) string {
	c := strings.TrimSpace(cmd)
	if c == "" {
		return ""
	}
	if c[0] == '"' {
		if j := strings.Index(c[1:], `"`); j >= 0 {
			return c[1 : 1+j]
		}
		return strings.Trim(c, `"`)
	}
	l := strings.ToLower(c)
	for _, ext := range []string{".exe", ".bat", ".cmd", ".lnk", ".com", ".vbs", ".js", ".ps1"} {
		if j := strings.Index(l, ext); j >= 0 {
			return c[:j+len(ext)]
		}
	}
	if f := strings.Fields(c); len(f) > 0 {
		return f[0]
	}
	return c
}

type runKeyDef struct {
	root     uintptr
	sub      string
	approved string
	machine  bool
	label    string
	regPath  string
}

var runKeys = []runKeyDef{
	{hkcu, `Software\Microsoft\Windows\CurrentVersion\Run`, "Run", false, `HKCU\...\Run`, `HKEY_CURRENT_USER\Software\Microsoft\Windows\CurrentVersion\Run`},
	{hklm, `SOFTWARE\Microsoft\Windows\CurrentVersion\Run`, "Run", true, `HKLM\...\Run`, `HKEY_LOCAL_MACHINE\SOFTWARE\Microsoft\Windows\CurrentVersion\Run`},
	{hklm, `SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Run`, "Run32", true, `HKLM\...\Wow6432Node\Run`, `HKEY_LOCAL_MACHINE\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Run`},
}

func scanRegistry() []Item {
	var items []Item
	for _, rk := range runKeys {
		h, err := regOpen(rk.root, rk.sub, keyRead)
		if err != nil {
			continue
		}
		for _, v := range regEnumValues(h) {
			if v.Type != 1 && v.Type != 2 {
				continue
			}
			cmd := expandEnv(decodeString(v.Data))
			name := v.Name
			if name == "" {
				name = "(Default)"
			}
			items = append(items, Item{
				Name: name, Kind: "Registry", Command: cmd, Loc: rk.label,
				Enabled: approvedState(rk.machine, rk.approved, v.Name), Microsoft: windowsPath(cmd),
				machine: rk.machine, approved: rk.approved, valName: v.Name, path: exePath(cmd), regPath: rk.regPath,
			})
		}
		syscall.RegCloseKey(h)
	}
	return items
}

func scanFolders() []Item {
	var items []Item
	defs := []struct {
		dir     string
		machine bool
		label   string
	}{
		{filepath.Join(os.Getenv("APPDATA"), `Microsoft\Windows\Start Menu\Programs\Startup`), false, "Startup folder (user)"},
		{filepath.Join(os.Getenv("ProgramData"), `Microsoft\Windows\Start Menu\Programs\StartUp`), true, "Startup folder (all users)"},
	}
	for _, d := range defs {
		ents, err := os.ReadDir(d.dir)
		if err != nil {
			continue
		}
		for _, e := range ents {
			n := e.Name()
			if e.IsDir() || strings.EqualFold(n, "desktop.ini") {
				continue
			}
			full := filepath.Join(d.dir, n)
			items = append(items, Item{
				Name: strings.TrimSuffix(n, filepath.Ext(n)), Kind: "Startup folder", Command: full, Loc: d.label,
				Enabled: approvedState(d.machine, "StartupFolder", n),
				machine: d.machine, approved: "StartupFolder", valName: n, path: full,
			})
		}
	}
	return items
}

func hiddenCmd(name string, args ...string) *exec.Cmd {
	c := exec.Command(name, args...)
	c.SysProcAttr = &syscall.SysProcAttr{HideWindow: true, CreationFlags: 0x08000000}
	return c
}

func between(s, a, b string) string {
	i := strings.Index(s, a)
	if i < 0 {
		return ""
	}
	i += len(a)
	j := strings.Index(s[i:], b)
	if j < 0 {
		return ""
	}
	return s[i : i+j]
}

var xmlUnescape = strings.NewReplacer("&amp;", "&", "&lt;", "<", "&gt;", ">", "&quot;", `"`, "&apos;", "'")

func decodeConsole(out []byte) string {
	if len(out) > 2 && out[0] == 0xFF && out[1] == 0xFE { // UTF-16 LE with BOM
		out = out[2:]
	}
	if len(out) > 2 && out[1] == 0 { // UTF-16 without BOM
		return decodeString(out)
	}
	return string(out)
}

func scanTasks() []Item {
	out, err := hiddenCmd("schtasks", "/query", "/xml").Output()
	if err != nil && len(out) == 0 {
		return nil
	}
	s := decodeConsole(out)
	var items []Item
	for {
		i := strings.Index(s, "<Task ")
		if i < 0 {
			break
		}
		j := strings.Index(s[i:], "</Task>")
		if j < 0 {
			break
		}
		block := s[i : i+j]
		s = s[i+j+7:]

		uri := xmlUnescape.Replace(strings.TrimSpace(between(block, "<URI>", "</URI>")))
		if uri == "" {
			continue
		}
		if !strings.Contains(block, "<LogonTrigger") && !strings.Contains(block, "<BootTrigger") {
			continue
		}
		settings := between(block, "<Settings>", "</Settings>")
		enabled := !strings.Contains(settings, "<Enabled>false</Enabled>")
		cmd := xmlUnescape.Replace(strings.TrimSpace(between(block, "<Command>", "</Command>")))
		args := xmlUnescape.Replace(strings.TrimSpace(between(block, "<Arguments>", "</Arguments>")))
		if cmd == "" && strings.Contains(block, "<ComHandler>") {
			cmd = "(COM handler)"
		}
		cmd = expandEnv(cmd)
		full := cmd
		if args != "" {
			full += " " + args
		}
		name := uri
		if k := strings.LastIndex(uri, `\`); k >= 0 {
			name = uri[k+1:]
		}
		items = append(items, Item{
			Name: name, Kind: "Task", Command: full, Loc: uri, Enabled: enabled,
			Microsoft: strings.HasPrefix(uri, `\Microsoft\`), task: uri, path: exePath(cmd),
		})
	}
	return items
}

func scanServices() []Item {
	root, err := regOpen(hklm, `SYSTEM\CurrentControlSet\Services`, keyRead)
	if err != nil {
		return nil
	}
	defer syscall.RegCloseKey(root)
	var items []Item
	for i := uint32(0); ; i++ {
		buf := make([]uint16, 256)
		n := uint32(len(buf))
		if syscall.RegEnumKeyEx(root, i, &buf[0], &n, nil, nil, nil, nil) != nil {
			break
		}
		key := syscall.UTF16ToString(buf[:n])
		h, err := regOpen(hklm, `SYSTEM\CurrentControlSet\Services\`+key, keyQueryValue)
		if err != nil {
			continue
		}
		tb, _, okT := regQuery(h, "Type")
		sb, _, okS := regQuery(h, "Start")
		ib, _, okI := regQuery(h, "ImagePath")
		db, _, okD := regQuery(h, "DisplayName")
		syscall.RegCloseKey(h)
		if !okT || !okS || !okI {
			continue
		}
		typ, start := dword(tb), dword(sb)
		if typ&0x30 == 0 { // keep only user mode own/shared process services
			continue
		}
		if start != 2 && start != 4 {
			continue
		}
		img := expandEnv(decodeString(ib))
		ms := windowsPath(img)
		display := key
		if okD {
			if d := decodeString(db); d != "" && !strings.HasPrefix(d, "@") {
				display = d
			}
		}
		items = append(items, Item{
			Name: display, Kind: "Service", Command: img, Loc: "Service: " + key,
			Enabled: start == 2, Microsoft: ms, svc: key, path: exePath(img),
			regPath: `HKEY_LOCAL_MACHINE\SYSTEM\CurrentControlSet\Services\` + key,
		})
	}
	return items
}

func scanAll() []Item {
	var wg sync.WaitGroup
	var a, b, c, d []Item
	wg.Add(4)
	go func() { defer wg.Done(); a = scanRegistry() }()
	go func() { defer wg.Done(); b = scanFolders() }()
	go func() { defer wg.Done(); c = scanTasks() }()
	go func() { defer wg.Done(); d = scanServices() }()
	wg.Wait()
	all := append(append(append(a, b...), c...), d...)
	order := map[string]int{"Registry": 0, "Startup folder": 1, "Task": 2, "Service": 3}
	sort.SliceStable(all, func(i, j int) bool {
		if order[all[i].Kind] != order[all[j].Kind] {
			return order[all[i].Kind] < order[all[j].Kind]
		}
		return strings.ToLower(all[i].Name) < strings.ToLower(all[j].Name)
	})
	return all
}

// ------------------------------------------------------------ enable/disable

func (it *Item) setEnabled(on bool) error {
	switch it.Kind {
	case "Registry", "Startup folder":
		root := hkcu
		if it.machine {
			root = hklm
		}
		if err := writeApproved(root, it.approved, it.valName, on); err != nil {
			return err
		}
		if it.machine { // keep a per user override, if one exists, in step
			if f, _ := readApproved(hkcu, it.approved, it.valName); f {
				writeApproved(hkcu, it.approved, it.valName, on)
			}
		}
		return nil
	case "Task":
		flag := "/disable"
		if on {
			flag = "/enable"
		}
		out, err := hiddenCmd("schtasks", "/change", "/tn", it.task, flag).CombinedOutput()
		if err != nil {
			msg := strings.TrimSpace(decodeConsole(out))
			if msg == "" {
				msg = err.Error()
			}
			return fmt.Errorf("%s", msg)
		}
		return nil
	case "Service":
		h, err := regOpen(hklm, `SYSTEM\CurrentControlSet\Services\`+it.svc, keySetValue)
		if err != nil {
			return err
		}
		defer syscall.RegCloseKey(h)
		v := uint32(4)
		if on {
			v = 2
		}
		b := make([]byte, 4)
		binary.LittleEndian.PutUint32(b, v)
		return regSetValue(h, "Start", 4, b)
	}
	return fmt.Errorf("unknown item type")
}

func isElevated() bool {
	p, _ := syscall.GetCurrentProcess()
	var tok syscall.Token
	if syscall.OpenProcessToken(p, syscall.TOKEN_QUERY, &tok) != nil {
		return false
	}
	defer tok.Close()
	var elev, ret uint32
	if syscall.GetTokenInformation(tok, 20, (*byte)(unsafe.Pointer(&elev)), 4, &ret) != nil {
		return false
	}
	return elev != 0
}


func regWriteString(root uintptr, sub, name, value string) error {
	var h syscall.Handle
	var disp uint32
	r, _, _ := procRegCreateKeyExW.Call(root, uintptr(unsafe.Pointer(u16(sub))), 0, 0, 0,
		keyWrite, 0, uintptr(unsafe.Pointer(&h)), uintptr(unsafe.Pointer(&disp)))
	if r != 0 {
		return syscall.Errno(r)
	}
	defer syscall.RegCloseKey(h)
	u := syscall.StringToUTF16(value)
	b := make([]byte, len(u)*2)
	for i, c := range u {
		b[2*i] = byte(c)
		b[2*i+1] = byte(c >> 8)
	}
	return regSetValue(h, name, 1, b)
}

// openInRegedit points Registry Editor at a key and starts it (UAC prompt as usual).
func openInRegedit(fullPath string) {
	regWriteString(hkcu, `Software\Microsoft\Windows\CurrentVersion\Applets\Regedit`, "LastKey", `Computer\`+fullPath)
	hiddenCmd("cmd", "/c", "start", "", "regedit.exe").Start()
}

func relaunchAdmin() {
	exe, err := os.Executable()
	if err != nil {
		return
	}
	r, _, _ := procShellExecuteW.Call(0, uintptr(unsafe.Pointer(u16("runas"))), uintptr(unsafe.Pointer(u16(exe))), 0, 0, 1)
	if r > 32 {
		os.Exit(0)
	}
}

func statusText(on bool) string {
	if on {
		return "Enabled"
	}
	return "Disabled"
}
