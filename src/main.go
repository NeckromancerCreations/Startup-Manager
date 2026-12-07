//go:build windows

package main

import (
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"syscall"

	"github.com/lxn/walk"
	. "github.com/lxn/walk/declarative"
	"github.com/lxn/win"
)

// ------------------------------------------------------------------- model

type model struct {
	walk.TableModelBase
	walk.SorterBase

	all    []*Item
	rows   []*Item
	filter string
	hideMS bool
}

var columnTitles = []string{"Name", "Status", "Type", "Command", "Location"}

func (m *model) RowCount() int { return len(m.rows) }

func (m *model) text(it *Item, col int) string {
	switch col {
	case 0:
		return it.Name
	case 1:
		return statusText(it.Enabled)
	case 2:
		return it.Kind
	case 3:
		return it.Command
	case 4:
		return it.Loc
	}
	return ""
}

func (m *model) Value(row, col int) interface{} {
	if row < 0 || row >= len(m.rows) {
		return ""
	}
	return m.text(m.rows[row], col)
}

func (m *model) Checked(row int) bool {
	if row < 0 || row >= len(m.rows) {
		return false
	}
	return m.rows[row].Enabled
}

func (m *model) SetChecked(row int, checked bool) error {
	if row < 0 || row >= len(m.rows) {
		return nil
	}
	it := m.rows[row]
	if err := setItem(it, checked); err != nil {
		return err
	}
	m.PublishRowChanged(row)
	updateStatus()
	return nil
}

func (m *model) StyleCell(style *walk.CellStyle) {
	row := style.Row()
	if row >= 0 && row < len(m.rows) && !m.rows[row].Enabled {
		style.TextColor = walk.RGB(135, 135, 135)
	}
}

func (m *model) Sort(col int, order walk.SortOrder) error {
	m.SorterBase.Sort(col, order)
	m.refilter()
	return nil
}

func (m *model) refilter() {
	m.rows = m.rows[:0]
	for _, it := range m.all {
		if m.hideMS && it.Microsoft {
			continue
		}
		if m.filter != "" {
			hay := strings.ToLower(it.Name + "\n" + it.Command + "\n" + it.Loc + "\n" + it.Kind + "\n" + statusText(it.Enabled))
			if !strings.Contains(hay, m.filter) {
				continue
			}
		}
		m.rows = append(m.rows, it)
	}
	if col := m.SorterBase.SortedColumn(); col >= 0 {
		desc := m.SorterBase.SortOrder() == walk.SortDescending
		sort.SliceStable(m.rows, func(i, j int) bool {
			a := strings.ToLower(m.text(m.rows[i], col))
			b := strings.ToLower(m.text(m.rows[j], col))
			if desc {
				return a > b
			}
			return a < b
		})
	}
	m.PublishRowsReset()
}

// ------------------------------------------------------------------ actions

var (
	mw        *walk.MainWindow
	tv        *walk.TableView
	searchLE  *walk.LineEdit
	hideCB    *walk.CheckBox
	statusLbl *walk.Label
	mdl       *model
	elevated  bool
	scanning  bool
	ready     bool
)

func explain(err error) string {
	msg := err.Error()
	if errno, ok := err.(syscall.Errno); ok && errno == 5 || strings.Contains(strings.ToLower(msg), "access") {
		msg += "\n\nThis item needs administrator rights. Click \"Run as admin\" and try again."
	}
	return msg
}

func setItem(it *Item, on bool) error {
	if err := it.setEnabled(on); err != nil {
		verb := "disable"
		if on {
			verb = "enable"
		}
		walk.MsgBox(mw, "Startup Manager", fmt.Sprintf("Could not %s \"%s\".\n\n%s", verb, it.Name, explain(err)), walk.MsgBoxIconError)
		return err
	}
	it.Enabled = on
	return nil
}

func updateStatus() {
	if !ready {
		return
	}
	dis, all := 0, 0
	for _, it := range mdl.all {
		all++
		if !it.Enabled {
			dis++
		}
	}
	who := "standard user (HKLM, tasks and services need admin)"
	if elevated {
		who = "administrator"
	}
	statusLbl.SetText(fmt.Sprintf("%d shown of %d, %d disabled   |   running as %s   |   service changes apply after reboot",
		len(mdl.rows), all, dis, who))
}

func applyFilter() {
	if !ready {
		return
	}
	mdl.filter = strings.ToLower(strings.TrimSpace(searchLE.Text()))
	mdl.hideMS = hideCB.Checked()
	mdl.refilter()
	updateStatus()
}

func startScan() {
	if scanning || !ready {
		return
	}
	scanning = true
	statusLbl.SetText("Scanning...")
	go func() {
		res := scanAll()
		ptrs := make([]*Item, len(res))
		for i := range res {
			ptrs[i] = &res[i]
		}
		mw.Synchronize(func() {
			scanning = false
			mdl.all = ptrs
			mdl.filter = strings.ToLower(strings.TrimSpace(searchLE.Text()))
			mdl.hideMS = hideCB.Checked()
			mdl.refilter()
			updateStatus()
		})
	}()
}

func selectedItems() []*Item {
	var out []*Item
	for _, i := range tv.SelectedIndexes() {
		if i >= 0 && i < len(mdl.rows) {
			out = append(out, mdl.rows[i])
		}
	}
	return out
}

func applySelected(on bool) {
	sel := selectedItems()
	if len(sel) == 0 {
		walk.MsgBox(mw, "Startup Manager", "Select one or more items first.", walk.MsgBoxIconInformation)
		return
	}
	for _, it := range sel {
		if it.Enabled == on {
			continue
		}
		if err := setItem(it, on); err != nil {
			break // setItem already told the user
		}
	}
	mdl.PublishRowsReset()
	updateStatus()
}

func openLocation() {
	sel := selectedItems()
	if len(sel) == 0 {
		return
	}
	p := sel[0].path
	if p == "" {
		walk.MsgBox(mw, "Startup Manager", "No file path known for this item.", walk.MsgBoxIconInformation)
		return
	}
	c := hiddenCmd("explorer.exe")
	if _, err := os.Stat(p); err == nil {
		c.SysProcAttr = &syscall.SysProcAttr{CmdLine: `explorer.exe /select,"` + p + `"`}
	} else {
		c.SysProcAttr = &syscall.SysProcAttr{CmdLine: `explorer.exe "` + filepath.Dir(p) + `"`}
	}
	c.Start()
}

func copyField(get func(*Item) string) {
	sel := selectedItems()
	if len(sel) == 0 {
		return
	}
	var parts []string
	for _, it := range sel {
		parts = append(parts, get(it))
	}
	walk.Clipboard().SetText(strings.Join(parts, "\r\n"))
}

func openRegedit() {
	sel := selectedItems()
	if len(sel) == 0 {
		return
	}
	if sel[0].regPath == "" {
		walk.MsgBox(mw, "Startup Manager", "This item is not stored in the registry (it is a Startup folder item or a scheduled task).", walk.MsgBoxIconInformation)
		return
	}
	openInRegedit(sel[0].regPath)
}

func showWindow() {
	mw.Show()
	win.ShowWindow(mw.Handle(), win.SW_RESTORE)
	mw.Activate()
}

func dump(path string) {
	all := scanAll()
	var sb strings.Builder
	for _, it := range all {
		ms := ""
		if it.Microsoft {
			ms = " [MS]"
		}
		fmt.Fprintf(&sb, "%s\t%s%s\t%s\t%s\t%s\n", it.Kind, statusText(it.Enabled), ms, it.Name, it.Command, it.Loc)
	}
	os.WriteFile(path, []byte(sb.String()), 0644)
}

// --------------------------------------------------------------------- main

func main() {
	if len(os.Args) >= 3 && os.Args[1] == "--dump" {
		dump(os.Args[2])
		return
	}
	elevated = isElevated()
	mdl = &model{hideMS: true}
	mdl.SorterBase.Sort(-1, walk.SortAscending)

	title := "Startup Manager"
	if elevated {
		title += " (Administrator)"
	}

	var cols []TableViewColumn
	widths := []int{230, 75, 105, 430, 260}
	for i, t := range columnTitles {
		cols = append(cols, TableViewColumn{Title: t, Width: widths[i]})
	}

	err := MainWindow{
		AssignTo: &mw,
		Title:    title,
		MinSize:  Size{Width: 760, Height: 420},
		Size:     Size{Width: 1180, Height: 660},
		Layout:   VBox{},
		Children: []Widget{
			Composite{
				Layout: HBox{MarginsZero: true},
				Children: []Widget{
					PushButton{Text: "Refresh", OnClicked: startScan},
					PushButton{Text: "Enable selected", OnClicked: func() { applySelected(true) }},
					PushButton{Text: "Disable selected", OnClicked: func() { applySelected(false) }},
					PushButton{Text: "Open location", OnClicked: openLocation},
					HSpacer{Size: 8},
					Label{Text: "Search:"},
					LineEdit{AssignTo: &searchLE, MinSize: Size{Width: 200}, CueBanner: "name, command, location", OnTextChanged: applyFilter},
					CheckBox{AssignTo: &hideCB, Text: "Hide Microsoft and Windows entries", Checked: true, OnCheckedChanged: applyFilter},
					HSpacer{},
					PushButton{Text: "Run as admin", Enabled: !elevated, OnClicked: relaunchAdmin},
				},
			},
			TableView{
				AssignTo:         &tv,
				AlternatingRowBG: true,
				CheckBoxes:       true,
				ColumnsOrderable: true,
				MultiSelection:   true,
				Columns:          cols,
				Model:            mdl,
				ContextMenuItems: []MenuItem{
					Action{Text: "Enable", OnTriggered: func() { applySelected(true) }},
					Action{Text: "Disable", OnTriggered: func() { applySelected(false) }},
					Separator{},
					Action{Text: "Copy command", OnTriggered: func() { copyField(func(i *Item) string { return i.Command }) }},
					Action{Text: "Copy name", OnTriggered: func() { copyField(func(i *Item) string { return i.Name }) }},
					Action{Text: "Open file location", OnTriggered: openLocation},
					Action{Text: "Open in Registry Editor", OnTriggered: openRegedit},
				},
			},
			Label{AssignTo: &statusLbl, Text: "Scanning..."},
		},
	}.Create()
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}

	icon := walk.IconApplication()
	mw.SetIcon(icon)

	// tray icon: left click restores the window, minimizing sends it to the tray
	ni, err := walk.NewNotifyIcon(mw)
	if err == nil {
		defer ni.Dispose()
		ni.SetIcon(icon)
		ni.SetToolTip("Startup Manager")
		ni.MouseDown().Attach(func(x, y int, button walk.MouseButton) {
			if button == walk.LeftButton {
				showWindow()
			}
		})
		show := walk.NewAction()
		show.SetText("Show Startup Manager")
		show.Triggered().Attach(showWindow)
		ni.ContextMenu().Actions().Add(show)
		refresh := walk.NewAction()
		refresh.SetText("Refresh")
		refresh.Triggered().Attach(func() { showWindow(); startScan() })
		ni.ContextMenu().Actions().Add(refresh)
		quit := walk.NewAction()
		quit.SetText("Exit")
		quit.Triggered().Attach(func() { walk.App().Exit(0) })
		ni.ContextMenu().Actions().Add(quit)
		ni.SetVisible(true)

		mw.SizeChanged().Attach(func() {
			if win.IsIconic(mw.Handle()) {
				mw.Hide()
			}
		})
	}

	ready = true
	startScan()
	mw.Run()
}
