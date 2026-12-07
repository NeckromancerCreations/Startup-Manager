Startup Manager

One exe, no install. Lists everything that starts with Windows and lets you switch it
on or off with a checkbox.

Scans: Run keys (HKCU, HKLM, 32 bit HKLM), Startup folders (user and all users),
scheduled tasks with a logon or boot trigger, and auto start services.

Features: click any column header to sort, search box filters the list, select several
rows (Ctrl or Shift) and use Enable selected or Disable selected, right click for Copy
command, Copy name, Open file location and Open in Registry Editor, tray icon (minimize
sends it to the tray, left click the icon to restore).

Run keys and Startup folder items use the StartupApproved flag Task Manager uses, so
nothing is deleted and every change is reversible. Tasks use schtasks. Services have
their Start value set to Disabled or Automatic, applied at next boot. HKLM items, tasks
and services need administrator rights: use the Run as admin button.
Microsoft and Windows entries are hidden by default.

Command line: StartupManager.exe --dump out.txt writes the full list to a text file.

Build from source (Go 1.24 or newer), from the src folder:
  winget install GoLang.Go
  set GOOS=windows
  go build -ldflags "-H=windowsgui -s -w" -o ..\StartupManager.exe .
Uses github.com/lxn/walk (BSD license) for the window.
