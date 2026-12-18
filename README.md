# Nathan

A health dashboard for a Windows PC. It shows what the machine is doing right now, lists problems worth fixing in plain English, and never changes anything on the PC.

## Run it

1. Download `Nathan.exe` from the latest [release](../../releases/latest).
2. Double-click it and approve the administrator prompt (needed to read drive health, crash logs and security settings).
3. Nathan opens in its own window. Close the window to stop it.

Windows SmartScreen will warn the first time because the file is not code-signed. Choose **More info**, then **Run anyway**.

## What it checks

- **Live**: processor, memory, graphics card, disk and network, with the programs using the most.
- **Problems**: a ranked list with the evidence and how to fix each one.
- **Crashes**: blue screens, unexpected restarts, program crashes and freezes from the last 30 days.
- **Drive health**: each drive's self-reported health, temperature and wear, plus free space.
- **Backups**: whether your main folders are kept anywhere besides this PC, and which backup software is installed.
- **Network**: connections, link speed, and how quickly the router and internet answer.
- **Exposure**: Remote Desktop, old SMB1 sharing, the Guest account, shared folders and listening programs.
- **Security**: antivirus, firewall, Secure Boot, User Account Control, definition age.
- **Updates**: waiting Windows updates, and apps with newer versions via `winget`.
- **Drivers**: devices with a driver problem and the age of the main hardware drivers.
- **Cleanup**, **Startup**, **Repair tools** and a **Weekly report** of what changed.

## What it can fix

Each fix is a button that explains what it will do and asks before it starts:

- Clear temporary files more than a day old, or empty the Recycle Bin.
- Update one app or all apps through `winget`.
- Switch startup programs off and back on.
- Update Defender's definitions, run a quick scan, turn the firewall back on.
- Create a restore point, run System File Checker or DISM, clear the DNS cache.

It never installs drivers, Windows updates or BIOS updates, and never changes Secure Boot. For those it opens the right Windows screen.

## Safety

- The window shows a page served from inside the program on `127.0.0.1` only, so nothing else on the network can reach it.
- Scans are read-only.
- Fixes can only be asked for from Nathan's own window, never over the network or from a browser tab. Each is a fixed, named action: the page cannot send a command to run, and anything it names must match what the last scan found.
- Everything Nathan does is listed on the Repair tools page and logged in `%LOCALAPPDATA%\Nathan`.

## Viking mode

The switch at the bottom of the sidebar delivers the same facts the way Nathan would. Contains swearing.

## Build

Every push to `main` builds `Nathan.exe` on GitHub Actions, starts it on the build machine to check each page's data loads, and publishes a release.

To build locally: `dotnet publish -c Release -o out` (needs the .NET 8 SDK on Windows).
