# Nathan

A health dashboard for a Windows PC. It shows what the machine is doing right now, lists problems worth fixing in plain English, and never changes anything on the PC.

## Run it

1. Download `Nathan.exe` from the latest [release](../../releases/latest).
2. Double-click it and approve the administrator prompt (needed to read drive health, crash logs and security settings).
3. The dashboard opens in your browser at `http://127.0.0.1:47800/`. Close the black Nathan window to stop it.

Windows SmartScreen will warn the first time because the file is not code-signed. Choose **More info**, then **Run anyway**.

## What it checks

- **Live**: processor, memory, graphics card, disk and network, with the programs using the most.
- **Problems**: a ranked list with the evidence and how to fix each one.
- **Crashes**: blue screens, unexpected restarts, program crashes and freezes from the last 30 days.
- **Drive health**: each drive's self-reported health, temperature and wear, plus free space.
- **Security**: antivirus, firewall, Secure Boot, User Account Control, definition age.
- **Startup**: everything that starts with Windows.
- **Updates**: apps with newer versions, via `winget`.

## Safety

- The dashboard is served on `127.0.0.1` only, so nothing else on the network can reach it.
- Scans are read-only. Nathan has no code that deletes, installs, or changes settings.
- The only thing it writes is its own list of dismissed problems, in `%LOCALAPPDATA%\Nathan`.

## Build

Every push to `main` builds `Nathan.exe` on GitHub Actions, starts it on the build machine to check each page's data loads, and publishes a release.

To build locally: `dotnet publish -c Release -o out` (needs the .NET 8 SDK on Windows).
