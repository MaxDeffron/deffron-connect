# Deffron Connect

**Desktop VPN client for Windows and macOS** · v1.2.0 · [MaxDeffron](https://github.com/MaxDeffron)

Import a subscription or server link, choose a server, and decide which applications and destinations use the tunnel. Deffron Connect generates the routing configuration locally and runs it with [sing-box](https://github.com/SagerNet/sing-box). Bring your own servers or subscription.

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="windows/docs/dashboard-dark.png">
  <img src="windows/docs/dashboard-light.png" width="1040" alt="Deffron Connect dashboard showing a demo server group, latency measurements and tunnel controls">
</picture>

<details>
  <summary>Preview the macOS client</summary>
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="macos/docs/dashboard-dark.png">
    <img src="macos/docs/dashboard-light.png" width="1040" alt="Deffron Connect for macOS with application routing controls and daemon status">
  </picture>
</details>

Both previews use synthetic profiles. View the [Windows](windows/docs/) and [macOS](macos/docs/) screenshots in either theme.

## How it works

- **Desktop UI** — React and TypeScript run in a Wails v2 webview. Both clients support English and Russian, dark and light themes, and a connection dashboard.
- **Routing** — Go translates app selections, domain rules and network prefixes into sing-box configuration. The client supports TUN and local proxy modes. A direct rule sends matching traffic outside the VPN.
- **Platform integration** — The [Windows client](windows/) includes a background service, tray controls and optional DPI rules. The [macOS client](macos/) uses a launch daemon.
- **Offline testing** — The [emulator](emulator/) checks routing decisions against synthetic traffic. Playwright tests both frontends with mocked backend responses.

## Try the UI without a VPN

Use Node.js 22 or later with npm. From the repository root, run the following in a shell. Use `macos/frontend` for the macOS interface.

```sh
cd windows/frontend
npm ci
npx playwright install chromium
npm run test:ui -- --screenshots
```

The test builds the UI, checks both languages at three window sizes and saves screenshots under `.artifacts/visual/`. It does not install a service or change network settings.

## Build the desktop client

Use Go 1.26 or later and the Node.js setup above. The build scripts compile the UI and Go components. External runtime binaries, drivers, profiles and server lists are excluded from this repository.

### Windows x64

Install WebView2 and place the Windows x64 [sing-box 1.14.10](https://github.com/SagerNet/sing-box/releases/tag/v1.14.10) executable in `windows/bin/sing-box.exe`. Place the matching `wintun.dll` in `windows/bin/` for TUN support. Run from the repository root in PowerShell.

```powershell
cd windows
.\build.ps1
```

The first build writes `dist\DeffronConnect\DeffronConnect.exe` and its `bin` directory. Rebuilds use a new directory to preserve existing installations. The client also builds without the external core, but connecting requires it.

Optional DPI support expects a compatible local Zapret kit under `windows/bin/zapret/` with `bin/winws.exe`, its dependencies, `lists/` and `strategies/*.bat`. The build copies that directory if present. Use a clean kit without personal lists.

### macOS

Install the Xcode command line tools and put the matching Darwin sing-box executable in `macos/bin/sing-box`. Run on a Mac from the repository root.

```sh
cd macos
./build-mac.sh
```

The script targets the host architecture by default and creates `dist/Deffron Connect.app` with local ad-hoc signing. A native Mac is required to build and test the complete app.

## Check routing offline

The Go tests in `emulator/` run with `go test ./...`. For the full Windows regression suite, prepare the core and optional kit above, including the `general (ALT13)` preset. Run from the repository root.

```powershell
cd windows
go run ./cmd/dryrun-export --matrix --out .\dist\matrix
cd ..\emulator
go run . --myvpn ..\windows --matrix ..\windows\dist\matrix --strict --json
```

The exporter generates four synthetic configurations. The emulator validates them with the local core and checks 57 routing expectations without opening a tunnel. These checks cover configuration behavior. Live connectivity, DNS behavior and egress IP still depend on the host network and the selected server.

## Keep profiles private

Windows stores profiles in `data/` beside the app. The macOS bundle uses `~/Library/Application Support/MyVPN/data/`. Treat those directories, subscription links, generated configurations and raw logs as private. Use synthetic examples in issues and screenshots.
