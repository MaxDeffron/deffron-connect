# Deffron Connect

**Desktop VPN client** · Windows v1.3.3 · macOS v1.2.1 · [MaxDeffron](https://github.com/MaxDeffron)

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

## Windows download

Get the **Windows x64 ZIP** from [GitHub Releases](https://github.com/MaxDeffron/deffron-connect/releases/latest). It contains the desktop app, its matching Windows service and checksums. [Verify the archive](windows/docs/component-integrity.md#github-build-provenance) before extracting it. **Upgrading an existing copy?** Follow the [upgrade steps](#upgrading-on-windows) to keep your subscriptions.

For a fresh installation, extract the ZIP to a private directory. Install [WebView2 Runtime](https://developer.microsoft.com/en-us/microsoft-edge/webview2/) if needed. The following runtime components are separate downloads.

| Feature | Component to add beside `DeffronConnect.exe` |
| --- | --- |
| VPN connections | Extract `sing-box.exe` from [sing-box 1.14.10 for Windows AMD64](https://github.com/SagerNet/sing-box/releases/tag/v1.14.10) to `bin/sing-box.exe`. Use the standard build. |
| TUN and TUN + proxy | Copy `bin/amd64/wintun.dll` from [Wintun 0.14.1](https://www.wintun.net/) to `bin/wintun.dll`. |
| Optional DPI rules | Supply the matching local Zapret kit under `bin/zapret/`. [Check the expected files](windows/internal/integrity/runtime.sha256). |

Open **Diagnostics → App files** to check the installed files before connecting. The client works without the DPI kit. Keep endpoint protection enabled and investigate any warnings before proceeding.

## How it works

- **Desktop UI** — React and TypeScript run in a Wails v2 webview. Both clients support English and Russian, dark and light themes, and a connection dashboard.
- **Routing** — Go translates app selections, domain rules and network prefixes into sing-box configuration. The client supports TUN and local proxy modes. A direct rule sends matching traffic outside the VPN.
- **Platform integration** — The [Windows client](windows/) includes a background service, tray controls and optional DPI rules. The [macOS client](macos/) uses a launch daemon.
- **Offline testing** — The [emulator](emulator/) checks routing decisions against synthetic traffic. Playwright tests both frontends with mocked backend responses.

## Windows 1.3.3

### Using a work VPN

Keep using OpenVPN Connect for sign-in and approval. Turn on **Settings → OpenVPN compatibility** in Deffron Connect. Either client can connect first. Allow a few seconds for the adapter, routes and DNS settings to settle. If you updated an existing installation, [reinstall the matching Windows service](#upgrading-on-windows) first.

With Kill Switch active, the Windows service checks for one OpenVPN Connect TAP or OpenVPN DCO interface. It allows the private IPv4 networks routed through that interface and limits system DNS requests to verified corporate resolvers on those networks. Public networks, IPv6 routes and generic TAP or Wintun drivers are outside this exception. For multiple active OpenVPN interfaces, enter the intended adapter name in Settings.

The OpenVPN panel shows discovered networks and DNS servers separately from the rules installed by the service. The counters describe local configuration. They cannot confirm access to an internal site. No site probes are sent. The diagnostics report includes counts and status codes without work names or addresses.

If your VPN supplies no work domains, enter a hostname such as `portal.corp.example` without a URL scheme or path. Dedicated Windows DNS policies take priority over regional rules. When an app sends a work hostname to the local proxy, Deffron resolves it using the work DNS rules before opening the connection.

While compatibility is enabled, Deffron rejects queries it handles for configured work domains when the work adapter is absent. It also remembers discovered work zones in memory during temporary disconnects. Apps using independent DNS can behave differently.

### Window and system tray

The Deffron Connect icon stays in the Windows notification area while the app is running, including when the main window is open. Windows may put it in the **Show hidden icons** menu. Click the icon to bring the window forward. Right-click it for **Open** or **Quit**.

The close button asks what to do by default. **Minimize to tray** keeps the VPN running. **Quit** ends the session. A one-time choice leaves the default unchanged. Change it under **Settings → When closing the window**. Updates keep any saved preference. If Windows cannot register the icon, the window stays accessible.

### Component checks

Open **Diagnostics → App files** to check the portable core, TUN library, service helper and optional DPI kit. The report names the first affected file in each group. The desktop checks its matching helper before requesting elevation. The Windows service independently checks the runtime files in its protected directory before launch.

The [verification guide](windows/docs/component-integrity.md) covers offline checks, build provenance and testing with endpoint protection enabled. File hashes identify the expected build. Antivirus products can still block an exact match.

### Connection protection

**Kill Switch** is on by default in TUN and TUN + proxy, including upgrades. The Windows service installs a session policy for outbound IPv4 and IPv6 connections before starting sing-box. Switching servers keeps the tunnel and policy in place. If the core exits, use **Retry connection** or **Disconnect and unblock**. Intentional disconnection, quitting the desktop app and emergency reset end protection. Minimizing to the tray keeps the session running.

The policy affects the entire PC and can interrupt another VPN. The service owns a [dynamic Windows Filtering Platform session](https://learn.microsoft.com/en-us/windows/win32/fwp/object-management). If the service itself exits, Windows removes its filters. There is no boot-time or persistent block. System proxy mode and macOS 1.2.1 have no kill switch.

While the core is running, direct app, DPI and destination rules still use the normal network. During an outage only [specific exceptions](windows/internal/killswitch/README.md) can continue directly. A name, folder or domain rule alone cannot exempt an app at the firewall. Use an explicit DNS server instead of `local` with protection.

### Choosing a backup

Open **Settings → Connection protection**. Switching keeps the original selection saved and shows the actual server on the dashboard. A new selection or a disconnect cancels pending checks.

| Mode | Eligible backup servers from the active subscription |
| --- | --- |
| Smart (default) | Same country first, then other locations. Cached latency ranks servers within each group. |
| Same country | Only servers with a matching known country. Ambiguous or missing labels prevent a match. |
| Priority list | Only the listed servers, in order. Each subscription has its own list. |
| Manual | The user chooses the next server. No automated probes or switches. |

Country estimates use flags, country codes and familiar English and Russian names in server labels. They do not verify the physical location. **Automatic server selection** uses saved latency or the first eligible server. Use **Ping** to measure the list manually.

By default, repeated connection errors on the active outbound trigger two HTTPS checks through that server. After two failures the client tests at most two backups per round, with a 30-second to five-minute cooldown. An idle connection may stay on an unreachable server until there is traffic. The app makes no scheduled full-subscription probes. Manual exit IP checks and subscription refreshes are separate.

**Background checks** and **Auto-return** start off. Background checks test the active server every 90 seconds. Auto-return checks the explicitly selected original server, even if absent from the backup list, and waits for two successful intervals. Switch notices are on by default. Server failover requires a running core and desktop controller. A core crash requires a retry.

## Shared changes in 1.2.1

- **Connection status** — A confirmed service or helper crash clears the connected state and the cached exit IP. If the helper cannot be reached, the client shows an unknown state. A system proxy setup failure stops a proxy-only session. Combined mode keeps the tunnel and shows a warning.
- **IP checks and split routing** — The dashboard checks the VPN exit while connected. Other apps using the same local proxy keep their own routes when they visit the same IP check sites. After system and corporate exceptions, explicit destination blocks take priority over other custom rules. Custom rules precede app selections. App selections precede automatic DPI routes. The optional direct regional exception still applies to apps selected for the VPN.
- **DNS** — Default direct and tunnel resolvers use HTTPS. The direct resolver accepts an IP address, a URL with an IP address, or `local` for the OS resolver. Explicit UDP remains available. Windows DPI uses this setting for server exclusions and accepts IPv6. If you use HTTP/3 or QUIC for direct DNS, choose a supported transport such as HTTPS before enabling hostname exclusions. Corporate DNS uses ordered resolvers and keeps negative answers within the corporate zone.
- **Preferences** — App lists stay synchronized with saved presets. Startup switches no longer save unfinished settings. A double-click selects and connects once. Both interfaces flag proxy-only coverage and report when a session cannot be verified.

**Connection limits** — A system proxy covers only apps and protocols that honor it. OS DNS, UDP and WebRTC can take other routes. A direct route exposes the network's IP to its destination. The dashboard cannot verify every app's route. Without active protection, a stopped tunnel can expose traffic to the regular network.

## Upgrading on Windows

1. Keep a private backup of `data/`. Fully quit the previous client, including the tray. If you use the legacy `MyVPNService` or its startup entry, manage them through the original installation before upgrading. This version leaves legacy registrations alone. Avoid running two clients on the same local ports.
2. From the same verified ZIP, replace `DeffronConnect.exe` **and** `bin/myvpn-service.exe` together. Update `runtime.sha256` and `SHA256SUMS.txt`. Leave `data/` and the matching third-party runtime files in place. Run the desktop normally and check **Diagnostics**. Confirm UAC only for a trusted build.
3. Use **Settings → Install service** for TUN or DPI, or approve the prompt on first use. Protected TUN always uses this service, even from an elevated desktop. `DeffronConnectService` uses an owner-restricted local named pipe and builds its own configuration. It uses `deffron-tun` and refuses external node plugins.
4. The service is tied to one Windows account and installation path. If a service is already installed, disconnect VPN and DPI and use **Settings → Reinstall** after updating the helper, core or DPI kit in place. To move the portable app, uninstall its service from the original location first.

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

For DPI support, provide the matching Zapret kit under `windows/bin/zapret/`. The build copies only the files in [runtime.sha256](windows/internal/integrity/runtime.sha256) and the sing-box license if present. It generates user lists separately at runtime. A partial or changed kit fails the package check. Updating a pinned dependency requires reviewing its source and digest and rebuilding the client and service.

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

The exporter generates seven synthetic configurations. The emulator validates them with the local core and checks 133 routing expectations without opening a tunnel. The matrix covers app inclusion and exclusion, conflicting destination rules, OpenVPN split DNS and the difference between a dashboard probe and a browser request. For the work profile it checks Windows routes independently from TUN exclusions, cached addresses and DNS selection for HTTP CONNECT. The Windows Go suite also exercises the real core with loopback-only proxy and DNS servers when the executable is available. Live connectivity, DNS behavior and egress IP still depend on the host network and the selected server.

## Keep profiles private

Windows stores profiles in `data/` beside the app. The macOS bundle uses `~/Library/Application Support/MyVPN/data/`. Treat those directories, subscription links, generated configurations and raw logs as private. Use synthetic examples in issues and screenshots.
