# Windows session kill switch

The Windows service calls `Guard.Arm` before starting
sing-box. It must keep the same guard during restarts and failover. Call
`Release` on intentional disconnect, opt-out, reset, or shutdown. The caller
chooses when to arm and supplies its own trusted core path. A failure to arm
must stop the connection attempt.

## Lifetime and scope

The guard uses [tailscale/wf](https://pkg.go.dev/github.com/tailscale/wf)
to open a dynamic Windows Filtering Platform session. The session owns a
private sublayer and filters across **all users on the machine**. Replacing
a policy uses a single transaction. Closing the session or terminating the
owning process removes its filters. A crash of the child core leaves them
in place. There is no protection before arming, after owner exit, or across
a Windows filtering service restart. `Active` tracks the committed session
in this process. It does not probe the filtering engine. Report a close
error to the user, as the library consumes the session handle even on error.

The [ALE outbound authorization layers](https://learn.microsoft.com/en-us/windows/win32/fwp/ale-layers)
cover locally initiated IPv4 and IPv6 connections. Windows also
[reauthorizes flows on policy changes](https://learn.microsoft.com/en-us/windows/win32/fwp/ale-re-authorization).
This is not an inbound or packet-forwarding firewall. Other firewall policies
can still block our [soft permits](https://learn.microsoft.com/en-us/windows/win32/fwp/filter-arbitration).

## Exceptions

- Loopback, the configured exact TUN source addresses on a
  [Wintun-style virtual interface](https://git.zx2c4.com/wintun/tree/driver/wintun.inf),
  and the exact bundled sing-box AppID are permitted. The core remains
  responsible for routes, including direct destinations and DNS while up.
  The adapter does not exist yet at first arm. Another virtual adapter
  with the same interface type and local address could match this rule.
- DHCP uses only the client/server UDP port pairs with specific discovery
  destinations or the Windows service host for lease renewal. IPv6 neighbor
  discovery is restricted to link-local and link-scoped multicast traffic.
- Ports 53 and 853 are blocked outside those exceptions, including for
  LAN and direct apps. The system DNS client may be unavailable during
  bootstrap or outages. A direct app using HTTPS can still use DNS over HTTPS.
- LAN bypass covers RFC 1918, IPv4 link-local, locally assigned IPv6 ULA
  and IPv6 link-local. Whitelist mode omits LAN bypass. Active custom
  proxy/block rules or regional safety rules suppress both LAN and direct
  blacklist exceptions. Only enabled full local executable paths qualify
  for blacklist exceptions. AppIDs identify paths, not signatures or hashes.
  A replacement executable at the same path inherits the exception.
  Names, folders, missing files, reparse points, DPI categories, domain
  lists and CDN addresses never create broad fallback exceptions.
- OpenVPN compatibility permits recognized client executables in the
  Windows Program Files directories and a single active non-hardware
  [OpenVPN DCO](https://github.com/OpenVPN/ovpn-dco-win/blob/multipeer/ovpn-dco.inf)
  adapter by local interface LUID. An optional adapter name can narrow this
  selection. Generic TAP/Wintun adapters, external browser sign-in and
  adapters appearing after arming may require reconnecting or disabling
  the kill switch. No public OpenVPN server IP is exempted.

## Test boundary

`go test ./internal/killswitch` checks the compiled filters with synthetic
flows, the generated TUN addresses and transactional behavior with an
in-memory WFP substitute. It opens no live WFP session. Native filter
installation, interaction with other network software and traffic under
actual network transitions require a separate authorized Windows VM test.
