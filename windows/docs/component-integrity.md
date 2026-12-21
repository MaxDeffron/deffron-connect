# Verifying Windows components

## What Diagnostics checks

Open **Diagnostics → App files** to scan the portable `bin` directory. Use **Recheck files** after the file status changes. Scanning reads local files. It does not start the core, load a driver, request elevation, connect to a server or upload a sample. The component summary contains one result per group and the first affected relative filename. Review the full diagnostic report before sharing it.

| Group | Files checked | When used |
| --- | --- | --- |
| VPN core | `sing-box.exe` | Version, configuration check, connection |
| TUN library | `wintun.dll` | TUN and TUN + proxy |
| Service file | `myvpn-service.exe` | Desktop service management and startup |
| DPI module | 44 files including winws, WinDivert, support libraries, samples, base lists and 22 strategies | DPI activation |

A missing DPI directory is normal in an installation without DPI. A partial kit cannot start DPI. If an existing VPN session is running, a failed DPI file check leaves it alone. Changing subscriptions, app rules or custom domains does not change the expected hashes.

- **File in use** means Windows denied shared read access. Retry after the other operation completes.
- **Missing file**, **Hash mismatch**, **Read error** or **Unsafe path** means the component could not be verified. Review the source of the package and the protection history on that PC. Keep protection enabled. A matching digest alone cannot resolve a malware warning.
- **No reference hash** means the desktop lacks its build-time service pin. Use the matching release pair produced by `build.ps1`.
- **Installed service files failed verification** concerns the protected copy. The portable scan can still be green. Check the trusted portable package first. After disconnecting VPN and DPI, use **Settings → Reinstall** to update an outdated service. Keep a private backup of `data`.

## Checking a kit without starting the client

From a trusted source checkout in PowerShell, point the read-only script at the external runtime directory.

```powershell
.\windows\Test-Runtime.ps1 -BinDirectory 'C:\path\to\DeffronConnect\bin'
```

The default check expects all 46 third-party files. `-AllowAbsentGroups` permits a source-only build or a build without entire optional groups. The script ignores unrelated files. Use the separate provenance checks below for the desktop and helper.

## Build and service boundaries

The [runtime manifest](../internal/integrity/runtime.sha256) records the Windows x64 runtime used for 1.3.0, including sing-box 1.14.10. Both programs embed these expected hashes. Replacing a checksum file in a portable directory cannot authorize a replacement component. A runtime update needs a reviewed change to this manifest, its tests and the two binaries. The build embeds the freshly built service digest in the desktop. Do not mix helper versions.

The installer limits its copy to the approved files and checks them in the destination before switching services. Unavailable optional groups are left out. The service continues to use LocalSystem for privileged networking. The owner's service permissions cover queries and start. The elevated manager requests access for the selected operation. See [Windows service access rights](https://learn.microsoft.com/en-us/windows/win32/services/service-security-and-access-rights).

Checks reject reparse points in the component tree. Windows read handles stay open through process creation. This is a check of shipped files at launch. Keep the installation directory private. These checks cannot authenticate the desktop itself, every library resolved by Windows or an already loaded driver.

## GitHub build provenance

The [Windows workflow](../../.github/workflows/windows-provenance.yml) tests and builds branches named `release/vX.Y.Z`. Pushing a matching `vX.Y.Z` tag runs the build again. A separate job creates [GitHub artifact attestations](https://docs.github.com/en/actions/how-tos/secure-your-work/use-artifact-attestations/use-artifact-attestations) using Sigstore for the ZIP and all four files in it. Only a successful tagged push in the official repository enables the release job. Manual runs on a tag build and attest without publishing.

Verify the downloaded ZIP with [GitHub CLI](https://cli.github.com/manual/gh_attestation_verify) from its download directory. Choose the expected release tag independently of the file.

```powershell
$version = '1.3.3'
$tag = "v$version"
$repo = 'MaxDeffron/deffron-connect'
gh attestation verify ".\DeffronConnect-$version-Windows-x64.zip" --repo $repo --source-ref "refs/tags/$tag" --signer-workflow "$repo/.github/workflows/windows-provenance.yml" --deny-self-hosted-runners
if ($LASTEXITCODE) { throw 'Archive verification failed' }
```

After the ZIP passes verification, extract it. In the same PowerShell session, change to the extracted directory and verify the four files against the same tag.

```powershell
foreach ($file in 'DeffronConnect.exe', 'bin/myvpn-service.exe', 'runtime.sha256', 'SHA256SUMS.txt') {
    gh attestation verify $file --repo $repo --source-ref "refs/tags/$tag" --signer-workflow "$repo/.github/workflows/windows-provenance.yml" --deny-self-hosted-runners
    if ($LASTEXITCODE) { throw "Verification failed for $file" }
}
```

Local builds have no GitHub attestation. An attestation connects a file digest to a build and its source revision. It grants no [Windows Authenticode publisher identity](https://learn.microsoft.com/en-us/windows-hardware/drivers/install/authenticode) and provides no antivirus clearance.

## Regression checks

Set `DEFFRON_TEST_RUNTIME` to the absolute path of a verified, complete `bin` directory to reuse it for Windows Go tests. Run `go test -count=1 ./...` from `windows` after building the frontend. The tests use synthetic profiles, offline configuration validation, local HTTP and DNS endpoints and a simulated filtering policy. They do not install the Windows service or load WinDivert.

For a separate live compatibility check, use an isolated Windows VM and a test profile. Test each endpoint protection product in its own clean snapshot with protection enabled. Record the OS build, product version, signature date and exact build.

1. Verify the package. Stop if the product blocks it. Record the affected file, detection name and action locally.
2. Check service install, manual startup, TUN, TUN + proxy, system proxy and optional DPI independently. Confirm normal security updates while connected.
3. Check an intentional server change and a simulated server outage against a controlled test endpoint. Confirm protected traffic cannot go direct while the active service owns the block. Check IPv4, IPv6, DNS, explicit app routes and failover.
4. Check that an existing firewall denial remains effective. The client uses [soft permit rules](https://learn.microsoft.com/en-us/windows/win32/fwp/filter-arbitration). There are no special direct routes for security software. Background connections can pause during a protected outage.
5. Disconnect intentionally and confirm the app releases its own filters. Check that unrelated networking software remains untouched. A service exit ends the dynamic policy as described in [Kill Switch scope](../internal/killswitch/README.md).
