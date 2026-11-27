# Open Xray

Open Xray is a Windows OpenVPN client with direct-routing rules for IP addresses, domains, and applications. It uses WPF and .NET 10 for the desktop app and sing-box 1.14.4 for OpenVPN and Windows TUN routing.

## Set up

On Windows 10 or 11 (x64), download the MSI from this repository's **Releases** page and open it. The installer includes the .NET desktop runtime and the OpenVPN engine. Launch **Open Xray** from the desktop or Start menu. During an upgrade, Windows Installer removes the previous version before installing new files and rolls back if removal or installation fails.

## Run from source

1. Use Windows 10 or 11 and install the .NET 10 SDK.
2. Run the following commands from this directory.

   ```powershell
   .\Install-Engine.ps1
   dotnet run --project src/OpenXray.Windows
   ```

   The setup script downloads the x64 or ARM64 sing-box archive and verifies the release checksum. If the download is unavailable, extract the official Windows archive into the app's `engine` subfolder or `%LOCALAPPDATA%\OpenXray\engine`. [Official sing-box release](https://github.com/SagerNet/sing-box/releases/tag/v1.14.4)

3. Import your company’s `.ovpn` file on the **Connection** page. If it refers to certificates or keys by file name, place them beside the profile before importing.
4. In **Split tunneling**, add exceptions under **IP addresses**, **Domains**, or **Applications**.
5. Disconnect any active OpenVPN Connect session. Select **Connect** in Open Xray and accept the administrator prompt if shown. After the restart, enter any requested VPN username and password and the separate **Private-key passphrase**, then select **Connect**.

## Profiles and routes

- Open Xray links to the original `.ovpn` file and remembers the VPN username for each profile. File links, usernames, and routing rules are encrypted for your Windows account at `%LOCALAPPDATA%\OpenXray\profiles.dat`. Enter the VPN password and private-key passphrase for each connection.
- Keep the original profile and its certificate files available. **Save .ovpn as…** exports a copy and preserves its private-key encryption. Reimport an older profile from its original `.ovpn` file to replace the app’s cached copy with a file link. If the original is unavailable, export the cached copy first.
- Unmatched traffic uses the VPN. IP rules accept IPv4 and IPv6 addresses or CIDR ranges. `example.com` matches one hostname and `*.example.com` matches its subdomains. Application rules accept an executable name or the full path to a specific `.exe`.
- Rules apply to every profile. Reconnect after editing rules to apply them to the active tunnel.
- Hostname detection uses DNS responses and supported traffic such as HTTP and TLS. Applications that hide the hostname from the system may need an IP or executable rule. Ordinary queries use the DNS settings pushed by the server. Matching domain rules use the normal network resolver.
- The profile importer supports TUN profiles with TCP or UDP, CA and client certificates, common TLS control channel keys, username/password authentication, and encrypted PKCS#8 and legacy OpenSSL PEM private keys. Open Xray prompts for credentials when a profile specifies a password file. OpenVPN Connect-specific sign-in, browser SSO, scripts, and TAP profiles are outside this release.

## Diagnose a connection

When a connection fails, open **Logs** in the sidebar. It shows endpoint DNS resolution, the dedicated Windows host routes Open Xray installs for the VPN endpoints before starting the tunnel, the routes Windows selects after startup, and transport, TLS or authentication failures. Open Xray removes the host routes it created when the session ends. When a TCP dial times out, Open Xray makes one independent TCP check of that VPN endpoint during the retry. That check opens a socket without sending credentials. Use **Copy logs** or **Save logs** to share a diagnostic snapshot. Logs stay in memory until exported and can include VPN endpoint and local network details.

## Build and verify

```powershell
dotnet build OpenXray.slnx -c Release
dotnet test OpenXray.slnx -c Release --no-build
```

To build a local x64 MSI and SHA-256 checksum using WiX, run:

```powershell
.\installer\Build-Installer.ps1 -Version 0.1.6
```

GitHub Actions builds and tests the MSI on pushes to `main` and pull requests. Pushing a new tag in the form `vMAJOR.MINOR.PATCH` creates a GitHub release with the tested MSI and its checksum. The installer bundles the unmodified [sing-box 1.14.4 release](https://github.com/SagerNet/sing-box/releases/tag/v1.14.4). [Corresponding source](https://github.com/SagerNet/sing-box/tree/c005f35300ce76427dc285481ec5695f5b179cd2).
