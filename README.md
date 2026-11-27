# Open Xray

Open Xray is a Windows OpenVPN client with direct-routing rules for IP addresses, domains, and applications. It uses WPF and .NET 10 for the desktop app and sing-box 1.14.4 for OpenVPN and Windows TUN routing.

## Set up

1. Use Windows 10 or 11 and install the .NET 10 SDK.
2. Run the following commands from this directory.

   ```powershell
   .\Install-Engine.ps1
   dotnet run --project src/OpenXray.Windows
   ```

   The setup script downloads the x64 or ARM64 sing-box archive and verifies the release checksum. If the download is unavailable, extract the official Windows archive into the app's `engine` subfolder or `%LOCALAPPDATA%\OpenXray\engine`. [Official sing-box release](https://github.com/SagerNet/sing-box/releases/tag/v1.14.4)

3. Import your company’s `.ovpn` file on the **Connection** page. If it refers to certificates or keys by file name, place them beside the profile before importing.
4. In **Split tunneling**, add exceptions under **IP addresses**, **Domains**, or **Applications**.
5. Disconnect any active OpenVPN Connect session. Select **Connect** in Open Xray and accept the administrator prompt if shown. If the app restarts with administrator access, select **Connect** again.

## Profiles and routes

- Imported profiles and rules are kept in a store encrypted for your Windows account at `%LOCALAPPDATA%\OpenXray\profiles.dat`. **Save .ovpn as…** exports a regular OpenVPN file, including any embedded private key. The app does not save usernames or passwords entered at connection time.
- Unmatched traffic uses the VPN. IP rules accept IPv4 and IPv6 addresses or CIDR ranges. `example.com` matches one hostname and `*.example.com` matches its subdomains. Application rules accept an executable name or the full path to a specific `.exe`.
- Rules apply to every profile. Reconnect after editing rules to apply them to the active tunnel.
- Hostname detection uses DNS responses and supported traffic such as HTTP and TLS. Applications that hide the hostname from the system may need an IP or executable rule. Ordinary queries use the DNS settings pushed by the server. Matching domain rules use the normal network resolver.
- The profile importer supports TUN profiles with TCP or UDP, CA and client certificates, common TLS control channel keys, and username/password authentication. OpenVPN Connect-specific sign-in, browser SSO, encrypted private keys, scripts, and TAP profiles are outside this release. Your VPN administrator can confirm which authentication and DNS settings your profile uses.

## Build and verify

```powershell
dotnet build OpenXray.slnx -c Release
dotnet test OpenXray.slnx -c Release --no-build
```
