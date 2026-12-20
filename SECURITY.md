# Security Policy

## Supported Versions

Active Alpha releases follow GUAP Policy G10 Git tags (latest tagged release: `2026.12.15-ebd9`).

| Version | Supported |
| :--- | :--- |
| `0.1.x` | :white_check_mark: |

## Safety, Privacy & R4 Exclusion Guarantees

`net2rust` is engineered for defensive network diagnostics, packet telemetry, and forensic reporting with strict safety boundaries:

1. **Zero Credential Extraction or Password Sniffing**:
   - `net2rust` explicitly excludes `SniffPass`, `WirelessKeyView`, `WifiKeyView`, `Network Password Recovery`, `Dialupass`, `Remote Desktop PassView`, and all `cred2rust`-style secret dumpers.
   - `net2rust-capture` (`capture http`, `capture cookies`) extracts protocol headers/metadata only and redacts `Authorization`, `Proxy-Authorization`, `X-Api-Key`, `X-Auth-Token`, and auth-bearing cookie tokens (`session`, `token`, `auth`, `jwt`, `sid`, `passwd`, `password`, `secret`, `csrf`, `xsrf`, `bearer`, `apikey`, `api_key`, `credential`).
   - `net2rust-radio` (`radio wifi-profiles`) **never** passes `WLAN_PROFILE_GET_PLAINTEXT_KEY` (`0x00000004`) to `WlanGetProfile` and redacts any `<keyMaterial>` element via `sanitize_wlan_profile_xml`.
2. **Zero DLL Injection or API Hooking**:
   - `net2rust` excludes `SocketSniff` Winsock DLL injection and all `CreateRemoteThread` / `NtCreateThreadEx` / IAT hooking mechanisms. Live packet and socket monitoring uses Windows Event Tracing (`Microsoft-Windows-NDIS-PacketCapture`, `Microsoft-Windows-Kernel-Network`, `Microsoft-Windows-DNS-Client`, `Microsoft-Windows-TCPIP`) and optional dynamic `wpcap.dll` loading.
3. **Zero Retired Legacy Protocols/Tools**:
   - None of the 39 retired legacy utilities (IE/ActiveX/Flash/RTMP/Win9x/legacy IM/FTP password tools) are included.
4. **MCP Policy Gates & Dry-Run Guards**:
   - All 55 `TableProvider` views are strictly read-only. Mutating `ActionCommand`s (close socket, route add/delete, Wake-on-LAN, close SMB file, set DNS, switch network profile, manage WLAN profile, hosted network start/stop) are blocked by default in `net2rust-mcp` (`PolicyMode::ReadOnlyOnly`, JSON-RPC `-32003`) unless explicitly enabled with `--allow-mutating` and `confirm_destructive: true`, and honor `dry_run`.

## Reporting a Vulnerability

Please **do not** report security vulnerabilities through public GitHub issues, discussions, or pull requests.

1. **Primary Channel — GitHub Private Vulnerability Reporting:**  
   Open the **Security** tab on [`TitanHold/net2rust`](https://github.com/TitanHold/net2rust/security/advisories/new) and select **Report a vulnerability** to submit a private advisory directly to maintainers.
2. **Secondary Channel — Email:**  
   If Private Vulnerability Reporting is unavailable, email **security@titanhold.ca** with:
   - Affected repository name, commit SHA (40-character SHA-1) or release tag
   - Clear description of the issue and potential impact
   - Minimal steps or proof-of-concept to reproduce
   - Any suggested remediation or patches
3. **Direct Messaging:**  
   Message **+1 (437) 332-1211** via **Telegram ([TitanHoldCA](https://t.me/TitanHoldCA))** or **Signal**.

## Scope & Response Expectations

- We aim to acknowledge vulnerability reports within **72 hours** and provide an initial assessment once reproduced.
- Please allow reasonable time for investigation and remediation before public disclosure.
- Security fixes are shipped alongside automated verification checks and SHA-256 provenance metadata.
