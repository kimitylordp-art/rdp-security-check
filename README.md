# RDP Security Check

A read-only PowerShell script that reviews the Remote Desktop security settings of a Windows server. It changes nothing and sends no data anywhere.

## What it checks

| Check | What it looks for |
|---|---|
| Remote Desktop | Whether it is enabled |
| Network Level Authentication | Whether it is required |
| RDP port | The configured port |
| Account lockout | Whether a failed-attempt threshold is set |
| Firewall scope | Whether the built-in RDP rules accept any address |
| Failed sign-ins | Event ID 4625 count for the last 24 hours |
| Windows updates | Days since the last installed update |

## How to run

1. Download `Check-RdpSecurity.ps1` and read it before running it.
2. Open PowerShell as administrator in the download folder.
3. Run:

```powershell
powershell -ExecutionPolicy Bypass -File .\Check-RdpSecurity.ps1
```

## Limits

- The lockout check reads English text from `net accounts`. On other languages it shows `UNKNOWN`.
- The firewall check covers only the built-in Remote Desktop rules, not custom rules or a provider firewall.
- A `WARN` result means the setting deserves a review. It is not proof of an attack.

## About

Maintained by [RDP Server VPS](https://www.rdpservervps.com/). New to Remote Desktop? See the [Windows RDP guide](https://www.rdpservervps.com/windows-rdp-guide/).
