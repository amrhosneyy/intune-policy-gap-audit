# Intune policy check

![Intune policy check showing sample findings and a SmartScreen policy comparison](src/preview.png)

A single page that reads a JSON export of Microsoft Intune configuration and compliance policies and shows what those policies leave open: risky settings, protections that are missing, and how the export compares with Microsoft's Windows security baseline.

Everything runs in the browser. The file is read in the page and never uploaded, nothing is kept between visits, and there is no sign-in or server.

## Run it

Requires Node 18, 20, or 22 and newer.

```
npm install
npm run dev
```

Open the URL it prints. `npm run build` type-checks with TypeScript and writes a static bundle to `dist/`.

Serve `dist/` over http, for example with `npm run preview` or any static file server. Do not open `dist/index.html` from disk: the bundle is a module script, the browser fetches it with CORS, and `file://` counts as an opaque origin, so the page stays blank.

## Input

Drop in one or more JSON files. Graph responses from `deviceConfigurations`, `deviceCompliancePolicies` and `configurationPolicies`, single policies, and Settings Catalog exports all work, as UTF-8 or UTF-16 with or without a byte order mark. The sample export in `src/sample.ts` loads from the button on the page.

## What it reads and what it does not

Each finding names the setting it came from and links to the Microsoft page that explains it. The page lists its own limits: conditional access, group membership, device state, app protection policies and tenant-wide switches are outside what an export contains.

Endpoint security policies (`deviceManagementIntent`, the BitLocker, antivirus, firewall and account protection templates) are listed but not read. While one of them is in the drop, the report says which protections it could not check instead of claiming they are missing. A check that an endpoint security policy could not have satisfied still runs: an intent cannot set a compliance password rule, an update ring or SmartScreen.

A file that fails to load is named in the report, and it suppresses every check it could have satisfied, because a file this tool could not read may have held anything.

Two rule families read properties that Microsoft Graph publishes only in the beta resource: the Defender antivirus settings and the BitLocker system-drive startup setting. The Defender settings are real-time, cloud and behaviour monitoring, archive, script and download scanning, the network protection type, PUA protection and the ASR per-rule properties. A v1.0 export of a configuration policy does not carry them, so those rules fire through Settings Catalog definition IDs instead.

Six of those settings are published in two spellings. The beta resource carries `defenderAllowRealTimeMonitoring` and `defenderDisableRealTimeMonitoring` side by side, and so on for cloud protection, behaviour monitoring, archive scanning, script scanning and download scanning; the Settings Catalog also carries the Administrative Templates policies that turn the same protection off (`..._admx_microsoftdefenderantivirus_disablerealtimemonitoring`, `..._scan_disablearchivescanning`). The tool reads both spellings and treats `Disable* = true` as the protection being off.

The SmartScreen properties this tool reads are in v1.0.

A Graph response that carries `@odata.nextLink` is one page of a paged answer. Drop every page: the report says so and does not claim a protection is missing from a partial file.

## Data and attribution

Setting identities used for the baseline comparison come from a community-maintained dump of Microsoft Graph's settings catalog: [royklo/IntuneSettingsCatalogData](https://github.com/royklo/IntuneSettingsCatalogData), release v2026-12-11, refreshed nightly from Graph. It is not a Microsoft-published list. The mapping is dated to that release and is not re-checked live, so a setting Microsoft has added since then shows as not judged.

Baseline names and defaults come from Microsoft's [Windows security baseline reference](https://learn.microsoft.com/en-us/intune/device-security/security-baselines/ref-windows-mdm-settings), version 26H2, read on 19 December 2026. The tool ships no Microsoft prose: setting names, identifiers, documented values and links only.

## Licence

MIT. See `LICENSE`.
