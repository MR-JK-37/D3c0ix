# D3c0ix Android Privilege Matrix

| Tier | Mechanism | Supported Actions | Stock Android / Version Notes | Fallback |
|---|---|---|---|---|
| **Tier 0** | Standard Android APIs | Local AXML/DEX triage, URL blocking/redirect, per-file consent upload, guided uninstall (`ACTION_DELETE`) | Works on all Android 8.0+ (API 26–35+) without special setup | N/A (baseline) |
| **Tier 1** | Shizuku / ADB | Probe checks `moe.shizuku.privileged.api` presence (`PrivilegeManager.probeTiers`) | Requires user to install & authorize Shizuku; privileged actions gated | Tier 0 guided uninstall |
| **Tier 2** | Device Owner | Probe checks `DevicePolicyManager.isDeviceOwnerApp()` | Requires fresh device provisioning (`dpm set-device-owner`); normal apps cannot silently uninstall | Tier 0 guided uninstall |
| **Tier 3** | Root (`su`) | Probe checks `/system/bin/su`, `/system/xbin/su`, `/sbin/su` | Requires rooted device + explicit user opt-in; arbitrary shell strings rejected | Tier 0 guided uninstall |

**Honest limit**: Stock Android cannot silently uninstall another app or migrate a running process from the phone to the cloud. APKs are copied (with explicit consent) to the isolated cloud Decoy Twin for analysis while the phone process remains on-device.

