# Android Monitoring Capability Matrix

| Feature | Stock Android (Tier 0) | Shizuku / ADB (Tier 1) | Device Owner (Tier 2) | Root / OEM (Tier 3) |
|---|---|---|---|---|
| Application Inventory | `PackageManager.getInstalledPackages` (`QUERY_ALL_PACKAGES`) | Extended `pm list packages` | Managed profile / device packages | Full `/data/app` inspection |
| Package Changes | `PACKAGE_ADDED` / `REPLACED` / `REMOVED` broadcast | `dumpsys package` | Managed app install events | Kernel / inotify |
| App Usage Transitions | `UsageStatsManager.queryEvents` (`PACKAGE_USAGE_STATS`) | `dumpsys usagestats` | Managed usage reporting | `/proc` process stats |
| Notification Metadata | `NotificationListenerService` (metadata only, no content) | Same | Managed policy | Same |
| Network / DNS Monitor | `VpnService` TUN DNS route (`1.1.1.1`) + `protect()` forwarder | `netstat` / `dumpsys netstats` | `DevicePolicyManager.setNetworkLoggingEnabled` | eBPF / `iptables` per-UID |
| APK Local Triage | SAF picker + in-house AXML/DEX parser (`<300 ms`) | Same | Same | Direct APK access |
| App Removal | User-directed `Intent.ACTION_DELETE` | `pm uninstall --user 0` (allowlisted) | `dpm` silent uninstall | `pm uninstall` |

