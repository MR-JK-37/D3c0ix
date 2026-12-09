# D3c0ix Live Monitoring Forensic Audit (Phase 0)

- **Commit audited**: `6e28969286d0f1f89c554caf24511c021f6aee82` (`main`)
- **Target physical device**: CMF Phone 1 (Android 16) — **NOT ATTACHED** (`adb devices -l` empty on this host)

## 1. Baseline State
- **Existing Android features**: `AxmlParser`, `DexStringParser`, `ApkInspector`, `OnDeviceTriageEngine`, `DecoyApiClient`, `GuardDatabase` (Room `scan_history`), `BackendProfile`, `PrivilegeManager`, `PackageInstallReceiver`, `MainActivity` (Home, Feed, Detail, Live View, Diagnostics, Privilege/Limits).
- **Android permissions declared**: `INTERNET`, `ACCESS_NETWORK_STATE`, `REQUEST_DELETE_PACKAGES`.
- **Background services**: None yet (`MonitoringCoordinatorService`, `D3c0ixVpnService`, `NotificationListenerService`, `UsageStatsSensor` are NOT YET IMPLEMENTED).
- **Existing sensor coverage**: Only `PackageInstallReceiver` (`PACKAGE_ADDED`/`PACKAGE_REPLACED` log-only) and manual SAF APK picker / URL input.

## 2. Reproduced Bugs & Weaknesses
1. **BUG 1 (Empty/malformed backend URL)**: `DecoyApiClient` concatenates `baseUrl` directly (`"${baseUrl.trimEnd('/')}/health"`); `BackendProfile` hardcodes `192.168.1.100` for LAN and `api.d3c0ix.example.com` for Production.
2. **BUG 2 (Diagnostics crash)**: `DecoyApiClient.checkHealth()` builds `Request.Builder().url(...)` *outside* its `try/catch`, causing `IllegalArgumentException` to escape and crash `viewModelScope` when `baseUrl` is empty or invalid.
3. **BUG 3 (URL detector false negatives)**: `OnDeviceTriageEngine.triageUrl()` marks any URL with `riskScore < 40` as `BENIGN` instead of `UNKNOWN_REVIEW` when no positive benign/malicious evidence exists.
4. **BUG 4 (Task Reminder APK false positive)**: `APK_LINEAR_MODEL` (`bias=-7.772, weight[0]=2.992`) scores any benign app with 3 dangerous permissions at `76.9%` (`MALICIOUS`) purely from permission count.
5. **BUG 5 (Missing coroutine crash boundary)**: `GuardViewModel` has no `CoroutineExceptionHandler`.

## 3. Missing Hardware / External Requirements
- Physical **CMF Phone 1 (Android 16)** not connected via USB/ADB on this workstation; on-device sensor tests (`UsageStatsManager`, `NotificationListenerService`, `VpnService`, PSS/battery) are `BLOCKED` until connected.

