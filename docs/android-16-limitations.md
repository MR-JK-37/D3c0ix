# Android 16 (API 35/36+) Honest Platform Limitations

1. **No silent uninstall on stock Android**: Tier 0 can only open the system uninstall confirmation dialog (`Intent.ACTION_DELETE`).
2. **No process migration**: Running processes remain on the device; only consented APK copies are analysed in the cloud Decoy Twin.
3. **No TLS decryption**: `D3c0ixVpnService` inspects unencrypted DNS query metadata only (`UDP/53`) and forwards packets over a `protect()`ed socket without MITM certificates. Encrypted DoH/DoT queries bypass plain UDP/53 visibility.
4. **UsageStats is poll-based, not push**: `UsageStatsManager.queryEvents()` is subject to OS retention and OEM background limits.
5. **Single active VPN**: Android permits only one `VpnService` at a time; if another VPN is active, `MonitoringCoordinator` reports `TEMPORARILY_UNAVAILABLE`.
6. **Physical device status**: CMF Phone 1 (Android 16) was not attached to this workstation (`adb devices -l` empty), so on-device PSS, battery drain, and live sensor verification remain `NOT TESTED` until connected.

