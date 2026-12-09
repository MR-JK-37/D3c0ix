# Privacy & Data Retention Policy (D3c0ix Guard)

- **Local by default**: All `MonitoringEvent` records (`d3c0ix_monitoring.db`) and `ScanHistoryEntity` records (`d3c0ix_guard.db`) remain on-device in bounded Room queues (max 2,000 monitoring events).
- **Notification metadata only**: `NotificationSensorService` records only `packageName`, `category`, `flags`, and `postTime`. Notification titles, bodies, OTPs, and private messages are never read or uploaded.
- **Per-file APK consent**: No APK bytes leave the device until the user confirms the `AlertDialog` showing filename, size, SHA-256, destination URL, analysis scope, and retention.
- **Sensor withdrawal**: Disabling the optional Notification Metadata sensor immediately stops collection and deletes stored `notification_metadata` rows (`monitoringDao.deleteBySensor`).

