# D3c0ix On-Device Triage Model Card

Compact `LogisticRegression(class_weight='balanced')` models trained on
reproducible synthetic feature distributions (time-ordered 70/30 split)
and exported as JSON for pure-Kotlin on-device inference.

> Note: External datasets (CCCS-CIC-AndMal-2020, Drebin, AndroZoo, PhishTank)
> are documented but not committed; supply them locally to retrain.

## APK Linear Triage Model (`exported_apk_model.json`)
- **Features**: dangerous_permission_count, has_dynamic_code_loading, has_runtime_exec, has_sms_api, has_accessibility_abuse, dex_url_count_capped
- **PR-AUC (time-split test)**: `1.0000`
- **Recall @ 1% FPR**: `1.0000`
- **Batch inference latency**: `2.27 us/sample`
- **Exported size**: `548 bytes`

## URL Linear Triage Model (`exported_url_model.json`)
- **Features**: is_raw_ip, has_suspicious_tld, phishing_keyword_hits, is_cleartext_http, has_obfuscation
- **PR-AUC (time-split test)**: `0.9990`
- **Recall @ 1% FPR**: `1.0000`
- **Batch inference latency**: `1.93 us/sample`
- **Exported size**: `486 bytes`
