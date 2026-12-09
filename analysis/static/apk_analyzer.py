"""In-house static APK analyzer (ZIP, binary AXML, DEX string table, certs, packers)."""

from __future__ import annotations

import hashlib
import io
import math
import re
import struct
import zipfile
from pathlib import Path

from pydantic import BaseModel, Field

URL_RE = re.compile(r"https?://[^\s\"'<>\\]+")
IPV4_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
DOMAIN_RE = re.compile(r"\b[a-zA-Z0-9-]+(?:\.[a-zA-Z0-9-]+)*\.[a-zA-Z]{2,10}\b")
PKG_RE = re.compile(r"^[a-zA-Z][a-zA-Z0-9_]*(\.[a-zA-Z0-9_]+)+$")

DANGEROUS_PERMISSIONS = {
    "android.permission.READ_SMS",
    "android.permission.RECEIVE_SMS",
    "android.permission.SEND_SMS",
    "android.permission.READ_CONTACTS",
    "android.permission.ACCESS_FINE_LOCATION",
    "android.permission.RECORD_AUDIO",
    "android.permission.CAMERA",
    "android.permission.REQUEST_INSTALL_PACKAGES",
    "android.permission.SYSTEM_ALERT_WINDOW",
}


MAX_APK_BYTES = 50 * 1024 * 1024
MAX_ZIP_ENTRIES = 5000
MAX_UNCOMPRESSED_BYTES = 150 * 1024 * 1024
MAX_SINGLE_ENTRY_BYTES = 32 * 1024 * 1024


class StaticApkReport(BaseModel):
    sha256: str
    size_bytes: int
    package_name: str | None = None
    permissions: list[str] = Field(default_factory=list)
    dangerous_permissions: list[str] = Field(default_factory=list)
    urls: list[str] = Field(default_factory=list)
    ips: list[str] = Field(default_factory=list)
    domains: list[str] = Field(default_factory=list)
    certificates_sha256: list[str] = Field(default_factory=list)
    embedded_payloads: list[str] = Field(default_factory=list)
    dynamic_code_loading: bool = False
    reflection_usage: bool = False
    crypto_usage: bool = False
    runtime_exec: bool = False
    sms_api: bool = False
    accessibility_abuse: bool = False
    device_admin_bind: bool = False
    packer_suspected: bool = False
    dex_string_count: int = 0
    indicators: list[str] = Field(default_factory=list)
    parser_errors: list[str] = Field(default_factory=list)


def _shannon_entropy(data: bytes) -> float:
    if not data:
        return 0.0
    counts = [0] * 256
    for b in data:
        counts[b] += 1
    total = len(data)
    ent = 0.0
    for c in counts:
        if c:
            p = c / total
            ent -= p * math.log2(p)
    return ent


def parse_axml_strings(data: bytes) -> list[str]:
    """Extract strings from an Android binary XML ResStringPool chunk."""
    if len(data) < 8:
        return []
    root_type, root_header_size = struct.unpack_from("<HH", data, 0)
    if root_type != 0x0003:
        return []

    offset = root_header_size
    while offset + 8 <= len(data):
        chunk_type, chunk_header_size, chunk_size = struct.unpack_from("<HHI", data, offset)
        if chunk_size <= 0 or offset + chunk_size > len(data):
            break
        if chunk_type == 0x0001 and chunk_header_size >= 28:
            string_count, _, flags, strings_start, _ = struct.unpack_from(
                "<IIIII", data, offset + 8
            )
            is_utf8 = (flags & (1 << 8)) != 0
            offsets_base = offset + 28
            data_base = offset + strings_start
            chunk_end = offset + chunk_size
            out: list[str] = []
            for i in range(min(string_count, 8192)):
                entry_pos = offsets_base + i * 4
                if entry_pos + 4 > chunk_end:
                    break
                (rel_off,) = struct.unpack_from("<I", data, entry_pos)
                pos = data_base + rel_off
                if pos < data_base or pos >= chunk_end:
                    continue
                if is_utf8:
                    if pos >= chunk_end:
                        continue
                    c1 = data[pos]
                    pos += 2 if (c1 & 0x80) else 1
                    if pos >= chunk_end:
                        continue
                    blen = data[pos]
                    pos += 1
                    if (blen & 0x80) and pos < chunk_end:
                        blen = ((blen & 0x7F) << 8) | data[pos]
                        pos += 1
                    if pos + blen <= chunk_end:
                        out.append(data[pos : pos + blen].decode("utf-8", errors="replace"))
                else:
                    if pos + 2 > chunk_end:
                        continue
                    (clen,) = struct.unpack_from("<H", data, pos)
                    pos += 2
                    if (clen & 0x8000) and pos + 2 <= chunk_end:
                        (clen2,) = struct.unpack_from("<H", data, pos)
                        clen = ((clen & 0x7FFF) << 16) | clen2
                        pos += 2
                    blen = clen * 2
                    if pos + blen <= chunk_end:
                        out.append(data[pos : pos + blen].decode("utf-16le", errors="replace"))
            return out
        offset += chunk_size
    return []


def parse_dex_strings(data: bytes, max_strings: int = 25000) -> list[str]:
    """Extract strings from a DEX file's string_ids table."""
    if len(data) < 112 or data[:3] != b"dex":
        return []
    string_ids_size, string_ids_off = struct.unpack_from("<II", data, 56)
    if string_ids_size == 0 or string_ids_off < 112 or string_ids_off + 4 > len(data):
        return []

    out: list[str] = []
    for i in range(min(string_ids_size, max_strings)):
        id_pos = string_ids_off + i * 4
        if id_pos + 4 > len(data):
            break
        (data_off,) = struct.unpack_from("<I", data, id_pos)
        if data_off == 0 or data_off >= len(data):
            continue
        pos = data_off
        for _ in range(5):
            if pos >= len(data):
                break
            b = data[pos]
            pos += 1
            if (b & 0x80) == 0:
                break
        end = data.find(b"\x00", pos, min(len(data), pos + 512))
        if end > pos:
            out.append(data[pos:end].decode("utf-8", errors="replace"))
    return out


def analyze_apk_bytes(apk_bytes: bytes) -> StaticApkReport:
    """Run the full in-house static analysis pipeline over raw APK bytes."""
    sha256 = hashlib.sha256(apk_bytes).hexdigest()
    parser_errors: list[str] = []
    if len(apk_bytes) > MAX_APK_BYTES:
        return StaticApkReport(
            sha256=sha256,
            size_bytes=len(apk_bytes),
            parser_errors=[f"APK exceeds max size ({len(apk_bytes)} > {MAX_APK_BYTES})"],
        )

    axml_strings: list[str] = []
    dex_strings: list[str] = []
    certs_sha256: list[str] = []
    embedded_payloads: list[str] = []
    has_dex = False
    high_entropy_native = False
    total_uncompressed = 0

    try:
        with zipfile.ZipFile(io.BytesIO(apk_bytes), "r") as zf:
            infos = zf.infolist()
            if len(infos) > MAX_ZIP_ENTRIES:
                parser_errors.append(f"ZIP entry count exceeds limit ({len(infos)} > {MAX_ZIP_ENTRIES})")
                infos = infos[:MAX_ZIP_ENTRIES]

            for info in infos:
                name = info.filename
                if name.startswith("/") or ".." in Path(name).parts:
                    parser_errors.append(f"Rejected path-traversal ZIP entry: {name}")
                    continue
                if info.file_size > MAX_SINGLE_ENTRY_BYTES:
                    parser_errors.append(f"Skipped oversized ZIP entry {name} ({info.file_size} bytes)")
                    continue
                total_uncompressed += info.file_size
                if total_uncompressed > MAX_UNCOMPRESSED_BYTES:
                    parser_errors.append("ZIP bomb guard triggered: uncompressed size limit exceeded")
                    break
                data = zf.read(name)
                if name == "AndroidManifest.xml":
                    axml_strings = parse_axml_strings(data)
                    if not axml_strings:
                        parser_errors.append("Malformed or empty AndroidManifest.xml AXML")
                elif name.startswith("classes") and name.endswith(".dex"):
                    has_dex = True
                    parsed_dex = parse_dex_strings(data)
                    if not parsed_dex:
                        parser_errors.append(f"Malformed or empty DEX: {name}")
                    dex_strings.extend(parsed_dex)
                elif name.startswith("META-INF/") and name.upper().endswith((".RSA", ".DSA", ".EC")):
                    certs_sha256.append(hashlib.sha256(data).hexdigest())
                elif name.startswith(("assets/", "res/raw/")) and name.endswith(
                    (".apk", ".dex", ".jar", ".so", ".bin")
                ):
                    embedded_payloads.append(name)
                if name.endswith(".so") and _shannon_entropy(data) > 7.4:
                    high_entropy_native = True
    except (zipfile.BadZipFile, OSError, EOFError, ValueError) as exc:
        parser_errors.append(f"Invalid APK/ZIP archive: {exc}")

    permissions = sorted({s for s in axml_strings if s.startswith("android.permission.")})
    dangerous = [p for p in permissions if p in DANGEROUS_PERMISSIONS]
    package_name = next(
        (
            s
            for s in axml_strings
            if "." in s and not s.startswith("android.") and not s.startswith("http") and PKG_RE.match(s)
        ),
        None,
    )
    acc_bind = any("BIND_ACCESSIBILITY_SERVICE" in s or "AccessibilityService" in s for s in axml_strings)
    admin_bind = any("BIND_DEVICE_ADMIN" in s for s in axml_strings)

    urls: set[str] = set()
    ips: set[str] = set()
    domains: set[str] = set()
    dcl = reflection = crypto = exec_api = sms_api = dex_acc = False

    for s in dex_strings:
        if "http://" in s or "https://" in s:
            urls.update(URL_RE.findall(s))
        ips.update(IPV4_RE.findall(s))
        if "." in s:
            for d in DOMAIN_RE.findall(s):
                if not d.startswith("android.") and not d.startswith("java.") and not d.startswith("dalvik."):
                    domains.add(d)
        if "DexClassLoader" in s or "PathClassLoader" in s:
            dcl = True
        if "Class.forName" in s or "getDeclaredMethod" in s or "Method.invoke" in s:
            reflection = True
        if "Cipher" in s or "SecretKeySpec" in s:
            crypto = True
        if "getRuntime" in s or "ProcessBuilder" in s:
            exec_api = True
        if "SmsManager" in s or "sendTextMessage" in s:
            sms_api = True
        if "AccessibilityService" in s:
            dex_acc = True

    packer_suspected = (not has_dex and high_entropy_native) or (high_entropy_native and dcl)

    indicators: list[str] = []
    if dangerous:
        indicators.append(f"Dangerous permissions ({len(dangerous)})")
    if dcl:
        indicators.append("Dynamic code loading (DexClassLoader)")
    if reflection:
        indicators.append("Java reflection API usage")
    if exec_api:
        indicators.append("Shell/process execution API")
    if sms_api:
        indicators.append("SMS interception/sending API")
    if acc_bind or dex_acc:
        indicators.append("AccessibilityService abuse indicator")
    if embedded_payloads:
        indicators.append(f"Embedded payloads: {', '.join(embedded_payloads)}")
    if packer_suspected:
        indicators.append("Packer heuristic triggered")

    return StaticApkReport(
        sha256=sha256,
        size_bytes=len(apk_bytes),
        package_name=package_name,
        permissions=permissions,
        dangerous_permissions=dangerous,
        urls=sorted(urls)[:50],
        ips=sorted(ips)[:50],
        domains=sorted(domains)[:50],
        certificates_sha256=certs_sha256,
        embedded_payloads=embedded_payloads,
        dynamic_code_loading=dcl,
        reflection_usage=reflection,
        crypto_usage=crypto,
        runtime_exec=exec_api,
        sms_api=sms_api,
        accessibility_abuse=acc_bind or dex_acc,
        device_admin_bind=admin_bind,
        packer_suspected=packer_suspected,
        dex_string_count=len(dex_strings),
        indicators=indicators,
        parser_errors=parser_errors,
    )


def analyze_apk_file(path: str | Path) -> StaticApkReport:
    return analyze_apk_bytes(Path(path).read_bytes())
