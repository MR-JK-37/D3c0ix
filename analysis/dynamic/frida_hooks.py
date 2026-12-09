"""Frida instrumentation hook script and Event normalizer for honey_phone."""

from __future__ import annotations

from typing import Any

from shared.events import Event

FRIDA_HOOK_SCRIPT = r"""
Java.perform(function () {
  function emit(hook, target, detail) {
    send({ hook: hook, target: target || "", detail: detail || "" });
  }

  // 1. Dynamic code loading
  try {
    var DCL = Java.use("dalvik.system.DexClassLoader");
    DCL.$init.implementation = function (dexPath, optDir, libPath, parent) {
      emit("dex_class_loader", dexPath, "DexClassLoader init");
      return this.$init(dexPath, optDir, libPath, parent);
    };
  } catch (e) {}

  // 2. SMS operations
  try {
    var Sms = Java.use("android.telephony.SmsManager");
    Sms.sendTextMessage.overload(
      "java.lang.String", "java.lang.String", "java.lang.String",
      "android.app.PendingIntent", "android.app.PendingIntent"
    ).implementation = function (dst, sc, text, si, di) {
      emit("sms_send", dst, "len=" + (text ? text.length : 0));
      return this.sendTextMessage(dst, sc, text, si, di);
    };
  } catch (e) {}

  // 3. Accessibility service events
  try {
    var Acc = Java.use("android.accessibilityservice.AccessibilityService");
    Acc.performGlobalAction.implementation = function (action) {
      emit("accessibility_action", String(action), "performGlobalAction");
      return this.performGlobalAction(action);
    };
  } catch (e) {}

  // 4. Network / URL connections
  try {
    var URL = Java.use("java.net.URL");
    URL.openConnection.overload().implementation = function () {
      emit("network_connect", this.toString(), "URL.openConnection");
      return this.openConnection();
    };
  } catch (e) {}

  // 5. Crypto operations
  try {
    var Cipher = Java.use("javax.crypto.Cipher");
    Cipher.getInstance.overload("java.lang.String").implementation = function (algo) {
      emit("crypto_cipher", algo, "Cipher.getInstance");
      return this.getInstance(algo);
    };
  } catch (e) {}

  // 6. Reflection
  try {
    var Cls = Java.use("java.lang.Class");
    Cls.forName.overload("java.lang.String").implementation = function (name) {
      if (name.indexOf("android.") === 0 || name.indexOf("dalvik.") === 0) {
        emit("reflection_class_load", name, "Class.forName");
      }
      return this.forName(name);
    };
  } catch (e) {}

  // 7. Camera / Microphone
  try {
    var AudioRec = Java.use("android.media.AudioRecord");
    AudioRec.startRecording.overload().implementation = function () {
      emit("mic_record_start", "AudioRecord", "startRecording");
      return this.startRecording();
    };
  } catch (e) {}

  // 8. File & Package ops
  try {
    var FileCls = Java.use("java.io.File");
    FileCls.delete.implementation = function () {
      emit("file_delete", this.getAbsolutePath(), "File.delete");
      return this.delete();
    };
  } catch (e) {}
});
"""


def normalize_frida_message(
    msg: dict[str, Any],
    *,
    session_id: str,
    source: str = "honey_phone",
) -> Event:
    """Convert a Frida `send(...)` payload dict into a structured D3c0ix Event."""
    raw_payload = msg.get("payload")
    payload: dict[str, Any] = raw_payload if isinstance(raw_payload, dict) else msg
    hook = str(payload.get("hook", "frida_unknown"))
    target = str(payload.get("target", ""))
    detail = str(payload.get("detail", ""))
    return Event.from_raw_payload(
        session_id=session_id,
        source=source,
        service="honey_phone",
        action=f"frida_{hook}",
        target=target,
        raw_payload=detail,
        labels={"instrumentation": "frida", "hook": hook},
    )

