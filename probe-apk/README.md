# Zero-Permission Probe APK (`DET-03`)

Minimal Android probe application with **zero `<uses-permission>` declarations** used to validate exported components and ContentProviders from a real unprivileged third-party app UID (unlike `adb shell`, which runs as `uid=2000`).

## Build

Requires Android SDK + Gradle:

```bash
gradle assembleDebug
```

## Invocation

```bash
adb shell am start -n dev.starcy.probe/.ProbeActivity \
  --es kind provider \
  --es target com.example.app.provider \
  --esa paths "/,/public,/private"
adb logcat -d -s ZeroPermProbe
```

Only when **all** declared paths and operations (`query`, `insert`, `update`, `delete`, `openFile`, `call`) return `DENIED_SECURITY_EXCEPTION` should a probe be emitted with status `PROBE_APK_ALL_PATHS_DENIED`, which allows `combined` to transition a static finding to `RefutedAtRuntime`.
