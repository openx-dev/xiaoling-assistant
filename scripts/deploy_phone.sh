#!/bin/bash
# Build the on-device V7.0.0 Muse×Grok engine + signed Android release APK and deploy to StepX Neo.
set -e
cd "$(dirname "$0")/.."

if [ -z "$DEV" ]; then
  DEV="$(adb devices | awk 'NR>1 && $2=="device" && $1 !~ /^emulator-/ {print $1; exit}')"
fi
if [ -z "$DEV" ]; then
  echo "No physical Android device connected via adb" >&2
  exit 1
fi
echo "Target phone: $DEV"

gofmt -w internal cmd
go vet ./...
go test ./... >/dev/null
mkdir -p dist
GOOS=linux GOARCH=arm64 CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o dist/musegrokd ./cmd/musegrokd
cp dist/musegrokd android-app/app/src/main/jniLibs/arm64-v8a/libmusegrokd.so

(cd android-app && ./gradlew assembleRelease --no-daemon -q)
cp android-app/app/build/outputs/apk/release/app-release.apk XiaoLing_v7.0_release.apk
cp XiaoLing_v7.0_release.apk dist/XiaoLing_v7.0_release.apk

adb -s "$DEV" install -r XiaoLing_v7.0_release.apk
adb -s "$DEV" shell "cmd deviceidle whitelist +com.musegrok.localnode >/dev/null 2>&1; pm grant com.musegrok.localnode android.permission.POST_NOTIFICATIONS 2>/dev/null; pm grant com.musegrok.localnode android.permission.RECORD_AUDIO 2>/dev/null; appops set com.musegrok.localnode GET_INSTALLED_APPS allow 2>/dev/null; appops set com.musegrok.localnode RUN_IN_BACKGROUND allow 2>/dev/null; appops set com.musegrok.localnode RUN_ANY_IN_BACKGROUND allow 2>/dev/null; am start -n com.musegrok.localnode/.MainActivity; true" >/dev/null

adb -s "$DEV" forward tcp:18765 tcp:18765 >/dev/null
for i in $(seq 1 25); do
  if curl -s --noproxy '*' -m 2 "http://127.0.0.1:18765/healthz" | grep -q '"7.0.0"'; then
    echo "XiaoLing V7.0.0 engine online on $DEV!"
    exit 0
  fi
  sleep 1
done
echo "engine did not come up on $DEV" >&2
exit 1
