# ==============================================================================
# XiaoLing Assistant (小灵助理 V7.0) — Unified Open-Source Build & Dev Makefile
# Pure Go 1.24 Standard Library Backend + Embedded Web Console + Android Host
# ==============================================================================

SHELL := /bin/bash
APP_NAME := musegrokd
LISTEN_ADDR ?= 127.0.0.1:18765
DATA_ROOT ?= ./.xiaoling-data
DIST_DIR := dist
ANDROID_JNI_SO := android-app/app/src/main/jniLibs/arm64-v8a/libmusegrokd.so

.PHONY: help run build build-android-so apk install test vet qa-suite init-keystore clean

help:
	@echo "======================================================================"
	@echo " 小灵助理 (XiaoLing Assistant V7.0) — 开发者常用命令"
	@echo "======================================================================"
	@echo "  make run               在桌面端 (macOS/Linux/Windows) 直接启动守护引擎与 Web 控制台"
	@echo "  make build             编译当前宿主机可执行文件 ($(DIST_DIR)/$(APP_NAME))"
	@echo "  make test              运行全量 15 个 Go 核心包竞态测试与静态检查"
	@echo "  make qa-suite          启动沙箱守护进程并执行 36 项端到端验收与安全红队测试"
	@echo "  make build-android-so  交叉编译 Android arm64 内嵌引擎 (libmusegrokd.so)"
	@echo "  make init-keystore     一键生成二次开发/白标自定义 Android 签名证书"
	@echo "  make apk               交叉编译 Go 引擎并打包 Android 安装包 (自动兼容无证书环境)"
	@echo "  make install           编译 APK 并通过 adb 一键安装部署到已连接的 Android 真机"
	@echo "  make clean             清理构建产物与本地开发测试目录"
	@echo "======================================================================"

run:
	@echo "🚀 Starting XiaoLing V7.0 on http://$(LISTEN_ADDR) (data: $(DATA_ROOT))"
	go run ./cmd/musegrokd --listen "$(LISTEN_ADDR)" --root "$(DATA_ROOT)"

build:
	@mkdir -p $(DIST_DIR)
	CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o $(DIST_DIR)/$(APP_NAME) ./cmd/musegrokd
	@echo "✓ Built $(DIST_DIR)/$(APP_NAME)"

vet:
	gofmt -s -w cmd internal
	go vet ./...

test: vet
	go test -race -count=1 ./...
	@echo "✓ All 15 Go packages passed race & unit tests"

qa-suite:
	python3 scripts/v7_acceptance_suite.py

build-android-so:
	@mkdir -p $(dir $(ANDROID_JNI_SO))
	CGO_ENABLED=0 GOOS=android GOARCH=arm64 go build -trimpath -ldflags="-s -w" -o $(ANDROID_JNI_SO) ./cmd/musegrokd
	@echo "✓ Cross-compiled arm64 engine -> $(ANDROID_JNI_SO)"

init-keystore:
	chmod +x scripts/gen_keystore.sh
	./scripts/gen_keystore.sh

apk: build-android-so
	@mkdir -p $(DIST_DIR)
	cd android-app && ./gradlew assembleRelease --no-daemon
	cp android-app/app/build/outputs/apk/release/app-release.apk $(DIST_DIR)/XiaoLing_v7.0_release.apk
	@echo "✓ APK ready: $(DIST_DIR)/XiaoLing_v7.0_release.apk"

install: apk
	@DEV="$${DEV:-$$(adb devices | awk 'NR>1 && $$2=="device" {print $$1; exit}')}"; \
	if [ -z "$$DEV" ]; then echo "❌ 未检测到已连接的 Android 设备 (adb devices)" >&2; exit 1; fi; \
	echo "📲 Installing to $$DEV ..."; \
	adb -s "$$DEV" install -r $(DIST_DIR)/XiaoLing_v7.0_release.apk; \
	adb -s "$$DEV" shell am start -n com.musegrok.localnode/.MainActivity

clean:
	rm -rf $(DIST_DIR) .xiaoling-data android-app/build android-app/app/build android-app/.gradle scripts/__pycache__
	@echo "✓ Cleaned build artifacts"
