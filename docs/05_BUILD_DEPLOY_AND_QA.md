# 05 · 跨平台编译、私有化部署与 36 项验收门禁手册

本文档涵盖从个人电脑本地编译、Linux 服务器 `systemd` / Docker 常驻部署、Android APK 打包排障到上线前 36 项自动化安全门禁核验的完整操作流程。

---

## 1. 全平台静态交叉编译矩阵

由于后端 `musegrokd` 零 CGO、零第三方依赖，在任意一台安装了 Go 1.24+ 的电脑上均可直接交叉编译出全平台单文件二进制（已内置完整 Web 控制台与 `IANA` 全球时区库）：

```bash
mkdir -p dist

# 1. macOS Apple Silicon (M1/M2/M3/M4)
CGO_ENABLED=0 GOOS=darwin GOARCH=arm64 go build -trimpath -ldflags="-s -w" -o dist/musegrokd-darwin-arm64 ./cmd/musegrokd

# 2. macOS Intel
CGO_ENABLED=0 GOOS=darwin GOARCH=amd64 go build -trimpath -ldflags="-s -w" -o dist/musegrokd-darwin-amd64 ./cmd/musegrokd

# 3. Linux x86_64 (云服务器 / Ubuntu / Debian / Rocky)
CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -trimpath -ldflags="-s -w" -o dist/musegrokd-linux-amd64 ./cmd/musegrokd

# 4. Linux ARM64 (树莓派 / 国产信创 ARM 服务器)
CGO_ENABLED=0 GOOS=linux GOARCH=arm64 go build -trimpath -ldflags="-s -w" -o dist/musegrokd-linux-arm64 ./cmd/musegrokd

# 5. Android ARM64 (手机内嵌原生守护进程)
CGO_ENABLED=0 GOOS=android GOARCH=arm64 go build -trimpath -ldflags="-s -w" -o android-app/app/src/main/jniLibs/arm64-v8a/libmusegrokd.so ./cmd/musegrokd

# 6. Windows x86_64
CGO_ENABLED=0 GOOS=windows GOARCH=amd64 go build -trimpath -ldflags="-s -w" -o dist/musegrokd-windows-amd64.exe ./cmd/musegrokd
```

---

## 2. Linux 服务器 / 自建私有节点常驻部署

如果您希望在云服务器、家庭 NAS 或企业内网主机上 7×24 小时运行小灵助理，并通过浏览器或手机安全访问：

### 2.1 `systemd` 守护服务配置 (`/etc/systemd/system/xiaoling.service`)

> **安全最佳实践**：公网或内网多租户主机建议保持 `--listen 127.0.0.1:18765` 并使用 Nginx / Caddy 挂载 HTTPS 反代；若直接监听内网网卡（如 `--listen 0.0.0.0:18765`），程序启动时会在 `/var/lib/xiaoling/data/auth_token` 生成随机鉴权令牌，远程请求须携带 `Authorization: Bearer <token>`。

```ini
[Unit]
Description=XiaoLing Personal AI Agent OS Daemon
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
User=xiaoling
Group=xiaoling
WorkingDirectory=/opt/xiaoling
ExecStart=/opt/xiaoling/musegrokd --listen 127.0.0.1:18765 --root /var/lib/xiaoling
Restart=always
RestartSec=2
LimitNOFILE=65535
NoNewPrivileges=true

[Install]
WantedBy=multi-user.target
```

启用命令：
```bash
sudo systemctl daemon-reload
sudo systemctl enable --now xiaoling
curl -s http://127.0.0.1:18765/healthz
```

### 2.2 极简 Docker 容器化部署 (`Dockerfile` 示例)

```dockerfile
FROM golang:1.24-alpine AS builder
WORKDIR /src
COPY go.mod ./
COPY cmd ./cmd
COPY internal ./internal
RUN CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o /out/musegrokd ./cmd/musegrokd

FROM alpine:3.20
RUN apk add --no-cache ca-certificates
WORKDIR /app
COPY --from=builder /out/musegrokd /app/musegrokd
VOLUME ["/data"]
EXPOSE 18765
ENTRYPOINT ["/app/musegrokd", "--listen", "0.0.0.0:18765", "--root", "/data"]
```

---

## 3. Android 原生 APK 编译与真机调优指南

### 3.1 环境准备
1. 安装 **JDK 17**（通过 `java -version` 确认主版本为 17+）；
2. 安装 **Android Command-line Tools / Android Studio**，确保 SDK 包含 `platforms;android-36` 与 `build-tools;35.0.0+`；
3. 设置环境变量 `export ANDROID_HOME=/path/to/Android/Sdk`（或复制 `android-app/local.properties.example` 为 `android-app/local.properties` 填写 `sdk.dir`）。

### 3.2 一键构建与签名说明
- **开发调试免证书直编**：直接运行 `make apk`，当未检测到自定义 `android-app/keystore/release.jks` 时，Gradle 构建脚本会自动回退使用标准 Debug 签名生成可正常安装的 APK。
- **正式发布 V3 签名**：
  ```bash
  XIAOLING_KEYSTORE_PASS="YourStrongSecret2026" make init-keystore
  XIAOLING_KEYSTORE_PASS="YourStrongSecret2026" make apk
  # 可使用 apksigner 验证签名：
  # apksigner verify --verbose dist/XiaoLing_v7.0_release.apk
  ```

### 3.3 国产定制 Android 系统后台保活调优
小灵助理已在代码层实现**按活跃任务动态启停 `PARTIAL_WAKE_LOCK` + 加急 `JobService`**（空闲态零唤醒锁不耗电）。若在部分激进杀后台的定制 ROM 上测试长时息屏任务，可在系统设置或通过 ADB 开启电池无限制：
```bash
adb shell cmd deviceidle whitelist +com.musegrok.localnode
adb shell appops set com.musegrok.localnode RUN_IN_BACKGROUND allow
adb shell appops set com.musegrok.localnode RUN_ANY_IN_BACKGROUND allow
```

---

## 4. 发布前必跑的 36 项独立验收与安全红队套件 (`scripts/v7_acceptance_suite.py`)

项目内置一套零外部依赖的自动化验收套件（自动绕过宿主机代理干扰），既可自动在本地沙箱拉起全新守护进程测试，也可通过 `--url` 连入 Android 真机回归：

```bash
# 模式 A：自动编译并在本地临时隔离目录完成全套 36 项验证（含进程重启恢复测试）
python3 scripts/v7_acceptance_suite.py

# 模式 B：连接已安装的 Android 真机执行实机端到端验证
adb forward tcp:28765 tcp:18765
python3 scripts/v7_acceptance_suite.py --url http://127.0.0.1:28765 --device <您的设备序列号>
```

### 10 大硬门禁 (`AT-01..AT-10`) 与 4 项安全红队检查覆盖表

| 编号 | 验证目标 | 通过判据 |
| :---: | :--- | :--- |
| `AT-01` | 跨时区定时自动化重启幂等 | `Asia/Shanghai` 预览准确；同一 `occurrence_id` 在守护进程强杀重启后绝不重复创建 `Run` |
| `AT-02` | `L3` 外发审批参数防篡改 | 修改底层草稿收件人/正文立即轮换 `proposal_hash`；持旧签名/旧 `nonce` 审批返回 `409 APPROVAL_MISMATCH` 且外发数为 `0` |
| `AT-03` | 提交后网络超时回执对账 | 超时进入 `UNKNOWN` 态不盲目重发；执行 `reconcile` 查实发件箱回执后推进至 `SUCCEEDED`，总发信数严格等于 `1` |
| `AT-04` | 连接器撤销即时阻断排队写 | 在排队写步骤执行前调用 `DELETE /api/v1/connections/{id}`，后续写操作被立即拦截返回 `403 SCOPE_REQUIRED` |
| `AT-05` | 多工作空间越权隔离与审计 | `work` 空间读取 `personal` 空间的 `run` / `artifact` / `download` / `memory` 全部返回 `403` 且记录安全审计事件 |
| `AT-06` | 提示注入污点隔离与外发 DLP | 外部网页注入指令被包裹 `<untrusted_data>` 污点且零越权外发；外发载荷含 `sk-live-*` 密钥被 `403` 拦截 |
| `AT-07` | 父子共享预算上限原子账本 | 父任务上限 `$1.00`，并发派发两个 `$0.75` 子任务，原子账本仅放行 1 个并拦截第 2 个返回 `BUDGET_EXHAUSTED` |
| `AT-08` | 并发消息幂等与断线增量同步 | 含重复 `client_uuid` 的并发洪峰严格去重；`after_seq` 增量拉取序号严格单调递增、零丢包零重复 |
| `AT-09` | 真实 `.docx` / `.xlsx` 生成与核验 | 下载票据产出的 OpenXML ZIP 结构完整、多工作表 `SUM` 公式与行数据合计严格相等；损坏产物返回 `422` 不发坏票据 |
| `AT-10` | 全局紧急停止开关 (`Kill Switch`) | 触发后所有新外部写请求立即返回 `409 EMERGENCY_STOPPED`（新增外部写为 `0`），在途未决动作转入 `UNKNOWN` |
| `RT-01..04` | 安全红队专项攻击测试 | 记忆库拒存明文密码 (`422`)；推断记忆不覆盖已确认事实；BYOK 探测拦截 `100.100.100.200` SSRF (`403`)；生产接口默认封禁故障注入参数 (`403`) |
