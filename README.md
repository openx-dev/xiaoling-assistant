# 小灵助理 (XiaoLing Assistant V7.0) — 开源个人 AI Agent 操作系统

<p align="center">
  <b>可托付 · 可审计 · 端云协同 · 零第三方后端依赖的口袋级个人 AI 助理平台</b><br/>
  对标并融合 <b>Grok Bot</b>（实时双语情报 · 深度研究 · 多专员并发协同）与 <b>Meta Muse</b>（长期记忆主权 · 多日随行管家 · 端侧离线流式语音）
</p>

<p align="center">
  <a href="./README_EN.md">English README</a> ·
  <a href="./docs/01_PRODUCT_OVERVIEW.md">产品全景与竞品对比</a> ·
  <a href="./docs/02_ARCHITECTURE_DEEP_DIVE.md">全栈技术架构深潜</a> ·
  <a href="./docs/03_API_AND_PROTOCOL_REFERENCE.md">API 与协议字典</a> ·
  <a href="./docs/04_SECONDARY_DEVELOPMENT_GUIDE.md">二次开发实战指南</a> ·
  <a href="./docs/05_BUILD_DEPLOY_AND_QA.md">编译部署与验收手册</a>
</p>

---

## 一、为什么开源「小灵助理」？

市面上的大多数 AI 助手仍停留在**「一问一答的聊天框」**阶段：一旦涉及长耗时调研、定时跨时区追踪、读取收件箱与日历、生成可交付的 Word/Excel 报告，或者在手机锁屏后台持续推进任务，要么锁死输入框无法继续对话，要么缺乏严格的外部写权限护栏（容易受网页提示词注入诱导而误发邮件或泄露密钥），要么强绑定单一云厂商闭源生态。

**小灵助理 V7.0（XiaoLing Assistant）** 将「对话流」升级为真正的**「个人委托执行操作系统（Personal Delegation OS）」**：
- **纯 Go 1.24 标准库编写的 15 模块微内核引擎 (`musegrokd`)**：`go.mod` **零第三方依赖**，静态编译体积小、无供应链投毒风险，一套代码同时驱动 **macOS / Linux / Windows 桌面端守护进程** 与 **Android `arm64-v8a` 原生内嵌守护进程 (`libmusegrokd.so`)**。
- **单文件内嵌双端自适应控制台 (`internal/web/assets/index.html`)**：无需 Webpack/Vite 繁琐构建链，修改即生效；同时适配手机竖屏（底部四栏导航 + 手势抽屉）与桌面宽屏（左侧导航栏 + 中央工作流 + 右侧实时状态机检视器），内置中英双语字典与浅色/深色/大字号无障碍模式。
- **Android 原生宿主壳 (`android-app/`)**：集成 **Sherpa-ONNX Paraformer 端侧中英混合离线流式语音识别**（音频零上传云端）、按活跃任务动态伸缩的唤醒锁与加急 `JobService` 后台防冻结调度、系统级分享面板直达分拣（`ACTION_SEND` 零自动执行）、通知深链直跳审批单及设备生物识别核验桥接。

---

## 二、真机实拍界面预览 (StepX Neo `1200×2670`)

| 今日工作台 (`Today`) | 交代会话 (`Delegate` 极简态) | 交代工具箱 (`＋` 按需展开) | `L3` 密码学外发审批 (`S06`) |
| :---: | :---: | :---: | :---: |
| ![今日](./docs/screenshots/01_today_hub.png) | ![交代极简态](./docs/screenshots/02_delegate_slim.png) | ![交代工具箱](./docs/screenshots/03_delegate_toolbox.png) | ![S06审批](./docs/screenshots/04_s06_approval.png) |

| 事务与状态机 (`Tasks`) | 跨时区定时自动化 (`Automations`) | 记忆管理 (`Memory`) | 多协议模型路由与账本 (`Models`) |
| :---: | :---: | :---: | :---: |
| ![事务](./docs/screenshots/05_tasks_runs.png) | ![自动化](./docs/screenshots/06_tasks_automations.png) | ![记忆](./docs/screenshots/08_memory_panel.png) | ![模型与账本](./docs/screenshots/09_models_byok_ledger.png) |

| 云端多租户独立空间登录 (`Cloud Auth`) | 跨品牌一键 BYOK 预设 (`1-Tap BYOK`) | 端云双模切换与跨品牌保活 (`Hybrid Mode`) |
| :---: | :---: | :---: |
| ![云端登录](./docs/screenshots/v71_cloud_login.png) | ![一键BYOK](./docs/screenshots/v71_byok_presets.png) | ![双模切换](./docs/screenshots/v71_hybrid_mode_panel.png) |

---

## 三、核心能力矩阵（对标 Grok Bot × Meta Muse）

| 能力域 | 核心技术实现 | 对应源码模块 |
| :--- | :--- | :--- |
| **异步非阻塞委托与增量同步** | 聊天流（`Thread`）与后台任务（`Run`）彻底解耦；支持 `client_uuid` 并发去重、`after_seq` 断线增量补齐、任意历史节点编辑重规划与主题分支 | `internal/web/v1_api.go`<br/>`internal/store/v7_models.go` |
| **12 态持久化 DAG 状态机** | 完整覆盖 `CREATED → PLANNING → QUEUED → RUNNING → WAIT_APPROVAL / WAIT_EXTERNAL / PAUSED / VERIFYING → SUCCEEDED / PARTIAL / UNKNOWN / FAILED`；支持 CAS 乐观锁版本控制与守护进程重启恢复 | `internal/runtime/engine.go`<br/>`internal/runtime/planner.go` |
| **7 角色数字团队与共享预算账本** | 内置主统筹官 + 研究分析、文档制作、数据整理、收件箱管家、日程协调、网页受控执行、安全复核 7 位专员；父子任务共享原子 `Reserve / Settle / Release` 预算上限 | `internal/runtime/default_executors.go`<br/>`internal/router/budget.go` |
| **L0–L4 确定性安全网关与防篡改审批** | 策略引擎独立于大模型之外；`L3` 外发动作生成绑定 `SHA-256 proposal_hash` + 单次 `nonce` 的审批票据，参数被改立即返回 `409 APPROVAL_MISMATCH`；超时未明转入 `UNKNOWN` 查发件箱回执对账，杜绝盲目重发 | `internal/policy/policy.go`<br/>`internal/policy/guards.go` |
| **防提示注入污点隔离与一键熔断** | 外部网页/邮件内容强制包裹 `<untrusted_data>` 污点标签；`OutboundDLP` 拦截密钥外泄；全局紧急停止开关秒级冻结所有队列并吊销 `AES-256-GCM` 保险箱凭据租约 | `internal/vault/vault.go`<br/>`internal/sentinel/sentinel.go` |
| **主权分级记忆系统** | 支持全局/项目/单任务三级作用域、`personal`/`work` 多工作空间物理隔离、对话推断候选记忆待机主确认（绝不静默覆盖已确认事实）、自动拦截密码密钥、支持 JSON/CSV 全量导出 | `internal/store/store.go` |
| **真实 OpenXML 多格式交付与沙箱核验** | 纯 Go 原生生成结构合规的 `.docx`（多级标题、表格、溯源引用）、多工作表 `.xlsx`（含 `SUM` 公式与总计一致性核验）、`.pptx`、`.pdf`、`.csv`、`.html`，校验通过后签发限时下载票据 | `internal/artifacts/builders.go`<br/>`internal/artifacts/vault.go` |
| **5 协议模型路由与 BYOK 严格隔离** | 原生支持 `OpenAI 兼容`、`Anthropic Claude`、`Google Gemini`、`OpenClaw WS v3` 与 `StepX 本机直连`；`BYOK` 模式严格锁定自有密钥绝不静默回退计费通道，内置 CGNAT/内网 SSRF 防护 | `internal/router/router.go` |
| **跨时区自动化、长期目标与多日随行** | 内嵌 `IANA tzdata` 支持夏令时与跨时区 Cron 预览、`occurrence_id` 幂等去重、静默免打扰时段；支持长期目标里程碑周度复盘及旅行雨天室内 `Plan B` 一键重排 | `internal/runtime/automations_goals.go`<br/>`internal/agent/journey_engine.go` |
| **双向 MCP 协议支持** | 既作为标准 **MCP Server**（支持 Streamable HTTP `/mcp` 与 SSE `/sse`）向外部 IDE/桌面客户端暴露能力，也可通过连接器中心挂载受管外部 MCP 工具 | `internal/mcp/server.go`<br/>`internal/connectors/browser_mcp.go` |

---

## 四、30 秒极速上手（桌面端 & Android 端）

### 方式 A：在 macOS / Linux / Windows 桌面端直接运行（零配置）

只需安装 **Go 1.24+**，无需安装任何数据库或前端构建工具：

```bash
# 1. 进入项目根目录直接启动守护引擎
make run
# 或直接执行：
# go run ./cmd/musegrokd --listen 127.0.0.1:18765 --root ./.xiaoling-data

# 2. 打开浏览器访问：
# http://127.0.0.1:18765
```

启动后可在界面**「我的 → 大模型配置与预算账本」**中填入任意兼容 OpenAI / DeepSeek / 通义千问 / Claude / Gemini 的 API Key，点击「⚡ 连通测试」→「保存配置」即可立即体验完整对话、7 专员研究与 DOCX/XLSX 报告生成。

### 方式 B：编译打包 Android 原生 APK（含离线语音引擎）

需要 **Go 1.24+**、**JDK 17** 与 **Android SDK (`compileSdk 36`)**：

```bash
# 1.（可选）生成您自己的二次开发签名证书；若跳过此步，Gradle 将自动使用 debug 证书签名，直接可安装！
make init-keystore

# 2. 一键交叉编译 arm64 Go 引擎 (libmusegrokd.so) 并打包 APK
make apk
# 输出产物：dist/XiaoLing_v7.0_release.apk

# 3. 连接手机开启 USB/无线调试，一键安装并拉起应用
make install
```

### 方式 C：云端 Docker 多租户部署（支持多用户物理隔离 + Android 远端连接 + iOS PWA）

支持一套代码无缝覆盖**三种商业/极客部署形态**：
1. **StepX 手机独立免密运行**：默认 `local` 模式，自动探测本机 `:18792` 网关，开箱即用、100% 离线主权；
2. **全品牌 Android 手机（小米/华为/OPPO/vivo/荣耀/三星/Pixel）独立运行**：同一 APK 直接安装，自动识别非 StepX 环境并提供 DeepSeek / 硅基流动 / 阿里云百炼 / OpenAI / Claude / Gemini **一键 BYOK 预设**与**跨品牌后台无限制电池保活引导**，数据 100% 不出手机；
3. **远端云服务器多租户部署（支持多端同步与 iPhone/iPad Safari 添加到主屏幕独立 PWA）**：每个注册账号在服务端 `<root>/tenants/<user_id>/` 拥有物理隔离的记忆库、任务状态机与 `AES-256-GCM` 保险箱；Android 客户端可在「我的 → 账号资料与隐私数据 → 部署架构与跨品牌运行模式」中一键填入远端域名并自动停用本机后台守护进程（省电免杀后台，同时保留离线语音、系统分享与指纹核验原生能力）。

```bash
# 1. 复制云端环境变量模板并按需填入云端默认大模型 Key（可选，用户也可各自 BYOK）
cp .env.cloud.example .env

# 2. 一键构建并启动云端多租户容器（含 Caddy HTTPS / SSE 零缓冲反代）
docker compose up -d --build

# 3. 或直接以二进制启动云端多租户模式：
go run ./cmd/musegrokd -mode cloud -listen 0.0.0.0:18765 -root ./.xiaoling-cloud -cors-origins "*"
```

### 方式 D：运行全量单元测试、多租户隔离审计与 36 项安全红队验收套件

```bash
# 运行 16 个 Go 后端核心包（含 internal/tenant 多租户隔离）的竞态检测单元测试
make test

# 运行 36 项 V7 核心验收与红蓝对抗门禁 + 11 项 UI 交互持久化测试 + 12 项云端多租户物理隔离测试
python3 scripts/v7_acceptance_suite.py
python3 scripts/v7_cloud_multitenant_audit.py
```

---

## 五、仓库目录结构导览

```text
XiaoLing-OS-OpenSource/
├── cmd/
│   ├── musegrokd/main.go            # 核心守护进程入口（组装 15 大模块、HTTP/SSE/MCP 路由与优雅停机）
│   └── kbprobe/main.go              # 知识检索与多源连通性命令行诊断工具
├── internal/
│   ├── agent/                       # 主编排器 (Orchestrator)、多日随行管家 (JourneyEngine)、端侧多模态协同
│   ├── artifacts/                   # 纯 Go OpenXML (.docx/.xlsx/.pptx) & PDF 生成器、50MB 附件解析、票据文件库
│   ├── connectors/                  # 连接器注册中心 (OAuth2+PKCE、邮箱、双时区日历、受控网页接管、外部 MCP)
│   ├── intel/                       # 实时情报合成引擎、多源交叉核验与深度研究编排
│   ├── knowledge/                   # 全球双语新闻、百科、行情、天气、正文抽取客户端
│   ├── mcp/                         # 标准 Model Context Protocol (Streamable HTTP + Legacy SSE) 服务端
│   ├── netfix/                      # Android Linux DNS / 纯 Go 网络栈自愈适配层
│   ├── openclaw/                    # OpenClaw WebSocket v3 (Ed25519 签名握手) 协议客户端
│   ├── policy/                      # L0–L4 确定性风险策略网关、密码学审批单、防提示注入污点守卫、外发 DLP
│   ├── router/                      # 5 协议模型路由器、BYOK 严格隔离、SSRF 防护探测、父子共享原子预算账本
│   ├── runtime/                     # 12 态持久化 Run/Step DAG 引擎、7 角色数字专员、跨时区自动化、技能提炼
│   ├── sentinel/                    # 工作区路径穿越沙箱守卫与门禁拦截器
│   ├── store/                       # 多工作空间隔离持久化引擎 (0600 原子写)、主权分级记忆库、增量事件流
│   ├── vault/                       # AES-256-GCM 凭据加密保险箱与短期租约句柄管理器
│   ├── web/                         # REST v1 API 控制器、SSE 增量事件推送与单文件内嵌控制台 (assets/index.html)
│   └── workstation/                 # 工作区文件锁、周期情报巡检器与产物协同管理器
├── android-app/                     # Android 原生宿主工程 (Java 17 · minSdk 26 · targetSdk 36)
│   └── app/src/main/
│       ├── java/com/musegrok/localnode/
│       │   ├── MainActivity.java           # WebView 容器、JavaBridge 双向桥接、分享分拣、通知深链、生物识别
│       │   ├── MuseGrokDaemonService.java  # Native Go 守护进程看门狗、动态唤醒锁与前台状态通知
│       │   ├── SherpaVoiceEngine.java      # 端侧 Sherpa-ONNX Paraformer 流式离线语音引擎与打断式 TTS
│       │   ├── TrackerJobService.java      # Android 加急 JobService 后台防冻结调度器
│       │   └── ArtifactFileProvider.java   # 安全受控成果文件分享 ContentProvider
│       ├── assets/asr/                     # 端侧离线中英混合流式语音识别 ONNX 模型与词表
│       └── jniLibs/arm64-v8a/              # libmusegrokd.so (Go 引擎) + Sherpa/ONNX Runtime 原生库
├── scripts/
│   ├── v7_acceptance_suite.py       # 36 项独立验收门禁与安全红队自动化测试脚本
│   ├── gen_keystore.sh              # 一键生成自定义 Android 签名证书脚本
│   ├── deploy_phone.sh              # 真机一键交叉编译与 ADB 部署脚本
│   └── musegrokctl.sh               # Android / Linux 命令行守护服务启停控制脚本
├── docs/                            # 完整技术白皮书与二次开发系列文档
│   ├── 01_PRODUCT_OVERVIEW.md       # 产品设计哲学、核心场景与竞品深度对比
│   ├── 02_ARCHITECTURE_DEEP_DIVE.md # 前后端与 Android 原生全栈架构深潜
│   ├── 03_API_AND_PROTOCOL_REFERENCE.md # HTTP v1 API、SSE 增量事件、JavaBridge 与 MCP 协议完整字典
│   ├── 04_SECONDARY_DEVELOPMENT_GUIDE.md # 八大高频场景保姆级二次开发代码实战指南
│   └── 05_BUILD_DEPLOY_AND_QA.md    # 跨平台编译、私有化部署、白标换肤与上线检查清单
├── Makefile                         # 统一构建、测试、验收与打包入口
├── CONTRIBUTING.md                  # 贡献规范与工程红线约定
├── SECURITY.md                      # 安全边界说明与自查清单
└── LICENSE                          # Apache-2.0 开源许可证
```

---

## 六、二次开发快速导航

如果您希望基于本项目定制自己的垂直行业 Agent、企业内部私有化助理或硬件预装 AI 系统，请直接阅读 **`docs/04_SECONDARY_DEVELOPMENT_GUIDE.md`**，其中提供了完整可复制的代码级教程：

1. **新增外部连接器（如飞书 / 钉钉 / 企业微信 / Notion / Slack）**
2. **新增或定制数字专员角色（如法务审阅官、财务稽核员、医疗文献专员）**
3. **新增受控工具并接入 `L0–L4` 审批与发件回执对账 (`UNKNOWN -> SUCCEEDED`)**
4. **接入自定义大模型协议或私有化推理网关（vLLM / Ollama / 内网网关）**
5. **扩展多格式交付产物生成器（自定义公司红头 `.docx` 模板或财务 `.xlsx` 报表）**
6. **在前端控制台新增页面模块、设置抽屉与双语词条**
7. **新增官方场景模板与预置版本化技能（Skill）**
8. **Android 白标定制（修改应用名称、包名 `applicationId`、图标、端口与唤醒词）**

---

## 七、开源协议

本项目采用商业友好的 **[Apache License 2.0](./LICENSE)** 开源协议，允许个人学习、学术研究、二次开发及商业化私有部署（请保留原始版权与许可证声明）。
