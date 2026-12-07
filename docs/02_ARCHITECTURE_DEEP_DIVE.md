# 02 · 全栈技术架构深潜 (Architecture Deep Dive)

本文档从系统分层、模块依赖、核心状态机、安全控制面、前端单页架构及 Android 原生宿主机制六个维度，完整拆解小灵助理 V7.0 的工程设计。

---

## 1. 系统总体四层架构图

```mermaid
flowchart TB
    subgraph ClientLayer["一、双端交互与原生宿主层 (Client & Native Host)"]
        WebUI["单文件内嵌双端控制台<br/>internal/web/assets/index.html"]
        AndroidHost["Android 原生壳 com.musegrok.localnode<br/>WebView + JavaBridge + 系统分享/深链"]
        OfflineASR["端侧离线流式语音引擎<br/>Sherpa-ONNX Paraformer + 打断式 TTS"]
        BgGuard["按需防冻结保活调度<br/>MuseGrokDaemonService + Expedited JobService"]
    end

    subgraph APILayer["二、网关与协议接入层 (Gateway & Protocol Plane)"]
        GuardMW["GuardMiddleware<br/>回环免密 / 局域网 Bearer 鉴权 + Origin 校验"]
        RestV1["REST v1 控制器 + SSE 增量事件流<br/>internal/web (console.go / v1_api.go)"]
        MCPServer["标准 MCP Server<br/>internal/mcp (/mcp Streamable HTTP & /sse)"]
    end

    subgraph RuntimeLayer["三、执行与控制微内核层 (Execution & Control Microkernel)"]
        Orchestrator["主对话与意图编排器<br/>internal/agent/orchestrator.go"]
        RunEngine["12 态持久化 DAG 状态机 + 7 专员调度<br/>internal/runtime (engine.go / planner.go)"]
        PolicyGate["L0-L4 确定性风险网关 + 密码学审批 + DLP<br/>internal/policy (policy.go / guards.go)"]
        ModelRouter["5 协议模型路由 + SSRF 防护 + 原子预算账本<br/>internal/router (router.go / budget.go)"]
    end

    subgraph DataToolLayer["四、主权存储与受控工具沙箱层 (Storage & Tool Sandbox)"]
        Store["多空间隔离持久化与主权记忆<br/>internal/store (0600 原子写)"]
        Vault["AES-256-GCM 凭据保险箱<br/>internal/vault"]
        ConnHub["连接器中心 (OAuth2+PKCE / 邮件 / 日历 / 网页接管)<br/>internal/connectors"]
        ArtVault["OpenXML 多格式生成器与票据文件库<br/>internal/artifacts + internal/workstation"]
    end

    WebUI <-->|"HTTP JSON + SSE after_seq"| GuardMW
    AndroidHost <-->|"window.JavaBridge"| WebUI
    AndroidHost --- OfflineASR
    AndroidHost --- BgGuard
    BgGuard -->|"托管拉起 libmusegrokd.so"| GuardMW
    GuardMW --> RestV1
    GuardMW --> MCPServer
    RestV1 --> Orchestrator
    RestV1 --> RunEngine
    Orchestrator --> RunEngine
    RunEngine --> PolicyGate
    RunEngine --> ModelRouter
    RunEngine --> ConnHub
    RunEngine --> ArtVault
    PolicyGate <--> Vault
    ConnHub <--> Vault
    ModelRouter <--> Vault
    RunEngine <--> Store
```

---

## 2. 后端 15 大 Go 标准库模块职责详解

项目后端（`module musegrok-local-linux`）采用 **100% Go 1.24 标准库**构建，在 `cmd/musegrokd/main.go` 中完成显式依赖注入（无隐式全局反射魔法，极易阅读和单元测试）：

| 模块路径 | 核心类型 / 接口 | 关键职责与技术亮点 |
| :--- | :--- | :--- |
| `internal/store` | `store.Engine` | 多工作空间（`personal`/`work`/自定义）隔离存储引擎。采用临时文件 `WriteFile(0600) + fsync + os.Rename` 原子落盘，管理会话（`Thread`/`Message`）、任务（`Run`）、记忆（`MemoryItem`）、候选记忆提案、目标、技能与单调递增事件流（`TimelineEvent`）。 |
| `internal/vault` | `vault.Manager` | 凭据保险箱。首次启动使用 `crypto/rand` 生成 256-bit 主密钥（`0600` 权限），通过 `AES-256-GCM` 加密存储 OAuth Token 与 BYOK API Key，仅向外发放不透明句柄 `credential_handle` 与可即时吊销的短期租约。 |
| `internal/policy` | `policy.Engine` | 独立于大模型的确定性安全控制面。实现 `L0–L4` 动作风险分级、`SHA-256 proposal_hash + revision + nonce` 审批票据签发与消费校验、`<untrusted_data>` 外部输入污点包装、`OutboundDLP` 敏感凭据外发阻断及全局紧急停止（Kill Switch）。 |
| `internal/router` | `router.ModelRouter`<br/>`router.BudgetLedger` | 统一支持 `stepx_builtin`、`openclaw_ws`、`openai`、`anthropic`、`gemini` 五种协议；实现 `BYOK` 零静默计费回退、DNS 解析后逐 IP SSRF 拦截（含 `100.64.0.0/10` CGNAT 元数据网段），以及父子任务共享原子预留/结算/释放（`Reserve/Settle/Release`）预算账本。 |
| `internal/runtime` | `runtime.Engine` | 核心 12 态持久化 DAG 执行引擎。负责将自然语言委托编译为结构化契约 `GoalSpec` 与多步骤执行计划（`EnsureDeliverableSteps`），按步骤并发调度 7 位数字专员、处理 CAS 乐观锁状态流转、驱动 `IANA` 跨时区自动化与提炼参数化版本技能。 |
| `internal/connectors` | `connectors.Hub` | 统一外部连接器平台。实现 OAuth 2.0 + PKCE 授权流、细粒度 `scopes`（`read/draft/create/modify/send/delete`）校验、连接吊销钩子（`RevokeHook`）、带幂等 `action_id` 与发件箱对账的邮件/双时区日历执行器、网页验证码人工接管（`TakeoverSession`）及外部 MCP 桥接。 |
| `internal/artifacts` | `artifacts.Vault` | 纯 Go 原生文档构建与校验沙箱。无需外部 LibreOffice 或 Python 依赖，直接通过 `archive/zip` + `encoding/xml` 生成符合 ECMA-376 OpenXML 规范的 `.docx`、多工作表带 `SUM` 公式核验的 `.xlsx`、`.pptx` 以及 `.pdf`/`.csv`/`.html`，校验通过后发放限时下载 `ticket`。 |
| `internal/agent` | `agent.Orchestrator`<br/>`agent.JourneyEngine` | 对话意图分流器与多日随行引擎。自动识别即时问答、记忆存取、长耗时委托（转交 `runtime.Engine`）与多日旅行/备考随行计划（支持行前清单、预算记账与雨天 `Plan B` 重排）。 |
| `internal/intel` | `intel.Engine` | 实时情报与深度研究聚合器。并发拉取多语种权威信源、执行交叉去重、提取带时间戳的证据引用（`EvidenceRef`），对缺少独立信源的客观数字强制标注「待核实」。 |
| `internal/knowledge` | `knowledge.Client` | 内置百科、全球双语新闻 RSS/API、实时金融行情、天气预报与网页正文干净抽取器。 |
| `internal/workstation`| `workstation.Manager` | 管理隔离工作区文件读写锁（防止多专员并发写同一文件冲突）、绑定 `ConnectorHub` 与 `ArtifactVault`，并运行轻量级周期巡检调度。 |
| `internal/sentinel` | `sentinel.Gatekeeper` | 文件路径规范化校验器（阻断 `../` 符号链接逃逸）与危险命令静态拦截器。 |
| `internal/mcp` | `mcp.Server` | 完整实现 Model Context Protocol 服务端（支持最新 `/mcp` Streamable HTTP JSON-RPC 2.0 与兼容 `/sse` + `/messages`），允许 Cursor / Claude Desktop 等外部客户端安全调用小灵工具。 |
| `internal/openclaw` | `openclaw.Client` | 支持 Ed25519 设备密钥对签名认证的本地网关 WebSocket v3 协议客户端。 |
| `internal/netfix` | `netfix.InitAndroidLinuxNetworking` | 解决 Android Linux 容器下 `/etc/resolv.conf` 缺失导致静态编译 Go 程序 DNS 解析失败的底层痛点，支持从 Android 原生 `ConnectivityManager` 动态同步活跃 DNS 服务器。 |

---

## 3. 核心机制一：12 态持久化 `Run` 状态机与防重复外发对账

所有长耗时或含副作用的委托均作为一等公民 `Run` 持久化存储，具备单调递增的 `Version`（CAS 乐观锁版本号）：

```mermaid
stateDiagram-v2
    [*] --> CREATED
    CREATED --> PLANNING : 编译 GoalSpec 契约
    PLANNING --> QUEUED : 生成 DAG 步骤并预留预算
    QUEUED --> RUNNING : 调度器分配执行槽位
    RUNNING --> WAIT_APPROVAL : 命中 L3 外发策略 (签发 proposal_hash + nonce)
    WAIT_APPROVAL --> RUNNING : 机主核验通过并消费单次票据
    WAIT_APPROVAL --> CANCELLED : 机主拒绝或超时中止
    RUNNING --> WAIT_EXTERNAL : 遇到网页登录/MFA/CAPTCHA (L4 人工接管)
    WAIT_EXTERNAL --> RUNNING : 机主完成验证移交控制权
    RUNNING --> PAUSED : 机主暂停 / 预算耗尽 / 连接器被撤销
    PAUSED --> RUNNING : 机主恢复 / 调高预算 / 重新授权
    RUNNING --> VERIFYING : 外部写已提交，等待回执或产物结构校验
    VERIFYING --> SUCCEEDED : 全部交付物与唯一回执核验通过
    VERIFYING --> PARTIAL : 部分非致命步骤降级完成
    VERIFYING --> UNKNOWN : 提交后网络超时，严禁盲目重发！
    UNKNOWN --> SUCCEEDED : Reconcile 查实发件箱已有回执
    UNKNOWN --> PAUSED : Reconcile 查实未发出，安全退回待命
    RUNNING --> FAILED : 不可恢复错误
```

**为什么 `UNKNOWN` 态对生产级 Agent 至关重要？**
当 Agent 调用 `email.send` 把请求发出后遇到网络断开或网关 `504` 超时，此时邮件可能已经发出，也可能没有发出。普通框架如果做自动重试，会导致给客户连发两封一模一样的邮件；如果直接标失败，又会误导用户以为没发出去。小灵助理遇到此类提交后超时强制转入 **`UNKNOWN`** 态，冻结自动重试，并在界面提供「🔍 核对发送回执」按钮，通过 `action_id`（映射为确定性 `Message-ID`）向发件箱查询真实状态，严格保证 **At-Most-Once / Exactly-Once 外部副作用**。

---

## 4. 核心机制二：前端单文件零构建架构 (`internal/web/assets/index.html`)

为了极致的二开效率与端侧加载速度（首屏解析 `< 80ms`），前端采用**零构建工具链、单文件内嵌架构**：
- **编译期内嵌**：`internal/web/console.go` 通过 `//go:embed assets/index.html` 将整个前端编译进二进制文件；开发时修改 `index.html` 后只需重跑 `make run` 立即生效，无需安装数 GB 的 `node_modules`。
- **响应式双形态自适应 CSS 变量体系**：
  - `< 1180px`（手机与竖屏平板）：启用底部安全区四栏导航（`.bnav`）+ 顶部紧凑空间/语言/主题栏 + 底部模态抽屉（`.sheet`）。
  - `≥ 1180px`（桌面浏览器与横屏大屏）：自动展示左侧固定导航栏（`.rail`）+ 中央流式工作区 + 右侧常驻实时任务检视器（`.inspector`）。
- **零内联 XSS 全局事件委托**：全站超过 70 种交互动作统一采用 `<button data-action="action-name" data-id="...">` 声明，在文件底部单一 `document.addEventListener('click', ...)` 中集中分发；所有动态渲染文本强制经过 `esc()` HTML 实体转义；彻底禁用 `window.confirm` 与内联 `onclick`。
- **断线无感增量同步**：通过 `EventSource('/api/v1/events?stream=1&after_seq=' + state.lastSeq)` 订阅实时状态流；手机切后台或网络闪断重连时，调用 `pollEventsCatchup()` 按 `lastSeq` 增量拉取缺失事件，局部刷新任务进度条与徽标而不闪烁整页。

---

## 5. 核心机制三：Android 原生宿主与端侧离线语音引擎 (`android-app/`)

在 Android 真机上运行时，小灵助理并非套壳远程网页，而是**把整套 Linux/Android `arm64` 守护引擎装进了手机本地应用沙箱**：

1. **二进制免解压执行技巧 (`libmusegrokd.so`)**：
   Android 10+ (`targetSdk >= 29`) 禁止应用从可写数据目录直接 `execve` 二进制文件（`W^X` 安全限制），但允许执行 APK 安装时由系统解压到只读 `nativeLibraryDir` 下的 `.so` 文件。因此构建脚本将 Go 静态编译产物命名为 `jniLibs/arm64-v8a/libmusegrokd.so`（配合 `useLegacyPackaging = true`），由 `MuseGrokDaemonService` 通过 `ProcessBuilder` 直接在本地拉起并附加看门狗自动重启。
2. **动态按需防冻结调度 (`WakeLock + Expedited JobService`)**：
   针对国产定制 Android ROM 锁屏后严苛的进程冻结机制（如 Freezer / Doze）：
   - 当存在活跃后台任务（`active_runs > 0`）时，`MuseGrokDaemonService` 自动申请有界 `PARTIAL_WAKE_LOCK`（`Xiaoling::ActiveRunLease`）并调度 Android 12+ 加急作业 `TrackerJobService`（`setExpedited(true)`），确保锁屏息屏期间调研与定时任务稳定跑完；
   - 一旦任务全部收尾（`active_runs == 0`）或触发全局紧急停止，**0.1 秒内立即释放全部唤醒锁并取消后台作业**，待机零额外耗电。
3. **Sherpa-ONNX Paraformer 端侧流式语音 (`SherpaVoiceEngine.java`)**：
   内置量化后的中英双语混合流式语音识别模型（`assets/asr/model.int8.onnx` + `tokens.txt`），麦克风 PCM 音频流全程在手机本地 NPU/CPU 实时解码并通过 `window.onNativeVoicePartial(text)` 流式上屏，**零音频字节上传云端**，断网飞行模式下依然可流畅语音派活。
