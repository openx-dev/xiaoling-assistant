# 03 · HTTP v1 API、SSE 事件流、JavaBridge 与 MCP 协议完整字典

本文档提供小灵助理 V7.0 前后端通信、原生桥接与外部生态集成的完整接口契约，供二次开发、自定义客户端接入（如 iOS / 小程序 / 桌面插件）或联调排障直接查阅。

---

## 1. 全局请求与鉴权规范

- **默认监听地址**：`http://127.0.0.1:18765`
- **工作空间传递方式**：
  - 请求头：`X-Workspace-ID: personal`（推荐，前端 `apiGet` / `apiPost` 自动注入）
  - 或 URL 查询参数：`?workspace_id=personal`
- **鉴权规则 (`GuardMiddleware`)**：
  - 当客户端来自本机回环（`127.0.0.1` / `::1`）且 `Origin` 为空或同源回环时，免密直通；
  - 当守护进程监听非回环地址（如局域网 `0.0.0.0:18765`）时，所有请求必须携带启动时生成的 `Authorization: Bearer <token>`（位于 `<root>/data/auth_token`）。
- **统一错误响应信封**：
  所有 `4xx / 5xx` 错误均返回标准化结构，前端可直接展示 `display_message` 与 `remediation` 修复建议：
  ```json
  {
    "error": {
      "code": "APPROVAL_MISMATCH",
      "display_message": "APPROVAL_MISMATCH: proposal_hash, revision, or nonce does not match",
      "retryable": false,
      "trace_id": "trc_9a18f204e1b2",
      "remediation": "Reload the latest approval proposal and confirm updated parameters"
    }
  }
  ```

### 标准错误码速查表

| HTTP 状态码 | `error.code` | 触发场景说明 |
| :---: | :--- | :--- |
| `400` | `INVALID_INPUT` / `ATTACHMENT_PARSE_FAILED` | 参数缺失、附件超过 50MB 或损坏无法解析 |
| `402` | `BUDGET_EXHAUSTED` | 单任务或父子共享预算池额度不足（原子账本拦截） |
| `403` | `FORBIDDEN` | 跨工作空间越权访问他人的 `run_id` / `artifact_id` / `memory_id` |
| `403` | `SCOPE_REQUIRED` | 连接器未连接、已被撤销或缺少对应细粒度权限（如仅有 `read` 无 `send`） |
| `403` | `POLICY_DENIED` | 命中 SSRF 防护（如探测内网/云元数据 IP）、外发 DLP 检出明文密钥等 |
| `409` | `APPROVAL_MISMATCH` | 审批单底层参数已变更导致 `proposal_hash` 不匹配，或单次 `nonce` 已被使用 |
| `409` | `CAS_CONFLICT` | 状态机并发控制 `expected_version` 与当前 `Run.Version` 不一致 |
| `409` | `EMERGENCY_STOPPED` | 全局紧急停止开关处于激活态，拒绝一切外部写操作与新队列派发 |
| `410` | `APPROVAL_EXPIRED` | 审批单或成果文件下载票据（`ticket`）已过期 |
| `422` | `SECRET_REJECTED` | 尝试向记忆库写入密码、API Key、私钥、验证码等敏感凭据（`MEM-02`） |
| `422` | `ARTIFACT_INVALID` | 生成的 `.docx`/`.xlsx` 未通过 ZIP/XML 结构校验或数值合计校验（`AT-09`） |

---

## 2. REST `/api/v1/*` 核心接口字典

### 2.1 系统健康、资料、空间与隐私主权

| 方法 | 路径 | 功能与核心参数 |
| :---: | :--- | :--- |
| `GET` | `/healthz` | 返回引擎健康度：`version`、`build_id`、`pid`、`uptime`、`active_runs`、`arch` |
| `GET / POST` | `/api/v1/profile` | 读取或更新用户称呼、`timezone`（如 `Asia/Shanghai`，变更时返回受影响的定时自动化数量）及隐私开关（`allow_training`、`allow_telemetry`、`allow_proactive`） |
| `POST` | `/api/v1/onboarding` | 完成零权限三步入驻设置：`{"nickname":"机主","timezone":"Asia/Shanghai"}` |
| `GET / POST` | `/api/v1/workspaces` | 列出隔离工作空间或新建空间：`{"id":"side_project","name":"副业空间"}` |
| `POST` | `/api/v1/workspaces/switch` | 切换当前默认活跃空间：`{"workspace_id":"work"}` |
| `GET / DELETE` | `/api/v1/sessions` | 查看活跃设备会话或吊销指定 `session_id` |
| `GET` | `/api/v1/privacy/export` | 一键打包导出当前空间全量个人数据（传 `?download=1` 直接返回 `Content-Disposition: attachment` 标准 JSON 备份文件流） |
| `POST` | `/api/v1/privacy/wipe` | 彻底销毁凭据保险箱与指定空间数据（不可逆，需二次确认标记） |

### 2.2 今日工作台、简报与通知中心

| 方法 | 路径 | 功能与核心参数 |
| :---: | :--- | :--- |
| `GET` | `/api/v1/today` | 聚合返回置顶待审批单 `pending_approvals`、待人工接管单 `pending_takeovers`、今日简报 `briefing`、推进中任务 `active_runs`、主动建议 `suggestions` 及未读通知数 |
| `POST` | `/api/v1/briefing/generate` | 结合当前 `IANA` 时区交叉核验日历冲突、收件箱待办与里程碑，生成带可点击溯源引用的今日简报 |
| `GET` | `/api/v1/notifications` | 按分类（`all` / `approval` / `run` / `goal`）获取通知列表 |
| `POST` | `/api/v1/notifications/read` | 标记单条或全部通知已读 |

### 2.3 异步会话、分支、附件与增量事件流

| 方法 | 路径 | 功能与核心参数 |
| :---: | :--- | :--- |
| `GET / POST` | `/api/v1/threads` | 获取会话列表及关联 `linked_runs`，或新建委托会话 |
| `POST` | `/api/v1/threads/branch` | 从任意历史消息序号分叉出独立新会话：`{"source_thread_id":"main","from_seq":12,"title":"备选方案分支"}` |
| `POST` | `/api/v1/messages` | **核心非阻塞消息/委托发送接口**。请求体：`{"thread_id":"main","client_uuid":"幂等UUID","content":"指令内容","mode":"auto|deep|council","attachments":[...]}`。相同 `client_uuid` 并发重试严格幂等返回同一 `message_id` |
| `PATCH` | `/api/v1/messages/{id}` | 编辑历史消息并触发后续任务重新规划：`{"content":"修订后的新要求"}` |
| `POST` | `/api/v1/attachments` | 上传最大 `50MB` 的文档/表格/图片（支持 `multipart/form-data` 或 JSON Base64），自动执行文本与表头结构抽取 |
| `GET` | `/api/v1/events` | • 轮询补齐：`/api/v1/events?after_seq=120` 返回 `seq > 120` 的严格单调递增增量事件<br/>• 实时流式：`/api/v1/events?stream=1&after_seq=120` 建立 `text/event-stream` SSE 推送 |

### 2.4 12 态 `Run` 任务中心与 7 角色数字专员

| 方法 | 路径 | 功能与核心参数 |
| :---: | :--- | :--- |
| `GET / POST` | `/api/v1/runs` | 查询任务列表，或直接创建结构化任务（支持传入 `goal`、`max_budget`、`deliverables`、`parent_run_id`、`action_proposal`） |
| `GET` | `/api/v1/runs/{id}` | 获取任务完整快照：12 态状态、CAS `version`、`goal_spec`、DAG `plan` 步骤、子专员任务 `sub_runs`、交付产物 `artifacts`、外部回执 `receipts` 与引用记忆 |
| `POST` | `/api/v1/runs/{id}/control` | 状态机控制指令：`{"action":"pause|resume|cancel|retry|reconcile","expected_version":3}` |
| `PATCH` | `/api/v1/runs/{id}/contract` | 在线调整任务契约（目标说明、预算上限 `max_budget`、交付格式） |
| `POST` | `/api/v1/runs/{id}/rate` | 提交 1–5 星任务满意度评价：`{"rating":5}` |
| `GET / POST` | `/api/v1/agents` | 获取内置 7 位数字专员与自定义专员列表，或新增自定义角色专员 |
| `PATCH` | `/api/v1/agents/{id}` | 启用/停用某个专员或调整其工具白名单 |

### 2.5 `L0–L4` 策略网关、密码学审批、网页人工接管与紧急熔断

| 方法 | 路径 | 功能与核心参数 |
| :---: | :--- | :--- |
| `GET` | `/api/v1/approvals` | 查询待处理或历史审批单 |
| `PATCH` | `/api/v1/approvals/{id}` | 修改待发草稿参数（收件人、主题、正文），服务端自动重算并轮换 `proposal_hash`、`nonce` 与 `revision` |
| `POST` | `/api/v1/approvals/{id}/decide` | **提交密码学绑定审批决议**：`{"decision":"approve|reject","proposal_hash":"sha256:...","nonce":"...","revision":1}` |
| `GET` | `/api/v1/takeovers` | 查询需机主人工完成登录/验证码的 `L4` 接管工单（敏感字段自动脱敏） |
| `POST` | `/api/v1/takeovers/{id}/complete`| 机主完成验证后移交控制权继续执行：`{"resolution":"completed","note":"已登录"}` |
| `GET / POST / DELETE` | `/api/v1/grants` | 管理仅限 `L1/L2` 低风险动作的限时/限次常驻授权许可 |
| `POST` | `/api/v1/security/emergency-stop` | **触发全局紧急停止**：冻结队列、吊销保险箱租约，将已在途外部动作置为 `UNKNOWN` |
| `GET` | `/api/v1/audit` | 查询安全审计日志（支持 `?format=json|csv` 导出脱敏审计报表） |

### 2.6 主权记忆、定时自动化、长期目标、技能库与文件模型

| 方法 | 路径 | 功能与核心参数 |
| :---: | :--- | :--- |
| `GET / POST` | `/api/v1/memories` | 按分类（`preference/fact/project/rule/relation`）与关键词检索记忆，或新增确认记忆（含敏感密钥拦截） |
| `GET` | `/api/v1/memories/proposals` | 获取从对话中推断出的待确认候选记忆列表 |
| `POST` | `/api/v1/memories/proposals/{id}` | 确认入库或忽略候选记忆：`{"decision":"accept|reject"}` |
| `GET` | `/api/v1/memories/export` | 导出全量记忆（`?format=json|csv`） |
| `GET / POST` | `/api/v1/automations` | 创建定时或边沿监控自动化（传入 `"preview_only": true` 可在不落盘情况下计算指定 `IANA` 时区的下次触发时间 `next_at`） |
| `POST` | `/api/v1/automations/{id}/trigger`| 立即触发一次自动化规则（按确定性 `occurrence_id` 幂等保护） |
| `GET / POST` | `/api/v1/goals` | 管理带可验证里程碑的长期目标，支持 `/api/v1/goals/{id}/review` 生成周度复盘 |
| `GET / POST` | `/api/v1/skills` | 查询版本化技能列表，支持 `/api/v1/skills/extract-from-run` 从已完成任务脱敏提炼技能及 `/dry-run` 沙箱干跑 |
| `GET / POST` | `/api/v1/artifacts` | 生成或列出多格式交付文件；`GET /api/v1/artifacts/{id}` 实时调用 `ParseAttachment` 返回 `parsed.sheets`（XLSX 行列数据）、`parsed.sections`（DOCX/PPTX/PDF 章节）与 `preview_text` 供前端真预览渲染；通过 `/api/v1/artifacts/{id}/download` 支持票据下载与同空间机主过期票据自动容错（含 RFC 5987 中文文件名编码） |
| `GET / POST` | `/api/v1/models` | 查询或保存大模型部署模式（`stepx_local/hosted_auto/byok/self_hosted_runner`）与协议参数 |
| `POST` | `/api/v1/models/probe` | 执行带 SSRF 防护的模型连通性安全探测 |
| `GET` | `/api/v1/usage/ledger` | 查询父子任务原子预算预留与实际结算账本明细 |

---

## 3. Android WebView 双向桥接协议 (`window.JavaBridge`)

当运行在 Android 宿主壳内时，`MainActivity.java` 向 WebView 注入 `window.JavaBridge`（同时兼容别名 `window.XiaolingNative`）：

### 3.1 前端调用原生 (`JS -> Native`)
- `JavaBridge.startVoiceRecording(continuous, bilingual)`：启动端侧 Sherpa-ONNX 离线流式语音识别。
- `JavaBridge.stopVoiceRecording()` / `JavaBridge.cancelVoiceRecording()`：结束识别返回最终文本或取消录音。
- `JavaBridge.hasNativeTts()` / `JavaBridge.speak(text, rate, pitch)` / `JavaBridge.stopSpeak()`：调用系统低延迟语音合成播报并支持随时打断。
- `JavaBridge.requestDeviceCredential(title, subtitle, callbackId)`：在高风险 `L3` 审批放行前唤起手机指纹/面容/锁屏密码核验。
- `JavaBridge.notifyRunState(activeRunCount)`：通知原生后台服务动态获取或释放 `PARTIAL_WAKE_LOCK` 与加急 `JobService`。
- `JavaBridge.downloadFromDaemon(urlOrPath, filenameHint, openAfterSave)`：从本机 `127.0.0.1:18765` 安全拉取交付文件或导出数据，通过 `MediaStore.Downloads` 免存储权限直存手机系统公共目录 `Download/XiaoLing/<文件名>`；当 `openAfterSave=true` 时自动调起外部 Office/文档应用查看（无对应查看器时自动回退系统分享面板）。
- `JavaBridge.shareArtifactFile(pathOrId, filenameHint)`：通过 `ArtifactFileProvider` 签发临时只读 `content://` URI 并拉起 Android 原生系统分享面板（微信/飞书/QQ/文件管理）。

### 3.2 原生回调前端 (`Native -> JS`)
- `window.onNativeDownloadComplete(jsonEvent)`：原生文件落盘完成后回调前端（包含 `ok`、`filename`、`sizeHuman`、`savedPath`），驱动单卡片保存成功提示与预览顶栏横幅。
- `window.onNativeVoicePartial(partialText)` / `window.onNativeVoiceVolume(level0to100)` / `window.onNativeVoiceResult(finalText, autoSend)`：实时语音识别流式上屏与音量波形驱动。
- `window.onNativeShareReceived(jsonPayload)`：接收外部 App 通过系统「分享 → 小灵助理」传入的文本或文件元信息，弹出分拣抽屉（**绝不自动执行**）。
- `window.onNativeDeepLink(jsonPayload)`：点击系统通知栏待审批或任务完成通知时，精准打开对应的 `S06` 审批单或 `Run` 详情抽屉。
- `window.onDeviceCredentialResult(callbackId, verifiedBoolean)`：返回生物识别/锁屏验证结果。

---

## 4. 标准 MCP (Model Context Protocol) 接入方式

小灵守护进程原生暴露标准 MCP 端点，任何支持 MCP 的外部客户端（如 Claude Desktop、Cursor、Windsurf、自研 Agent）均可直接挂载：

```json
{
  "mcpServers": {
    "xiaoling-local-os": {
      "url": "http://127.0.0.1:18765/mcp"
    }
  }
}
```
（对于仅支持旧版 SSE 传输的客户端，填写 `http://127.0.0.1:18765/sse` 即可自动兼容。）
