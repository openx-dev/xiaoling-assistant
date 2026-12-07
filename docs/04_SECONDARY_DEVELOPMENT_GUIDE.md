# 04 · 保姆级二次开发实战指南 (Secondary Development Cookbook)

本指南面向希望基于小灵助理（XiaoLing Assistant V7.0）进行**垂直行业定制、企业内网私有化改造、新增业务系统连接器、定制专属数字专员或硬件白标预装**的研发人员。

得益于项目的**「纯 Go 标准库微内核 + 接口解耦桥接 (`internal/runtime/interfaces.go`) + 单文件零构建前端 (`internal/web/assets/index.html`)」**设计，绝大多数二次开发只需修改 1～3 个文件即可闭环生效。

---

## 目录：八大高频二开场景

1. [实战一：新增外部业务连接器（以「飞书 / 钉钉群通知与审批工单」为例）](#实战一新增外部业务连接器以飞书--钉钉群通知与审批工单为例)
2. [实战二：新增垂直领域数字专员（以「法务审阅官 `@LegalCounsel`」为例）](#实战二新增垂直领域数字专员以法务审阅官-legalcounsel-为例)
3. [实战三：定制 `L0–L4` 风险策略与外发敏感词拦截规则 (`DLP`)](#实战三定制-l0l4-风险策略与外发敏感词拦截规则-dlp)
4. [实战四：接入企业私有大模型网关或新增第 6 种推理协议](#实战四接入企业私有大模型网关或新增第-6-种推理协议)
5. [实战五：定制企业专属 Word (`.docx`) 与 Excel (`.xlsx`) 交付报表模板](#实战五定制企业专属-word-docx-与-excel-xlsx-交付报表模板)
6. [实战六：在前端控制台新增页面卡片、底部抽屉与双语词条](#实战六在前端控制台新增页面卡片底部抽屉与双语词条)
7. [实战七：预置行业场景模板 (`Scene Templates`) 与版本化技能 (`Skills`)](#实战七预置行业场景模板-scene-templates-与版本化技能-skills)
8. [实战八：Android 原生壳白标定制（改包名、改品牌名、换图标、扩展硬件桥）](#实战八android-原生壳白标定制改包名改品牌名换图标扩展硬件桥)

---

## 实战一：新增外部业务连接器（以「飞书 / 钉钉群通知与审批工单」为例）

小灵助理中所有外部工具遵循统一的**命名后缀自动分级约定**（见 `internal/runtime/v7_bridges.go` 中 `actionTypeForTool`）：
- 工具名以 **`.read`** 结尾 → 自动映射为 `read`（`L1` 私有读，校验连接器 `read` scope 后放行）；
- 工具名以 **`.draft`** 结尾 → 自动映射为 `draft`（`L2` 可逆草稿写）；
- 工具名以 **`.send`** 或 **`.delete`** 结尾 → **自动映射为 `L3` 高风险外发动作**，无需额外编写拦截逻辑，系统会自动挂起 `Run` 至 `WAIT_APPROVAL` 并弹出 `S06` 密码学防篡改审批单！

### 第 1 步：在连接器目录注册 `feishu`（`internal/connectors/registry.go`）
在 `Catalog()` 返回切片中追加目录项：

```go
CatalogEntry{
    Provider:        "feishu",
    NameZH:          "飞书企业协同 (群消息与工单)",
    NameEN:          "Feishu / Lark Collaboration",
    Category:        "im",
    Priority:        "P1",
    SupportedScopes: []string{"read", "draft", "send"},
    AccountTypes:    []string{"bot_webhook", "oauth2"},
    Regions:         []string{"cn", "global"},
    Version:         "1.0.0",
    Available:       true,
    AuthDescription: "通过 AES-256-GCM 凭据保险箱托管 Webhook Secret 或 OAuth Access Token",
},
```

### 第 2 步：实现连接器执行与唯一回执对账（新建 `internal/connectors/feishu.go`）
为了满足生产级防重发要求，发送消息时需使用 `actionID` 作为幂等键（`UUID`），并记录服务端回执 ID 以支持超时 `UNKNOWN -> SUCCEEDED` 对账：

```go
package connectors

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"time"
)

// SendFeishuMessage 通过凭据保险箱解析 Webhook 地址并幂等发送消息。
func (h *Hub) SendFeishuMessage(ctx context.Context, workspaceID, actionID, channel, text string) (string, error) {
	// 1. 强制校验当前空间是否已授权 feishu 的 send 权限（被吊销立即返回 SCOPE_REQUIRED）
	conn, err := h.RequireScope(workspaceID, "feishu", "send")
	if err != nil {
		return "", err
	}

	// 2. 幂等保护：若同一 actionID 已成功拿到回执，直接返回，绝不重复外发
	if prevReceipt := h.LookupActionReceipt(workspaceID, actionID); prevReceipt != "" {
		return prevReceipt, nil
	}

	// 3. 仅在执行瞬间从 AES-256-GCM 保险箱解密真实 Webhook URL / Token
	webhookURL, err := h.resolveSecret(conn.CredentialHandle)
	if err != nil || webhookURL == "" {
		return "", &ConnectorError{
			Code:        "AUTH_REQUIRED",
			Provider:    "feishu",
			Message:     "飞书凭据未配置或已失效",
			Remediation: "请在「我的 -> 连接器与分级权限」重新绑定飞书凭据",
		}
	}

	bodyBytes, _ := json.Marshal(map[string]any{
		"msg_type": "text",
		"uuid":     actionID, // 飞书原生防重幂等键
		"content":  map[string]string{"text": text},
	})
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, webhookURL, bytes.NewReader(bodyBytes))
	if err != nil {
		return "", err
	}
	req.Header.Set("Content-Type", "application/json")

	cli := &http.Client{Timeout: 10 * time.Second}
	resp, err := cli.Do(req)
	if err != nil {
		// 提交后网络超时：返回 ErrExternalOutcomeUnknown，引擎自动将任务转入 UNKNOWN 待对账态！
		return "", ErrExternalOutcomeUnknown
	}
	defer resp.Body.Close()

	receiptID := fmt.Sprintf("feishu_%s_%d", actionID, time.Now().Unix())
	h.RecordActionReceipt(workspaceID, actionID, receiptID)
	return receiptID, nil
}
```

### 第 3 步：在工具桥接器挂载 `feishu.send`（`internal/runtime/v7_bridges.go`）
在 `v7ConnectorBridge.ExecuteTool` 的 `switch req.ToolName` 分支中加入两行调用即可：

```go
case "feishu.send":
	text, _ := req.Params["text"].(string)
	receipt, err := b.hub.SendFeishuMessage(ctx, req.WorkspaceID, req.ActionID, req.Target, text)
	if errors.Is(err, connectors.ErrExternalOutcomeUnknown) {
		return ToolCallResult{Summary: "飞书请求提交后响应超时，等待回执核对", AmbiguousSend: true}, nil
	}
	if err != nil {
		return ToolCallResult{}, err
	}
	return ToolCallResult{
		Summary:       "飞书群通知已发出并核验回执",
		OutputText:    text,
		ProviderRefID: receipt,
	}, nil
```
完成后，前端「我的 → 连接器与分级权限」会自动展示「飞书企业协同」，任何触发 `feishu.send` 的任务都会自动弹出 `S06` 审批抽屉！

---

## 实战二：新增垂直领域数字专员（以「法务审阅官 `@LegalCounsel`」为例）

系统默认内置 7 位数字专员（`@Researcher`、`@DocMaker`、`@DataAnalyst`、`@InboxSteward`、`@CalendarCoord`、`@WebExecutor`、`@SafetyReviewer`）。如果您在做企业合同审查助理，可通过两种方式扩展专员：

### 方式 A：零改代码动态创建（运行时 API / UI）
直接在前端「我的 → 数字团队与技能库 → ＋ 添加自定义角色专员」输入名称与系统提示词，或调用：
```bash
curl -X POST http://127.0.0.1:18765/api/v1/agents \
  -H "Content-Type: application/json" \
  -d '{
    "id": "legal_counsel",
    "name": "法务合规审阅官",
    "role": "@LegalCounsel",
    "description": "逐条核查商业合同中的违约责任上限、争议管辖法院、知识产权归属与单方解约风险",
    "tool_allowlist": ["workspace_files.read", "artifact.docx"]
  }'
```

### 方式 B：源码级固化为出厂默认第 8 位专员
1. 打开 `internal/store/store.go` 中的默认专员初始化列表 `defaultAgents()`，追加 `legal_counsel` 条目（最小权限原则：仅授予 `workspace_files.read` 与 `artifact.docx`，不授予 `email.send` 外发权）；
2. 打开 `internal/runtime/planner.go`，在意图路由关键词匹配中加入 `"合同" / "条款" / "法务" / "@LegalCounsel"` 映射到 `AssignedRole: "legal_counsel"`；
3. 打开 `internal/web/assets/index.html` 搜索 `data-action="pick-specialist"`，在 `#composerDrawer` 专员选择栏追加：
   ```html
   <button class="spec-pill" data-action="pick-specialist" data-spec="@LegalCounsel">法务审阅 @LegalCounsel</button>
   ```

---

## 实战三：定制 `L0–L4` 风险策略与外发敏感词拦截规则 (`DLP`)

企业私有化部署常常需要规定：**「绝不允许把内部立项代号、客户身份证号或未公开财报数字发往外部邮箱或第三方大模型」**。

1. **定制外发 DLP 拦截规则（`internal/policy/guards.go`）**：
   定位 `CheckOutboundDLP(target, payload string)`，在现有 `sk-*` / 私钥正则列表中追加企业自定义规则：
   ```go
   // 示例：拦截中国大陆 18 位身份证号或企业内部机密标签外发
   var reCorpConfidential = regexp.MustCompile(`(内部绝密|CONFIDENTIAL-INTERNAL|\b\d{17}[\dXx]\b)`)

   if reCorpConfidential.MatchString(payload) && !strings.HasSuffix(target, "@yourcompany.com") {
       return false, "触发企业数据防泄漏策略：禁止向外部域名发送内部机密标记或身份敏感信息"
   }
   ```
   一旦命中，引擎将直接拒绝外发（返回 `403 POLICY_DENIED`），并自动写入 `/api/v1/audit` 安全审计日志。

2. **调整工具风险等级（`internal/policy/policy.go`）**：
   在 `classifyRisk(prop ActionProposal)` 中可精确控制哪些动作属于 `L2`（允许用户配置限时常驻授权免打扰）与哪些动作属于 `L3`（永远强制逐次审批，禁止常驻放行）或 `L4`（系统硬性禁止代操作，如贷款签约、证券交易、输入支付密码）。

---

## 实战四：接入企业私有大模型网关或新增第 6 种推理协议

`internal/router/router.go` 已原生支持 5 大协议（`stepx_builtin`、`openclaw_ws`、`openai`、`anthropic`、`gemini`）。

### 场景 4.1：对接企业内网 vLLM / Ollama / OneAPI / 通义灵积 / DeepSeek
绝大多数私有部署推理框架均兼容 OpenAI `/v1/chat/completions`。
- **注意内网 IP SSRF 白名单**：默认情况下，为了防止公网 SaaS 部署遭受 SSRF 攻击，`internal/router/router.go` 中的 `validateEndpointSSRF` 会拦截私有网段（`10.0.0.0/8`、`172.16.0.0/12`、`192.168.0.0/16`），**但当 `DeploymentMode == ModeSelfHostedRunner`（自建私有网关模式）时允许用户显式指定的私有推理节点**。
- 在前端「我的 → 大模型配置与预算账本」中：
  1. 接入模式选择 **「🖥️ 自建私有网关模式 (`self_hosted_runner`)」**；
  2. 协议选择 **「协议：OpenAI 兼容接口 (`openai`)」**；
  3. 展开填写内网网关地址（如 `http://192.168.1.50:8000/v1`）与模型名（如 `Qwen2.5-72B-Instruct`），点击「⚡ 连通测试」→「保存配置」即可。

### 场景 4.2：新增非标准企业自研网关签名协议（如 HMAC-SHA256 网关头）
只需在 `internal/router/router.go` 中完成三处扩展：
1. 在 `Protocol` 常量区新增 `ProtoCorpGateway Protocol = "corp_gateway"`；
2. 实现 `callCorpGateway(ctx context.Context, spec ModelSpec, apiKey string, req CompletionRequest) (CompletionResponse, error)`，在请求头注入企业网关要求的 `X-Corp-Signature`；
3. 在 `dispatchSingleModel` 的 `switch spec.Protocol` 中挂载 `case ProtoCorpGateway:` 分支。

---

## 实战五：定制企业专属 Word (`.docx`) 与 Excel (`.xlsx`) 交付报表模板

小灵助理不依赖任何臃肿的外部 Office 组件，直接在 `internal/artifacts/builders.go` 中通过纯 Go 标准库生成符合 ECMA-376 标准且自带结构核验的文档：

- **定制企业 Word 报告红头、页眉或品牌色 (`BuildDOCX`)**：
  打开 `internal/artifacts/builders.go`，定位 `buildWordDocumentXML(spec DocumentSpec)`：
  - 一级标题字号、主题色位于 `<w:color w:val="1E3A8A"/>`（可改为企业 VI 色值）；
  - 表格边框与表头底色位于 `renderDocTableXML` 中的 `<w:shd w:val="clear" w:fill="EFF6FF"/>`；
  - 若需强制所有报告末尾附带「合规免责声明」，只需在 `RisksAndCaveats` 渲染段追加固定条款。
- **定制财务 Excel 多工作表与公式 (`BuildXLSX`)**：
  `WorkbookSpec` 支持传入任意多个 `SheetSpec`；只要将 `IncludeSummary: true` 打开，生成器会自动识别数值列并在末尾行写入标准 Excel `<f>SUM(B2:B20)</f>` 公式，同时在保存时由 `ValidateXLSX` 交叉核验公式缓存值与真实行数据总和是否一致（误差 `> 0.01` 自动拦截报错 `422 ARTIFACT_INVALID`，彻底杜绝「表格数字算错交付给老板」的事故）。

---

## 实战六：在前端控制台新增页面卡片、底部抽屉与双语词条

前端全部代码集中于 `internal/web/assets/index.html`（单文件约 4500 行，分区注释清晰）：

1. **代码分区导航**：
   - 第 `1–680` 行：CSS 设计令牌（`:root` 深色变量、`body.light` 浅色变量、`body.font-lg` 大字号缩放）与响应式组件样式；
   - 第 `681–1355` 行：四大主栏视图（`#paneToday`、`#paneDelegate`、`#paneTasks`、`#paneMe`）与所有底部模态抽屉（`.mask > .sheet`）HTML 骨架；
   - 第 `1363–1525` 行：中英双语词典 `I18N['zh-CN']` 与 `I18N['en-US']`；
   - 第 `1540–3628` 行：状态树 `state` 与各模块纯函数渲染器；
   - 第 `3629–4540` 行：全局唯一 `document.addEventListener('click', ...)` 事件分发器。

2. **三步新增一个自定义抽屉功能（以「企业知识库管理」为例）**：
   - **Step 1（HTML）**：在 `#paneMe` 卡片列表添加入口 `<div class="card" data-action="open-kb-sheet">...</div>`，并在底部抽屉区添加 `<div class="mask" id="kbSheet" data-mask-close="1"><div class="sheet">...</div></div>`；
   - **Step 2（事件委托，严禁写 `onclick=`）**：在全局 `switch (act)` 中新增：
     ```javascript
     case 'open-kb-sheet':
       await renderKnowledgeBaseSheet();
       openSheet('kbSheet');
       break;
     ```
   - **Step 3（静态语法自检）**：运行 `make test` 或提取 `<script>` 运行 `node --check`，确保零语法错误且不包含 `window.confirm`。

---

## 实战七：预置行业场景模板 (`Scene Templates`) 与版本化技能 (`Skills`)

如果您希望把小灵助理改造为「电商运营助理」或「科研文献助理」，最快的方式是替换首页的 **12 大场景模板**：
1. **后端模板源**：修改 `internal/runtime/skills_templates.go` 中的 `BuiltinSceneTemplates()`，配置行业专属的 `ID`、`Title`、`RequiredConnectors`、`DefaultDeliverables`（如 `["xlsx", "docx"]`）与结构化 `Prompt`；
2. **前端离线兜底模板**：同步更新 `internal/web/assets/index.html` 中的 `DEFAULT_SCENE_TEMPLATES` 数组；
3. **提炼预置技能包**：先在本地跑通一次高质量的多步骤复杂任务，在任务详情抽屉点击 **「✨ 提炼技能」**（自动将邮箱、姓名等脱敏替换为 `{{recipient_email}}`、`{{topic}}` 参数占位符并生成干跑测试用例），随后从 `<root>/data/` 导出生成的技能 JSON 固化为出厂预置技能。

---

## 实战八：Android 原生壳白标定制（改包名、改品牌名、换图标、扩展硬件桥）

当您需要将小灵打包为自有品牌的独立 App 或手机厂商系统级预装应用时，按以下清单逐项修改即可：

| 定制项 | 修改文件位置 | 操作说明 |
| :--- | :--- | :--- |
| **1. 修改应用包名 (`applicationId`)** | `android-app/app/build.gradle`<br/>`AndroidManifest.xml` | 修改 `applicationId "com.yourbrand.agent"`，并同步更新 `AndroidManifest.xml` 中 `ArtifactFileProvider` 的 `android:authorities="com.yourbrand.agent.fileprovider"`（避免与原版安装冲突） |
| **2. 修改桌面应用名称与通知文案** | `AndroidManifest.xml`<br/>`MainActivity.java`<br/>`MuseGrokDaemonService.java`<br/>`internal/web/assets/index.html` | 将 `android:label="小灵助理"` 与前端 `I18N['zh-CN'].app_name` 替换为您的品牌名称 |
| **3. 更换自适应桌面图标** | `android-app/app/src/main/res/drawable/ic_launcher_fg.xml`<br/>`ic_launcher_bg.xml` | 替换前景与背景矢量 VectorDrawable 即可同时适配圆形、圆角矩形及 Android 13+ 主题图标 |
| **4. 修改本机守护进程监听端口** | `MuseGrokDaemonService.java`<br/>`MainActivity.java`<br/>`cmd/musegrokd/main.go` | 默认使用 `127.0.0.1:18765`；若设备端口冲突，统一修改 `DAEMON_PORT` 常量与 `--listen` 参数即可 |
| **5. 替换离线语音识别模型** | `android-app/app/src/main/assets/asr/`<br/>`SherpaVoiceEngine.java` | 当前内置中英混合 `Paraformer int8` 流式模型；可无缝替换为任意 Sherpa-ONNX 兼容的多语种 Zipformer / SenseVoice ONNX 模型与 `tokens.txt` |
| **6. 扩展 Android 原生硬件能力** | `MainActivity.java` (`JavaBridge` 内部类) | 在 `JavaBridge` 类中新增带 `@JavascriptInterface` 注解的方法（例如蓝牙外设控制、NFC 读取、拍照识图），前端直接通过 `getNative().yourNewMethod()` 即可安全调用 |
| **7. 使用正式商用证书签名发布** | `scripts/gen_keystore.sh` + 环境变量 | 执行 `XIAOLING_KEYSTORE_PASS='您的强密码' XIAOLING_KEY_ALIAS='brand' ./scripts/gen_keystore.sh` 生成专属 `.jks`，再运行 `make apk` 自动完成 V1+V2+V3 全方案签名 |
