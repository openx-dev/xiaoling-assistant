# 安全架构承诺与漏洞披露指南 (Security Policy)

小灵助理（XiaoLing Assistant）是一款具备外部连接器读写与后台持久执行能力的个人 AI Agent 操作系统。安全边界是本项目的核心工程基石，**任何二次开发均不应绕过确定性安全策略层（`internal/policy` 与 `internal/vault`）**。

## 1. 核心内建安全防线（二次开发必须保留的不变量）

1. **默认本机回环绑定 (`127.0.0.1:18765`)**：
   - 守护进程默认仅监听 `127.0.0.1`；若显式修改 `--listen 0.0.0.0:18765` 暴露至局域网，`internal/web/console.go` 中的 `GuardMiddleware` 会强制校验高熵 `Bearer` 令牌与精确 `Origin` 白名单。
2. **L0–L4 确定性风险分级与密码学防篡改审批 (`PERM-02 / PERM-03 / AT-02`)**：
   - 外部发送邮件、发出日程邀请、删除数据、资金类操作一律归入 `L3`，由独立策略引擎（非大模型 Prompt）拦截并签发绑定规范化参数 `SHA-256 proposal_hash`、版本号 `revision` 与单次 `nonce` 的审批票据。
   - 若审批期间底层草稿收件人或正文发生任何变动，`proposal_hash` 立即轮换；提交旧签名将返回 `409 APPROVAL_MISMATCH`，外部发送次数严格为 `0`。
3. **凭据保险箱与不透明句柄 (`internal/vault / SEC-02`)**：
   - OAuth 令牌与第三方 BYOK API Key 采用 `AES-256-GCM`（`0600` 权限密钥）静态加密落盘。
   - 业务层、Prompt 上下文、记忆库、前端接口与审计日志仅流转不透明 `credential_handle`；记忆库（`MEM-02`）与示范录制器（`SKL-04`）内建正则与语义拦截，拒绝存储明文密码、私钥、助记词与验证码。
4. **外部不可信数据污点隔离与外发 DLP (`internal/policy/guards.go / AT-06`)**：
   - 网页抓取、邮件正文、第三方文档内容进入模型上下文前强制包裹 `<untrusted_data>` 边界标签并标记 `Tainted=true`；含提示词注入特征的输入无法静默提权调用高风险写工具。
   - 所有外发载荷经过 `OutboundDLP` 扫描，自动阻断携带 `sk-*`、私钥或保险箱秘密的外传请求（返回 `403 POLICY_DENIED`）。
5. **自定义接口 SSRF 防护 (`MOD-05 / SEC-03`)**：
   - BYOK 模型探测与受管外部 MCP 连接器在 DNS 解析后逐 IP 校验，默认拦截云厂商元数据网段（`169.254.169.254`、阿里云 CGNAT `100.64.0.0/10`）、未授权回环端口与私有内网探测。
6. **全局紧急停止开关 (`PERM-05 / AT-10`)**：
   - `POST /api/v1/security/emergency-stop` 立即冻结所有运行队列与定时任务、吊销全部活跃凭据租约，确保新的外部写入严格为 `0`，并将已在途未确认动作转入 `UNKNOWN / VERIFYING` 对账态。

## 2. 二次开发安全自查清单

在发布您的定制版或商业二开分支前，请务必运行内置的 36 项验收与红队测试套件：

```bash
make test
make qa-suite
```

确保全部 **36 PASSED, 0 FAILED** 后再打包分发。
