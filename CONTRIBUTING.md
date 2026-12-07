# 贡献与二次开发协作规范 (Contributing Guide)

欢迎参与小灵助理（XiaoLing Assistant）的共建与二次开发！本项目在设计之初便确立了**「零第三方 Go 依赖、前后端单文件高内聚内嵌、确定性状态机与安全策略解耦」**的工程原则，让个人开发者与企业团队都能在 5 分钟内跑通全栈源码。

## 1. 开发环境要求

| 组件 | 最低版本 | 用途说明 |
| :--- | :--- | :--- |
| **Go** | `1.24+` | 编译核心守护引擎 `musegrokd`（100% 纯标准库，无需下载任何第三方 Go Module） |
| **Python** | `3.9+` | 运行 `scripts/v7_acceptance_suite.py` 自动化门禁与红队回归套件（仅依赖 Python 标准库） |
| **Node.js**（可选） | `18+` | 前端修改 `internal/web/assets/index.html` 后使用 `node --check` 静态校验 JS 语法 |
| **JDK 17 + Android SDK**（可选） | `JDK 17` / `API 36` | 仅在需要打包 Android 原生 APK（含离线流式语音与后台保活服务）时使用 |

## 2. 本地开发工作流

```bash
# 1. 启动桌面端开发实例（自动在 ./.xiaoling-data 创建隔离数据目录）
make run
# 浏览器打开 http://127.0.0.1:18765 即可调试完整双端响应式控制台

# 2. 修改后端代码后运行全量竞态测试（15 个核心包）
make test

# 3. 执行 36 项端到端功能与安全红队回归门禁
make qa-suite
```

## 3. 代码架构红线约定

1. **保持 Go 纯标准库零外部依赖**：除非经过充分架构评审，后端 `internal/*` 请坚持使用 Go 标准库实现，确保跨平台（`darwin/arm64`、`linux/amd64`、`linux/arm64`、`android/arm64`、`windows/amd64`）毫秒级无 CGO 静态编译。
2. **前端零内联事件与零原生阻塞弹窗**：`internal/web/assets/index.html` 中严禁使用 `window.confirm()`、`window.alert()` 或内联 `onclick="..."` 属性，所有交互统一通过 `data-action="..."` 全局事件委托与底部抽屉（Sheet）完成，防止反射型 DOM XSS 并保证移动端原生手感。
3. **所有外部副作用必须经过 `PolicyGate` 与 `ToolDispatcher`**：新增连接器或写工具时，必须声明准确的 `L0–L4` 风险等级，支持 `action_id` 幂等键，并在外部超时未明时返回 `AmbiguousSend: true` 转入 `UNKNOWN` 对账态，绝不盲目重试导致重复发信或重复扣款。
4. **多工作空间严格隔离**：所有存储读写方法第一个参数必须显式传入 `workspaceID`（如 `personal` / `work`），跨空间访问必须返回 `store.ErrForbidden` 并记录审计日志。
