# `agy-teleagent-proxy` 与 `agy-webui` 联动与 M5 交付契约

> **适用范围**：本契约规范常驻 MCP Server（`agy-teleagent-mcp serve`）、一次性 CLI 子命令（`login` / `status` / `reset` / `ask`）以及飞牛 fnOS / Web 管理端（`agy-webui`）共享同一数据目录时的文件所有权、并发锁协议、登录与续签分工、状态展示规则及 M5 飞牛 NAS 验收清单。  
> **安全红线**：本组件仅限本人单人自用，零硬编码路径，严禁在日志、命令行参数、shell 历史或 `state.json` 中暴露明文 `X-Token`、JWT 或 `channel_key`。

---

## 1. 统一数据目录解析顺序（零硬编码）

所有参与联动的进程（AGY 托管的 `agy-teleagent-mcp serve`、人工运行的 CLI、`agy-webui` 后端）**必须**指向同一个逻辑数据目录。解析优先级严格如下：

1. **`AGY_TELEAGENT_DATA_DIR`**（**最高优先级，M5 联调强制推荐**）：由 `agy-webui`、systemd / 飞牛 `.fpk` 启动脚本或用户显式注入给所有相关进程，确保 MCP Server、CLI 与 `agy-webui` 共享完全一致的目录。
2. **`PLUGIN_DATA`**：由 Antigravity 插件运行时自动注入。
3. **系统用户配置目录回退**：`os.UserConfigDir()/agy-teleagent-proxy`（Linux 通常为 `~/.config/agy-teleagent-proxy`，Windows 为 `%AppData%\agy-teleagent-proxy`，macOS 为 `~/Library/Application Support/agy-teleagent-proxy`）。
4. **最终回退**：`os.UserHomeDir()/.config/agy-teleagent-proxy`。

> **部署约束**：在飞牛 NAS 中，若 `agy-webui` 与 `agy` 运行在不同用户或服务上下文下，必须通过 `AGY_TELEAGENT_DATA_DIR` 显式对齐到同一持久目录，目录权限建议 `0700`（同用户运行）或仅限指定服务账号访问，严禁 `0777`。

---

## 2. 文件所有权与并发访问矩阵

数据目录内共维护 4 个状态/凭据 JSON 文件与 3 个轻量跨平台互斥锁文件（全部采用纯 Go 标准库 `O_CREATE|O_EXCL` 创建，零 cgo、30 秒陈旧锁自恢复、释放前校验随机 nonce 防止误删他人锁）：

| 文件名 | 权限 | 敏感性 | MCP Server (`serve`) | CLI (`login`/`status`/`reset`/`ask`) | `agy-webui` | 并发协调协议 |
|---|---|---|---|---|---|---|
| **`auth.json`** | `0600` | **极敏感**（含 `token`、`channel_key`） | 读（变更检测自动重载）；续签提交时写 | `login` 写；`status`/`ask` 读（`ask` 触发续签时写） | **推荐经 `agy-teleagent-mcp login --stdin` 写入**；若直写必须严格遵守 `auth.lock` + `Version`/`SessionID` CAS 契约；**严禁直调 `/token-refresh`** | `auth.lock` 短锁 + 同目录临时文件原子重命名 |
| **`state.json`** | `0644` | 非敏感（脱敏快照，绝无 Token/Key） | `SyncState` / `teleagent_login` 原子写；`teleagent_status` 读 | `status` / `login` / `reset` 原子写 | **只读**（用于渲染状态卡片、余额、过期倒计时、熔断与刷新警告）；触发远端刷新时调用 `agy-teleagent-mcp status --json` | 同目录临时文件原子重命名（读侧容忍瞬时切换） |
| **`circuit.json`** | `0600` | 非敏感（脱敏风控原因） | 遇 `40104`/`40105`/`40109`/`40113` 原子写；每次 `Status()`/`Acquire()` 通过 `os.Stat` 实时感知外部变更 | `reset` 原子写（`open: false`）；`login --reset-circuit` 原子写；`ask`/`status` 实时感知 | 只读（可优先从 `state.json` 读取 `circuit_*` 字段）；**解除熔断必须调用 `agy-teleagent-mcp reset`**，不建议直接删除或手改 | 同目录临时文件原子重命名 + `os.Stat`（`ModTime`/`Size`）实时同步 |
| **`pacing.json`** | `0600` | 非敏感（仅存 `last_scheduled_unix_nano`） | 每次外发请求前在 `pacing.lock` 内读写 | `ask`/`status` 外发请求前在 `pacing.lock` 内读写 | 不直接读写（通过调用 CLI 间接遵守节流） | `pacing.lock` 短锁（仅持锁算槽+原子落盘，**锁外 sleep**） |
| **`auth.lock`** | `0600` | 锁元数据（PID/时间戳/nonce） | 读/提交 `auth.json` 时短持有（毫秒级） | `login` 读写 `auth.json` 时短持有 | 若直写 `auth.json` 必须获取；推荐直接调用 CLI | `O_CREATE|O_EXCL`，`staleAfter=30s`，释放前核对 nonce |
| **`refresh.lock`** | `0600` | 锁元数据（PID/时间戳/nonce） | 续签期间持有，串行化跨进程 `/token-refresh` | 触发自动续签期间持有 | **不持有**（`agy-webui` 不直接发起上游 `/token-refresh`） | 仅互斥并发续签，**绝不阻塞 `auth.lock` / `login`** |
| **`pacing.lock`** | `0600` | 锁元数据（PID/时间戳/nonce） | `Guard.Acquire` 预约节流槽位时短持有 | 同左 | 不持有 | 毫秒级短持有，sleep 严格在锁外执行 |

---

## 3. 登录、续签与 `auth.json` CAS 契约

### 3.1 职责分工（为什么必须单路径托管续签）

TeleAgent 网关在每次 `POST /cowork/auth/token-refresh` 成功后，会令旧 Token 在 **60 秒宽限期后被服务端吊销**（继续使用旧 Token 会返回 `40115 SESSION_NOT_FOUND`）。因此多进程环境下必须严格划分职责：

- **登录（写入新会话）**：
  - **推荐方式**：`agy-webui` 在后端通过子进程 stdin 管道调用 `agy-teleagent-mcp login --stdin`（可按需附加 `--channel-key` 环境变量或字段；**禁止把 Token 放在 CLI `--token` 参数中**，防止出现在进程列表 `ps` 或 shell 历史中）。
  - **自写兼容约束（仅当不通过 CLI 时）**：若 `agy-webui` 直接写 `auth.json`，必须：
    1. 获取 `auth.lock`（与 `internal/auth/lock.go` 相同 `O_CREATE|O_EXCL` 约定）；
    2. 读取现有 `auth.json`，**仅继承**稳定设备指纹 `device_id`（12 位 hex）、`install_id`（UUID v4）及可复用 `channel_key`，**绝不继承**旧会话的 `absolute_expires_at`、`last_refreshed_at`、`expires_at` 或旧账号身份；
    3. 生成全新 UUID v4 作为 `session_id`，并令 `version = existing.version + 1`（首次为 `1`）；
    4. 权限 `0600` 原子替换 `auth.json`，立即释放 `auth.lock`；
    5. 调用 `agy-teleagent-mcp status --offline --json` 或按同账号/跨账号规则更新 `state.json`。
- **滑动续签（刷新当前会话）**：
  - **统一由 `agy-teleagent-mcp` 托管**（MCP Server 或 CLI 在剩余有效期 `< 24h` 或收到 `40114` 时自动触发）。`agy-webui` 无需也**不得**自行并发请求 `/cowork/auth/token-refresh`。
  - **双锁分层 + CAS 机制**：
    1. **进程内 singleflight**：同一进程内并发调用合并为单次续签；
    2. **第一层 `refresh.lock`**：跨进程串行化 `/token-refresh`。第 2 个进程进入 `refresh.lock` 后会先重读磁盘 `auth.json`，若发现 `token` / `version` / `session_id` 已前进，**直接采用磁盘新凭据并返回，绝不重复请求上游**；
    3. **第二层短锁 `auth.lock` + 严格 CAS**：上游响应返回后，持 `auth.lock` 再次核对磁盘 `auth.json`。若在途期间外部通过 `login` 写入了新会话（`session_id` 变更或 `version` 增大）或删除了 `auth.json`，**自动丢弃旧续签结果、绝不覆盖新登录**，并把当前进程内存缓存同步切换至磁盘最新凭据。

### 3.2 `auth.json` 核心字段（Schema）

```json
{
  "token": "<tenant>:<JWT>",
  "device_id": "<12位小写hex，首次生成永久固定>",
  "install_id": "<UUID v4，首次生成永久固定>",
  "channel_key": "sk-<20位字母数字，可选，也可用环境变量覆盖>",
  "account_name": "alice_ent",
  "account_id": "acc-12345",
  "tenant": "corp01",
  "version": 2,
  "session_id": "xxxxxxxx-xxxx-4xxx-yxxx-xxxxxxxxxxxx",
  "expires_at": "2026-12-17T10:00:00Z",
  "absolute_expires_at": "2027-03-08T10:00:00Z",
  "last_refreshed_at": "2026-12-10T10:00:00Z",
  "updated_at": "2026-12-10T10:00:00Z"
}
```

---

## 4. `state.json` 账号切换清理与刷新失败展示契约

`agy-webui` 顶部状态栏与设置页直接消费 `state.json`（或执行 `agy-teleagent-mcp status --json` 获取同等脱敏结构）。

### 4.1 账号切换清理规则

- 判定是否“同一账号”的键组合为：`tenant`（大小写不敏感） + `account_id`（优先）或 `account_name`。
- 当登录切换至不同账号（或从未登录态进入登录态）时，`ExecuteLogin` 与 `SyncState` 会**立即清空**旧账号的 `points_balance`、`points_updated_at`、`plan_display_name`、`max_concurrent_tasks`、`models`、`models_updated_at`、`last_error_code`、`last_refresh_error` 与 `absolute_expires_at`，避免跨账号余额串显。

### 4.2 远端刷新失败时的 UI 呈现规则（防把报错误判为余额 0）

当 `SyncState` 刷新同账号远端接口部分或全部失败时：
- 已成功获取的字段照常更新，**未成功的字段保留同账号上次有效缓存**（`points_balance`、`points_updated_at`、`plan_display_name`、`models`、`models_updated_at` 不会被清零）；
- 同步写入已脱敏的 `last_refresh_error`（以及可选 `last_error_code`）；
- 一旦后续完整刷新成功，`last_refresh_error` 清空且 `last_error_code` 归零。

`agy-webui` 前端渲染必须遵守以下三态区分逻辑：

| 条件 | UI 建议展示 |
|---|---|
| `last_refresh_error == ""` 且 `points_updated_at` 非空 | 正常展示 `points_balance`（若为 `0` 则真实显示 `0`）与更新时间 `points_updated_at` |
| `last_refresh_error != ""` 且 `points_updated_at` 非空 | 展示上次有效余额 `points_balance`，并附**缓存过期/刷新失败警告角标**（展示 `points_updated_at` 与脱敏 `last_refresh_error`） |
| `last_refresh_error != ""` 且 `points_updated_at` 为空（无历史有效缓存） | 展示**“余额查询失败（暂不可用）”**，**严禁显示为 `0` 积分** |

---

## 5. 熔断器与多进程节流协同

1. **熔断器跨进程实时感知**：
   - 触发码：`40104`（签名版本无效）、`40105`（重放/攻击检测）、`40109`（账号受限）、`40113`（验签失败）。
   - 任一进程触发熔断并写入 `circuit.json` 后，常驻 MCP Server 在下一次 `Guard.Status()` / `Guard.Acquire()` 通过 `os.Stat` 立刻加载并阻断所有外发请求（返回 `ErrCircuitOpen`）。
   - 若因权限/磁盘满导致 `circuit.json` 写盘失败，触发进程会在 `stderr` 与返回的 `APIError.Message` 中显式报告 `circuit persistence failed`，且在内存中持续保持阻断，绝不会因磁盘文件缺失或旧状态自动解除，直到显式调用 `Reset()`。
   - 用户排查后通过 CLI `agy-teleagent-mcp reset` 或 `agy-webui` 触发 `reset` 子命令，常驻 MCP Server 立刻感知 `circuit.json` 恢复为 `open: false` 并恢复放行，无需重启 MCP Server。
2. **多进程合计节流**：
   - 默认单请求最小间隔 `1200ms`（`AGY_TELEAGENT_MIN_INTERVAL_MS` 可配置，硬安全下限 `500ms`），默认随机抖动上限 `300ms`（`AGY_TELEAGENT_JITTER_MAX_MS`），默认单进程并发上限 `1`（最高 `2`）。
   - 共享同一数据目录的多个进程（例如常驻 MCP Server 与 `agy-webui` 后台定时 `status`）通过 `pacing.lock` + `pacing.json` 共享最近预约时间戳，合计严格遵守 `minInterval + jitter`，且 sleep 发生在释放 `pacing.lock` 之后，不会阻塞其他进程排队计算槽位。
   - **WebUI 轮询频率建议**：`agy-webui` 面板展示优先读本地 `state.json`；触发远端刷新（`status --json`）建议用户手动点击或低频定时（例如 >= 5 分钟一次），且当 `state.json` 中 `circuit_open == true` 或 `authenticated == false` 时不得发起远端刷新。

---

## 6. M5 飞牛 NAS（x86_64 / arm64）验收清单

在 `agy-webui` 侧完成适配并部署至飞牛 NAS（fnOS）后，按以下顺序逐项验收并回填结果：

### 6.1 构建与竞态测试门禁（Linux 环境）
- [ ] 在具备 CGO/gcc 的 Linux 环境执行 `go vet ./...` 与 `go test -race -count=1 -timeout 120s ./...` 全部通过（覆盖全部 8 个包及跨进程锁/CAS 单测）。
- [ ] 执行跨平台构建产出 `linux/amd64` 与 `linux/arm64` 静态单二进制（`CGO_ENABLED=0`），核对发行包内 `plugin.json`、`mcp_config.json` 与二进制 SHA-256 一致。
- [ ] 在目标环境执行 `agy plugin validate ./` 通过，并在 `AGY_TELEAGENT_DATA_DIR` 显式指向共享数据目录时确认 `agy-teleagent-mcp` 正常握手与列出 5 个工具。

### 6.2 双进程共享数据目录验收（离线 / 合成或受控环境）
- [ ] **熔断跨进程传播与恢复**：进程 A 与进程 B 共享 `AGY_TELEAGENT_DATA_DIR`；进程 A 触发熔断写入 `circuit.json` 后，常驻进程 B 立即阻断请求；通过 CLI 执行 `agy-teleagent-mcp reset` 后，进程 B 无需重启立即恢复。
- [ ] **多进程合计节流**：两进程同时发起请求，通过 `pacing.json` 与时间日志确认合计间隔满足 `>= MinInterval`（默认 `1200ms` / 下限 `500ms`）。
- [ ] **并发续签与新登录防覆盖**：双进程同时触发续签仅产生 1 次上游 `/cowork/auth/token-refresh`；旧续签在途期间执行 `login --stdin` 写入新会话，最终磁盘与常驻进程均保留新登录会话。

### 6.3 PC 关机无桌面端独立闭环验收（飞牛 NAS 真机）
- [ ] **完全断开 PC 依赖**：关闭 Windows/macOS 电脑（确保官方 TeleAgent 桌面客户端未运行，排除桌面端代为续签或本地代理依赖）。
- [ ] **浏览器独立登录导入**：通过 `agy-webui` 表单调用 `agy-teleagent-mcp login --stdin` 导入独立会话 `X-Token` 与 `channel_key`，验证 `auth.json` 权限 `0600` 且 `state.json` / 日志 / shell 历史无明文泄露。
- [ ] **状态与积分展示**：`agy-webui` 正常读取 `state.json` 并通过 `status --json` 显示账号、有效期、积分余额与可用模型；模拟断网刷新失败时正确保留上次缓存并展示刷新失败提示，不误报为 `0`。
- [ ] **自主滑动续签验证**：在会话进入自动续签窗口（或单次受控测试 `POST /cowork/auth/token-refresh`）时，确认 NAS 独立换新成功、`auth.json` 版本递增且后续请求持续可用，并补记至 [`docs/protocol-audit.md`](protocol-audit.md) 第 7.1 节。
- [ ] **只读调研与受控写码验证**：在配置 `AGY_TELEAGENT_ALLOWED_WORKSPACES` 的前提下，由 NAS 上 AGY 主代理分别委派 `teleagent_research`（只读）与 `teleagent_coder`（受控写码）各完成 1 次真实任务，确认越界路径被拦截、正常修改落盘成功且返回结构化变更清单。
