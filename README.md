# MS Dev Tunnel · 手机远程连接与附加通道（Windows）

在原版 Orca 的 **手机远程连接** 侧栏创建并托管本机的固定私有 Microsoft Dev Tunnel，生成 24 小时有效的 **连接码** 与二维码，让手机 Orca 直接连接这台电脑。手机端无需登录微软账号，主通道永不开启匿名访问，插件也不申请任何额外的 Orca API 权限（`capabilities: []`）。

同时提供独立的 **附加通道** 标签页，用于托管本机其他 HTTP 服务（例如本地 Webhook 或机器人回调）的 Dev Tunnel，支持按通道独立启停、本地服务健康检查，以及 `Unauthorized` 令牌刷新失效与假死自动恢复。

## 前置条件与安装

1. 需要 Windows 本机原版 Orca ≥ 1.4.306、Git 以及官方 [Dev Tunnels CLI](https://learn.microsoft.com/azure/developer/dev-tunnels/get-started)。将 `orca.exe`（CLI）与 `devtunnel.exe` 所在目录加入受信任的 `PATH` 后重启 Orca。
2. 仅在允许使用 Microsoft Dev Tunnel 的工作网络使用。安装插件：

   ```powershell
   orca plugin install <插件目录或仓库> --environment local --json
   ```

   首次安装会返回 `approval_required`，确认权限与来源后执行返回的审批命令即可。由于本插件以 `trusted-worker` 权限运行，从远程 Git 仓库安装时建议固定到已审阅的 commit SHA 或发布 tag，而非浮动分支。随后在右侧栏打开 **手机远程连接**。

**权限与安全加固说明**：插件以 `trusted-worker` 运行（`capabilities: []`），通过绝对路径解析受信任的 `devtunnel.exe` / `orca.exe`（拒绝相对路径、当前目录与 UNC 路径），并严格隔离主通道与附加通道：

- **主通道（手机远程连接）永不匿名**：调用本机 `orca pair --mobile --address 127.0.0.1 --environment local --json` 读取手机配对信息，永不传递 `--allow-anonymous`；启动前及初始化后强制通过 `devtunnel show --json` 与 `devtunnel port show <target> -p <port> --json` 校验单一 `http` 端口与隧道/端口双层仅本人私有 ACL；严格核验 24 小时 `connect` JWT 的 `scp`、`exp`、`nbf`、`tunnelId`、`clusterId` 与 `tunnelPorts`。
- **附加通道独立隔离与按需配置**：
  - 附加通道配置仅保存在本机用户目录（`%LOCALAPPDATA%\orca-devtunnel-plugin\custom-tunnels.json`，原子写入），默认使用 **仅本人（私有）** 访问权限，执行与主通道同等级的私有 ACL 校验。
  - 仅当用户显式勾选 **允许匿名访问**（Webhook / 回调用途）时，才对对应附加通道配置 `connect` 范围的匿名连接权限；严禁对 Orca 本地端口（`6768` 或当前检测到的 Orca 端口）开启匿名访问，并禁止与主通道名称冲突。
  - 可选的本地健康检查地址严格限制为 `http://127.0.0.1:<端口>/...` 或 `http://localhost:<端口>/...` 且直连本机回环不跟随重定向，防止跨主机访问（SSRF）。
- **日志与诊断脱敏**：所有诊断输出与恢复记录均自动脱敏连接码、JWT 与设备凭证。

## 使用方式

### 1. 手机远程连接（主标签页）

1. **首次连接**：在侧栏点击 **开启并生成连接码**。若电脑尚未登录微软账号，按提示点击 **在电脑上登录微软账号** 在浏览器完成登录（仅电脑需要登录，手机无需登录）。
2. **手机扫码或粘贴**：打开手机 Orca 内的 **扫描二维码**（或 **配对电脑**），扫描侧栏二维码（可点 **放大二维码** 全屏放大便于扫描）。无法扫码时可点击 **无法扫码？展开文本连接码** 并确认后复制（请勿通过聊天软件明文转发，复制后尽快清空剪贴板）。请勿使用 iPhone 系统相机直接扫码。二维码 120 秒后自动清屏隐藏（仅清屏，不使连接码失效）。
3. **日常重启后重连**：24 小时内电脑重启后，点击 **直接开启（沿用 24 小时内的连接码）** 即可恢复通道，手机自动重连。若勾选 **随插件启动自动开启**（默认关闭，配置保存在本机 `%LOCALAPPDATA%\orca-devtunnel-plugin\primary-settings.json`），由于插件注册了状态栏项会被 Orca 常驻保活，每次启动 Orca 或升级插件后将自动静默拉起固定通道（不会自动生成二维码或连接码）。
4. **24 小时到期续连**：在侧栏点击 **刷新连接码** 生成新二维码，在手机上打开这台电脑并点 **刷新连接码** 重新扫码，原有聊天记录全部保留。
5. **停止、重置通道与设备吊销**：关闭侧栏不会停止通道；离开前点 **停止** 即可结束转发进程（不会删除固定通道）。展开 **高级与安全设置** 可自定义固定通道名称、查看通道地址、创建一次性临时通道、重置通道（立即作废所有旧 24 小时连接码），以及按需查看和吊销已配对设备。

### 2. 附加通道（管理本机其他 HTTP 服务）

1. 切换到顶部的 **附加通道** 标签页，点击 **+ 添加通道**，填写显示名称、通道名称或已有通道 ID（如 `my-service` 或 `my-service.asse`）、本地端口（`1024-65535`）与访问权限。
2. 若填写已有 Dev Tunnel ID，启动时会自动复用原有通道与网址（仅在缺失时补充端口或访问规则，不会重建或破坏原有 ID）；点击列表中的 **移除** 仅从本插件配置中删除，不会删除微软云端的 Dev Tunnel 资源。
3. 可选填本地健康检查地址（如 `http://127.0.0.1:8080/health`），侧栏将并排展示 **通道状态** 与 **本地服务健康状态**，便于一眼区分是通道断线还是本地服务未启动。
4. 默认开启 **自动重启**：当 `devtunnel host` 出现令牌刷新失效（`Refreshed tunnel access token is not valid` / `Unauthorized`）或周期检测连续发现宿主机连接数归零（假死）时，会先校验电脑是否仍处于微软账号登录状态，登录有效时自动清理僵死进程并按退避间隔重启恢复，登录过期时则明确提示重新登录。
5. 可按通道单独勾选 **随插件启动自动开启**（默认关闭，保存在本机 `%LOCALAPPDATA%\orca-devtunnel-plugin\custom-tunnels.json`）。开启后列表卡片会显示 **自启动** 标识，重启 Orca 或升级插件时自动并行启动已勾选的通道，单条失败不影响其余通道。

## 排查与验证

- 运行单元测试：`node --test worker.test.mjs`
- 校验插件清单：`orca plugin check . --json`、`orca plugin validate . --json`
- 若 CLI 登录过期（如 `AADSTS` 或 token expired），侧栏会提示重新在电脑上登录微软账号。
- 诊断信息仅展示受限的状态码或错误类别，不记录或回显连接码、账号或通道原文。
- `qr.mjs` 为 `qrcode` 1.5.4 与 `dijkstrajs` 1.0.3 的离线打包文件，详见随附许可证。
