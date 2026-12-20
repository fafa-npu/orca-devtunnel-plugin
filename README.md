# MS Dev Tunnel · 手机远程连接（Windows）

在原版 Orca 的 **手机远程连接** 侧栏创建并托管本机的固定私有 Microsoft Dev Tunnel，生成 24 小时有效的 **连接码** 与二维码，让手机 Orca 直接连接这台电脑。手机端无需登录微软账号，插件不开启匿名访问，也不申请任何额外的 Orca API 权限。

## 前置条件与安装

1. 需要 Windows 本机原版 Orca ≥ 1.4.306、Git 以及官方 [Dev Tunnels CLI](https://learn.microsoft.com/azure/developer/dev-tunnels/get-started)。将 `orca.exe`（CLI）与 `devtunnel.exe` 所在目录加入受信任的 `PATH` 后重启 Orca。
2. 仅在允许使用 Microsoft Dev Tunnel 的工作网络使用。安装插件：

   ```powershell
   orca plugin install <插件目录或仓库> --environment local --json
   ```

   首次安装会返回 `approval_required`，确认权限与来源后执行返回的审批命令即可。由于本插件以 `trusted-worker` 权限运行，从远程 Git 仓库安装时建议固定到已审阅的 commit SHA 或发布 tag，而非浮动分支。随后在右侧栏打开 **手机远程连接**。

**权限与安全加固说明**：插件以 `trusted-worker` 运行（`capabilities: []`），调用本机 `orca pair --mobile --address 127.0.0.1 --environment local --json` 读取手机配对信息，并通过绝对路径解析受信任的 `devtunnel.exe` / `orca.exe`（拒绝相对路径、当前目录与 UNC 路径），永不传递 `--allow-anonymous`：

- **单端口严格校验**：启动固定或临时通道前及初始化后强制通过 `devtunnel show --json` 复核，仅允许转发当前本机 Orca 单一 `http` 端口；若存在额外/未知端口或非 `http` 协议，默认安全拒绝（fail closed）。
- **隧道与端口双层私有 ACL 校验**：同时校验顶层 `tunnel.accessControl` 与每个端口的 `port.accessControl`，拒绝匿名访问、组织/租户共享及任何非仅本人的非拒绝（allow）访问规则，缺失或异常结构默认拒绝。
- **连接令牌与账号核验**：严格校验 24 小时 `connect` JWT 的 `scp`、`exp`、`nbf`、`tunnelId`、`clusterId` 与 `tunnelPorts`，在侧栏展示当前宿主账号，并在所有诊断输出中自动脱敏连接码、JWT 与设备凭证。

## 使用方式

1. **首次连接**：在侧栏点击 **开启并生成连接码**。若电脑尚未登录微软账号，按提示点击 **在电脑上登录微软账号** 在浏览器完成登录（仅电脑需要登录，手机无需登录）。
2. **手机扫码或粘贴**：打开手机 Orca 内的 **扫描二维码**（或 **配对电脑**），扫描侧栏二维码（可点 **放大二维码** 全屏放大便于扫描）。无法扫码时可点击 **无法扫码？展开文本连接码** 并确认后复制（请勿通过聊天软件明文转发，复制后尽快清空剪贴板）。请勿使用 iPhone 系统相机直接扫码。二维码 120 秒后自动清屏隐藏（仅清屏，不使连接码失效）。
3. **日常重启后重连**：24 小时内电脑重启后，点击 **直接开启（沿用 24 小时内的连接码）** 即可恢复通道，手机自动重连。
4. **24 小时到期续连**：在侧栏点击 **刷新连接码** 生成新二维码，在手机上打开这台电脑并点 **刷新连接码** 重新扫码，原有聊天记录全部保留。
5. **停止、重置通道与设备吊销**：关闭侧栏不会停止通道；离开前点 **停止** 即可结束转发进程（不会删除固定通道）。展开 **高级与安全设置** 可：
   - 自定义固定通道名称、查看通道地址（仅供排查）或按需创建一次性临时通道；
   - 点击 **重置通道（作废所有旧连接码）** 停止并删除固定通道，立即使此前签发的所有 24 小时连接码永久失效；
   - 点击 **查看已配对设备** 按需列出已配对手机/远程 Orca 设备，并支持单设备即时 **吊销**。

## 排查与验证

- 运行单元测试：`node --test worker.test.mjs`
- 校验插件清单：`orca plugin check . --json`、`orca plugin validate . --json`
- 若 CLI 登录过期（如 `AADSTS` 或 token expired），侧栏会提示重新在电脑上登录微软账号。
- 诊断信息仅展示受限的状态码或错误类别，不记录或回显连接码、账号或通道原文。
- `qr.mjs` 为 `qrcode` 1.5.4 与 `dijkstrajs` 1.0.3 的离线打包文件，详见随附许可证。
