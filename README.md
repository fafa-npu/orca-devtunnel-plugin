# MS Dev Tunnel · Windows 试用版 0.1.0

在原版 Orca 的右侧栏启动、停止一个临时的 Microsoft 私有 Dev Tunnel，离线生成手机配对码。无需修改桌面程序，也无需安装 npm 包。插件不注册应用、不登录账号、不发放令牌，不请求匿名访问或 Orca Relay。它无法禁用原版 Orca 自身的其他服务或保证整台电脑没有 Relay 流量。

## 安装

1. 先取得公司许可。需要 Windows 本机原版 Orca ≥ 1.4.306、插件功能、Git、官方 [Dev Tunnels CLI](https://learn.microsoft.com/azure/developer/dev-tunnels/get-started)。将官方 `orca.exe`（CLI，不是桌面 GUI）和 `devtunnel.exe` 所在目录加入受信任的 PATH，重启 Orca。在 PowerShell 核实 `Get-Command orca.exe,devtunnel.exe`，自行执行 `devtunnel user login`。不要向插件输入任何密码、令牌或客户端密钥。
2. Git 须能免交互读取此私有仓库（例如用 Git Credential Manager）。在本机 PowerShell 执行：

   ```powershell
   orca plugin install fafa-npu/orca-devtunnel-plugin --environment local --json
   ```

3. 首次预期 `approval_required`，并非安装成功。检查来源、提交、指纹与权限，确认后自己执行 Orca 返回的审批命令。若插件系统关闭，在设置 → Plugins 手动开启。打开右侧栏 **MS Dev Tunnel**。

**权限**：`trusted-worker` 是具有当前 Windows 用户权限的独立 Node 进程，不是沙盒。没有额外 Orca API 能力（`capabilities: []`）；状态栏项保持 worker 常驻，详细状态在侧栏。只有点击启动才调用 `orca pair --mobile --address 127.0.0.1 --environment local --json` 取得或创建手机配对并读取真实端口。**原版 Orca 可能因此将监听扩展到局域网**，指定回环地址只控制配对地址；停止隧道不恢复监听。请先核对防火墙和公司策略。插件调用 `devtunnel host -p <端口> --protocol http`，不接管已有隧道，也不传入自定义命令或任意端口。

## 使用

点击 **启动私有隧道**，核对显示的 `隧道ID-端口.区域.devtunnels.ms`。运行中仅表示 CLI 未退出并已输出匹配地址，不保证外网畅通。点击生成配对码会重新核对本机端口；二维码包含敏感 Orca 设备配对凭据，仅供自己的手机扫描。不要截图、分享或上传。二维码在本机生成，60 秒后隐藏，**隐藏不撤销**；必要时在原版 Orca 管理已配对设备，或用 `orca pair devices` 和 `orca pair revoke <设备ID>`。关闭侧栏不停止隧道。离开前点击 **停止**，确认进程已退出；若崩溃，请检查任务管理器。再启动可能换地址，旧手机记录不会自动迁移。

**TestFlight 1.0.0 (3) 现在可用**：不填两个 ID，点 **生成普通配对码**。iPhone 在 Orca 扫码页清除之前的隧道覆盖，再扫普通码。核对主机后选择手动登录或 **Paste connect token**。仅使用获准、对应本隧道且未过期的 connect 口令，勿粘贴到电脑插件。已有的先扫口令码、再扫原版桌面码流程仍可用。第 3 版不能自动导入应用配置。

**新版自维护 iOS（尚未发布，不随本仓库安装）**：仅限管理员已为 Orca 批准的公共客户端，注册回调 `orca-devtunnel://auth`，允许 Microsoft Dev Tunnels 委托权限并按组织要求完成同意。手机请求 `46da2f7e-b5ef-422a-88d4-2a7f9de6a0b2/.default` 和 `offline_access`，前者是服务资源而非客户端 ID。将应用程序 ID 和目录 ID（各为非零 GUID）填入侧栏，点 **生成配置配对码**。仅校验格式，不证明权限；两项只在面板内存中使用。手机在 Orca 内扫描、核对主机及两项 ID 后确认，使用系统浏览器 PKCE 登录。二维码不能指定授权服务器、回调或自定义权限。无此注册时用普通码，不借用其他应用身份。

## 排查与验证范围

45 秒未识别地址会尝试停止。检查 CLI 登录、PATH、网络和本机配对；502/503 请检查 PC 与转发端口。权限拒绝请联系管理员，不要开启匿名访问。私库克隆失败时先检查 Git 凭据，勿把凭据写到 URL。可用 `node --test worker.test.mjs` 运行模拟测试。仅做模拟 CLI、离线编码和 Orca 包检查，未在 Windows 真实账号、隧道或 iPhone 上联调。`qr.mjs` 是 qrcode 1.5.4 的 core/qrcode.js 与 dijkstrajs 1.0.3 的 esbuild 离线包，见随附许可证。
