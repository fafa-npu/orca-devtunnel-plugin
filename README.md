# MS Dev Tunnel · Windows 0.2.2

在原版 Orca 的右侧栏启动或复用插件自己启动的临时 Microsoft 私有 Dev Tunnel，调用官方 CLI 取得仅用于该隧道的 `connect` 口令，在本机离线合成手机连接码。无需修改桌面程序、安装 npm 包、填写 Entra ID 或复制口令。插件不注册应用，不请求匿名访问或 Orca Relay。它无法禁用原版 Orca 自身的其他服务或保证整台电脑没有 Relay 流量。

**先在 TestFlight 将 Orca DevTunnel 更新到 1.0.0 (7) 或更高版本**。第 6 版及更早版本不识别新连接码，请使用下方旧模式。公开插件不包含 iOS 应用，也不提供内测资格。

## 安装

1. 先取得公司许可。需要 Windows 本机原版 Orca ≥ 1.4.306、插件功能、Git、官方 [Dev Tunnels CLI](https://learn.microsoft.com/azure/developer/dev-tunnels/get-started)。将官方 `orca.exe`（CLI，不是桌面 GUI）和 `devtunnel.exe` 所在目录加入受信任的 PATH，重启 Orca。不要向插件输入任何密码、令牌或客户端密钥。
2. 在本机 PowerShell 中，首次安装执行：

   ```powershell
   orca plugin install fafa-npu/orca-devtunnel-plugin@main --environment local --json
   ```

   之前从该 GitHub 仓库默认分支安装的用户，请先停止旧隧道，改为执行：

   ```powershell
   orca plugin update fafa-npu.ms-dev-tunnel --environment local --json
   ```

3. 首次预期 `approval_required`，并非安装成功。检查来源、提交、指纹与权限，确认后自己执行 Orca 返回的审批命令。同源且未增加权限的更新通常保留批准。用 `orca plugin list --environment local --json` 核对 `fafa-npu.ms-dev-tunnel` 的版本为 `0.2.2`。固定提交不会自动前移，本地文件夹安装也不跟踪 GitHub。若插件系统关闭，在设置 → Plugins 手动开启。打开右侧栏 **MS Dev Tunnel**。

**权限**：`trusted-worker` 是具有当前 Windows 用户权限的独立 Node 进程，不是沙盒。没有额外 Orca API 能力（`capabilities: []`）。连接、启动或出码时调用 `orca pair --mobile --address 127.0.0.1 --environment local --json` 取得或创建手机配对并读取真实端口。**原版 Orca 可能因此将监听扩展到局域网**，指定回环地址只控制配对地址；停止隧道不恢复监听。请先核对防火墙和公司策略。插件调用 `devtunnel host -p <端口> --protocol http`，不接管其他进程的隧道。

## 使用

1. 打开侧栏点 **连接手机**，在电脑名下方查看进度。已登录时无需其他操作。只有 CLI 明确提示未登录才点 **登录微软并继续**，在官方 CLI 打开的浏览器完成登录和必要批准。若被拒绝请停止，联系管理员，不要改用匿名访问。登录时若切走面板，回来后请按提示点 **连接手机** 重新出码。
2. 码在同一面板内、旧模式上方，不弹窗。iPhone 首次从 **动态 → 连接你的电脑 → 扫描二维码** 进入，允许相机访问，扫描一次，核对电脑名和手机上的完整隧道地址后点 **连接**。已有 SSO 配置和旧地址覆盖不参与此次扫码。只扫自己的电脑，不要截图、分享或上传。**60 秒隐藏仅清屏，不使口令失效或撤销配对**。隐藏或重开侧栏不会自动显示旧码，点 **连接手机** 重新出码。
3. 短暂离线请等待自动恢复。需要更新口令或隧道地址时，在原电脑重新点 **连接手机**，在手机原电脑页点 **扫码恢复**，也可从电脑菜单的 **更新隧道访问权限** 进入。核对后确认。手机使用原电脑公钥和原设备身份验证，不以名称为准，不重新创建会话。电脑不在身边请等待；原配对被撤销或电脑密钥已更换时不能用此方式恢复。

关闭侧栏不停止隧道。离开前点 **停止**，确认进程已退出；若崩溃，请检查任务管理器。必要时在原版 Orca 撤销已配对设备或未使用的配对链接。

二维码会随侧栏大小和显示缩放自动调整，保留四周白边。如果码很密、手机难以识别，请拉宽侧栏并留出足够高度。调整大小不会更换配对码或延长显示时间。

### 旧模式

展开 **旧模式**，点 **启动私有隧道** 后使用普通码或配置码。

**TestFlight 1.0.0 (3) 现在可用**：不填两个 ID，点 **生成普通配对码**。iPhone 在 Orca 扫码页清除之前的隧道覆盖，再扫普通码。核对主机后选择手动登录或 **Paste connect token**。仅使用获准、对应本隧道且未过期的 connect 口令，勿粘贴到电脑插件。已有的先扫口令码、再扫原版桌面码流程仍可用。第 3 版不能自动导入应用配置。

**Entra 配置码**：仅限管理员已为 Orca 批准的公共客户端，注册回调 `orca-devtunnel://auth`，允许 Microsoft Dev Tunnels 委托权限并按组织要求完成同意。手机请求 `46da2f7e-b5ef-422a-88d4-2a7f9de6a0b2/.default` 和 `offline_access`，前者是服务资源而非客户端 ID。将应用程序 ID 和目录 ID（各为非零 GUID）填入侧栏，点 **生成配置配对码**。仅校验格式，不证明权限；两项只在面板内存中使用。手机在 Orca 内扫描、核对主机及两项 ID 后确认，使用系统浏览器 PKCE 登录。二维码不能指定授权服务器、回调或自定义权限。无此注册时用普通码，不借用其他应用身份。

## 排查与验证范围

`devtunnel host` 需要持续运行，非主动退出即使退出码是 0 也无法继续转发。45 秒未识别地址会尝试停止。面板保留失败阶段、退出码或信号及首个识别到的错误，不自动重启。状态持续显示不等于多次启动。

「取得地址前」表示插件尚未接受与本机端口匹配的地址，不代表 CLI 一定没有输出。「未收到有效输出」表示两个输出流都没有可读内容；「有输出，但未识别错误类型」表示内容不符合已知规则。插件只在本机处理本次命令输出，不另发探测请求，不记录或回显原文。仅在明确的错误格式下显示受限的 HTTP 状态、系统错误码、HRESULT 或证书验证失败、超时等固定提示。退出码 1 本身不能证明是登录、网络或策略问题。

反馈时只提供阶段、退出码或信号、面板的固定诊断类别或代码和 CLI 版本，不发截图、命令输出、地址、账号或口令。

插件按[官方 CLI 契约](https://learn.microsoft.com/azure/developer/dev-tunnels/cli-commands)调用 `devtunnel user show` 和 `devtunnel token <隧道ID>.<区域> --scopes connect`，只接受单个 JWT，校验权限、有效期、隧道、区域及可选端口。输出无法核对或超出二维码容量时停止出码，不退回其他授权方式。`node --test worker.test.mjs` 可运行模拟测试。未在 Windows 真实账号、隧道或 iPhone 上联调。`qr.mjs` 是 qrcode 1.5.4 的 core/qrcode.js 与 dijkstrajs 1.0.3 的 esbuild 离线包，见随附许可证。
