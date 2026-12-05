归途 Homing Windows 客户端 1.0.1
================================

一、这是什么
------------
归途 Homing 的 Windows 桌面客户端：原生窗口 + 系统托盘，使用 WireGuard 用户态
隧道（wintun 虚拟网卡），支持多配置、公告板端点自动跟随、断线自愈、换网自动重建、
开机自启和日志导出。


二、安装 / 首次运行
--------------------
1. 把 zip 解压到任意目录（建议路径不含中文和空格，例如 D:\Homing）。解压后应有：

     homing-win.exe            图形界面主程序
     homing-win-console.exe    命令行诊断版（可选，排障用）
     wintun.dll               虚拟网卡驱动 DLL（不能删除！）
     homing.ico               程序图标
     README.txt               本说明
     wintun-LICENSE.txt       wintun 的许可证（GPLv2）

2. 双击 homing-win.exe。程序需要管理员权限（创建虚拟网卡、添加路由、修改 DNS），
   Windows 会弹出 UAC 询问，点「是」。

   * 每次启动都会请求一次管理员权限，这是 Windows 对管理员程序的限制。
   * 不要单独移动 homing-win.exe：wintun.dll 必须和它在同一个目录。
   * 如果被杀毒软件拦截 wintun.dll，请把整个目录加入信任列表。

3. 首次运行会自动创建数据目录：C:\ProgramData\Homing\
      profiles.json   已导入的配置（原文保存）
      settings.json   设置（开机自启等）
      state.json      异常退出时的网络清理计划（自动生成/删除）
      logs\           按天滚动的运行日志


三、导入配置并连接
------------------
1. 在服务端管理台找到你的客户端，下载配置：得到 JSON 文件（例如 homing-xxx.json）。
   如果手上是标准 WireGuard .conf 文件也可以导入（公告板等功能以 JSON 为准）。

2. 打开客户端窗口：
   * 点「导入文件…」选择下载的 JSON / .conf；或
   * 点「粘贴导入…」，把配置文本粘贴进去再点「导入」。

3. 在配置列表里选中它，点「连接」（或直接双击该行）。

4. 状态卡会显示：连接状态、当前配置、端点、最近握手、收发流量、探针状态、
   公告板摘要、代理出口、物理网络。窗口底部是运行日志。

5. 关闭窗口 = 最小化到系统托盘（不会断开）。要真正退出请用托盘菜单「退出」，
   退出时会自动清理路由 / DNS 并关闭虚拟网卡。


四、系统托盘
------------
托盘菜单：显示主窗口 / 连接 / 断开 / 强制重建 / 退出。
双击托盘图标打开主窗口。

* 「强制重建」= 重新读取当前配置，把隧道整条拆掉重建（不断开连接状态），
  用于换网后异常、网关端点变化等场景。
* 换网（切换 Wi-Fi、插拔网线、IP 变化）会被自动检测，2 秒防抖后自动整条重建；
  重建后 12 秒仍无握手会自动再重建（最多 2 次）。


五、防火墙 / 网络说明
----------------------
* 客户端不监听任何入站端口（WireGuard 用户态只主动发起出站 UDP），
  一般不需要为它放行防火墙入站规则。
* 需要能访问管理台下发的网关端点端口（UDP）与公告板 DNS 记录。
* 如果所在网络限制 UDP 或需要登录认证（学校 / 公司网络），隧道可能连不上，
  日志会显示一直未握手。
* 若同时开着其它 VPN / 代理工具（Clash 等），可能出现路由冲突，建议先退出它们。


六、常见问题 / 故障排查
------------------------
1. 状态一直是「已连接（等待握手）」
   * 检查网络是否正常、配置是否过期（在管理台重新下载）。
   * 点「强制重建」再试；看日志面板里「仍未握手」「端点回退」等提示。
   * 可能是防火墙限 UDP，或网关端口被运营商封锁。

2. 提示「wintun.dll 不可用 / 创建 Wintun 适配器失败」
   * 确认 wintun.dll 与 homing-win.exe 在同一目录。
   * 用命令行运行诊断：homing-win-console.exe --selftest
   * 检查杀毒软件是否隔离了 wintun.dll。

3. 点了「是」以外的 UAC 按钮
   * 程序无法工作，重新双击并允许管理员权限。

4. 换网后连不上
   * 换网会自动重建；若仍不行，点「强制重建」或「断开→连接」。

5. 代理出口按钮
   * 需要隧道已连接，且服务端管理台给了本客户端「代理自助」权限；
     未授权时会显示服务端返回的中文提示。

6. 命令行诊断（不需要管理员权限，建议先复制 homing-win-console.exe 到主程序目录）
     homing-win-console.exe --version
     homing-win-console.exe --selftest
     homing-win-console.exe --ui-selftest           （窗口自检：显示 2 秒后自动退出）
     homing-win-console.exe --dry-run-connect <配置.json>
     homing-win-console.exe --dry-run-connect 1        （本地第 1 份配置）


七、卸载 / 清理
----------------
1. 托盘菜单「退出」（会删除路由、还原 DNS、关闭虚拟网卡）。
2. 打开「设置…」，关闭「开机自启」（会删除计划任务 HomingWinClient）。
3. 删除数据目录 C:\ProgramData\Homing（配置/设置/日志都在这里）。
4. 删除本程序目录即可完全卸载（客户端不写注册表，除计划任务外无残留）。


八、版本
--------
1.0.1（Windows amd64，纯 Go / 无 cgo）
  * 修复 1.0.0 在部分机器上「界面启动失败：TTM_ADDTOOL failed」的问题：
    exe 未内嵌 Common Controls 6.0 manifest，walk 初始化系统托盘/工具提示失败；
    1.0.1 已内嵌 manifest（并顺带修正状态卡网格布局）。
隧道：WireGuard 用户态（wireguard-go）+ Wintun 0.14.1
WireGuard 是 Jason A. Donenfeld 的注册商标；wintun.dll 来自 https://www.wintun.net/
