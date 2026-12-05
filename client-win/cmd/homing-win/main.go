//go:build windows

// homing-win 是归途 Homing 的 Windows 客户端。
//
// 正常运行（双击）会：
//  1. 检查管理员权限，不是管理员则用 UAC 提权重启自己；
//  2. 单实例互斥体，重复启动会把已有窗口拉到前台；
//  3. 启动 daemon + 原生窗口 + 系统托盘。
//
// 诊断模式（不需要管理员权限，建议用同目录的 homing-win-console.exe 运行）：
//
//	homing-win.exe --selftest
//	homing-win.exe --dry-run-connect <配置文件路径 | 本地配置 ID / 名称 / 序号>
//	homing-win.exe --ui-selftest
//	homing-win.exe --version
package main

import (
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"time"

	"homing/client-win/internal/app"
	"homing/client-win/internal/ui"
)

// 判断是否为交互式 GUI 模式。
func main() {
	var (
		selftest = flag.Bool("selftest", false, "打印诊断信息（版本 / wintun.dll / 配置解析 / 网络签名），不需要管理员")
		dryRun   = flag.String("dry-run-connect", "", "打印连接某配置将执行的 netsh 命令，不创建适配器、不需要管理员")
		version  = flag.Bool("version", false, "打印版本号")
		dataDir  = flag.String("data-dir", "", "覆盖数据目录（默认 %ProgramData%\\Homing，诊断用）")
		uiTest   = flag.Bool("ui-selftest", false, "创建并显示主窗口约 2 秒后自动退出（UI 自检，不需要管理员）")
		uiShot   = flag.String("ui-screenshot", "", "把主窗口截图保存为 PNG 后退出（UI 自检，不需要管理员）")
		uiFrames = flag.String("ui-frames", "", "连续抓取多帧到目录，用于排查界面闪烁（UI 诊断，不需要管理员）")
	)
	flag.Usage = func() {
		fmt.Fprintf(os.Stderr, "归途 Homing Windows 客户端 %s\n\n用法：\n", app.Version)
		fmt.Fprintf(os.Stderr, "  homing-win.exe                           启动图形界面（需要管理员权限，会自动请求 UAC）\n")
		fmt.Fprintf(os.Stderr, "  homing-win.exe --selftest                诊断信息（不需要管理员）\n")
		fmt.Fprintf(os.Stderr, "  homing-win.exe --dry-run-connect <配置>   打印将执行的 netsh 命令（配置文件路径，或本地配置 ID/名称/序号）\n")
		fmt.Fprintf(os.Stderr, "  homing-win.exe --ui-selftest             创建主窗口约 2 秒后自动退出（UI 自检，不需要管理员）\n")
		fmt.Fprintf(os.Stderr, "  homing-win.exe --ui-screenshot <png>     把主窗口截图保存为 PNG 后退出（UI 自检，不需要管理员）\n")
		fmt.Fprintf(os.Stderr, "  homing-win.exe --ui-frames <目录>        连续抓帧到目录，用于排查闪烁（UI 诊断，不需要管理员）\n")
		fmt.Fprintf(os.Stderr, "  homing-win.exe --version                 打印版本号\n\n可选参数：\n")
		flag.PrintDefaults()
	}
	flag.Parse()

	if *version {
		fmt.Printf("%s %s (%s/%s)\n", app.AppName, app.Version, runtime.GOOS, runtime.GOARCH)
		return
	}
	if *selftest {
		os.Exit(runSelfTest(*dataDir))
	}
	if *dryRun != "" {
		os.Exit(runDryRun(*dryRun, *dataDir))
	}
	if *uiTest {
		os.Exit(runUISelfTest(*dataDir))
	}
	if *uiShot != "" {
		os.Exit(runUIScreenshot(*uiShot, *dataDir))
	}
	if *uiFrames != "" {
		os.Exit(runUIFrames(*uiFrames, *dataDir))
	}
	if flag.NArg() > 0 {
		app.MessageBox(app.AppName, "无法识别的参数："+flag.Arg(0)+"\n\n请查看 --help 或使用 --selftest / --dry-run-connect。", app.MsgBoxIconWarning)
		os.Exit(2)
	}
	os.Exit(runGUI(*dataDir))
}

// runGUI 启动图形界面。
func runGUI(dataDir string) int {
	if dataDir != "" {
		_ = os.Setenv("HOMING_DATA_DIR", dataDir)
	}
	// 1) 管理员权限：不是管理员就用 UAC 提权重启自身。
	if !app.IsElevated() {
		if err := app.RelaunchElevated(); err != nil {
			app.MessageBox(app.AppName,
				"归途 Homing 需要管理员权限才能创建虚拟网卡和管理路由。\n\n"+err.Error(),
				app.MsgBoxIconError)
			return 1
		}
		return 0
	}
	// 2) 单实例。
	release, already, err := app.AcquireSingleInstance(app.MutexName)
	if err != nil {
		app.MessageBox(app.AppName, "初始化失败："+err.Error(), app.MsgBoxIconError)
		return 1
	}
	if already {
		if !app.ActivateExistingWindow(app.MainWindowTitle) {
			app.MessageBox(app.AppName,
				"归途 Homing 已经在运行（可能最小化在系统托盘）。\n\n请在屏幕右下角托盘区双击图标打开主窗口。",
				app.MsgBoxIconInformation)
		}
		return 0
	}
	defer release()

	// 3) 控制器 + 主循环。
	ctrl, err := app.New()
	if err != nil {
		app.MessageBox(app.AppName, "初始化数据目录失败：\n"+err.Error(), app.MsgBoxIconError)
		return 1
	}
	ctrl.Start()
	defer ctrl.Shutdown()

	// 4) 关机 / 注销时清理网络（装不上也不影响正常退出）。
	if hook, herr := app.InstallSessionEndHook(func() { ctrl.Shutdown() }); herr == nil {
		defer hook.Close()
	} else {
		ctrl.Logf("安装关机清理钩子失败（不影响正常退出）: %v", herr)
	}

	// 5) 窗口 + 托盘（阻塞到退出）。
	if err := ui.Run(ctrl); err != nil {
		app.MessageBox(app.AppName, "界面启动失败：\n"+err.Error(), app.MsgBoxIconError)
		return 1
	}
	return 0
}

// runUISelfTest 创建主窗口并短暂显示后退出：不需要管理员权限，用于验证
// exe 内嵌资源（manifest → Common Controls 6）与 walk 窗口/托盘初始化正常。
// 使用临时数据目录，不读写用户的 %ProgramData%\Homing，也不会连接隧道。
func runUISelfTest(dataDir string) int {
	if dataDir == "" {
		dataDir = filepath.Join(os.TempDir(), "homing-uitest")
	}
	_ = os.Setenv("HOMING_DATA_DIR", dataDir)
	ctrl, err := app.New()
	if err != nil {
		fmt.Fprintln(os.Stderr, "UI SELFTEST FAIL: 初始化失败:", err)
		return 1
	}
	ctrl.Start()
	defer ctrl.Shutdown()
	if err := ui.RunSelfTest(ctrl, 2*time.Second); err != nil {
		fmt.Fprintln(os.Stderr, "UI SELFTEST FAIL:", err)
		return 1
	}
	fmt.Println("UI SELFTEST OK: 主窗口与托盘创建成功（2 秒后自动退出）")
	return 0
}

// runUIScreenshot 创建主窗口、等布局稳定后截图保存为 PNG，然后退出。
// 不需要管理员权限，用于无可见桌面/无人值守时核对界面渲染效果。
func runUIScreenshot(pngPath, dataDir string) int {
	if dataDir == "" {
		dataDir = filepath.Join(os.TempDir(), "homing-uitest")
	}
	_ = os.Setenv("HOMING_DATA_DIR", dataDir)
	ctrl, err := app.New()
	if err != nil {
		fmt.Fprintln(os.Stderr, "UI SCREENSHOT FAIL: 初始化失败:", err)
		return 1
	}
	ctrl.Start()
	defer ctrl.Shutdown()
	if err := ui.RunScreenshot(ctrl, pngPath, 3*time.Second); err != nil {
		fmt.Fprintln(os.Stderr, "UI SCREENSHOT FAIL:", err)
		return 1
	}
	fmt.Println("UI SCREENSHOT OK:", pngPath)
	return 0
}

// runUIFrames 连续抓取多帧到目录，用于排查界面闪烁/重绘问题。
func runUIFrames(dir, dataDir string) int {
	if dataDir == "" {
		dataDir = filepath.Join(os.TempDir(), "homing-uitest")
	}
	_ = os.Setenv("HOMING_DATA_DIR", dataDir)
	ctrl, err := app.New()
	if err != nil {
		fmt.Fprintln(os.Stderr, "UI FRAMES FAIL: 初始化失败:", err)
		return 1
	}
	ctrl.Start()
	defer ctrl.Shutdown()
	if err := ui.RunFrames(ctrl, dir); err != nil {
		fmt.Fprintln(os.Stderr, "UI FRAMES FAIL:", err)
		return 1
	}
	fmt.Println("UI FRAMES OK:", dir)
	return 0
}
