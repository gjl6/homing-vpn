//go:build windows

package main

import (
	"fmt"
	"net"
	"os"
	"runtime"
	"strings"
	"time"

	"homing/client-win/internal/app"
	"homing/client-win/internal/discovery"
	"homing/client-win/internal/netcfg"
	"homing/client-win/internal/netmon"
	"homing/client-win/internal/profile"
	"homing/client-win/internal/store"
	"homing/client-win/internal/tunnel"
)

// selftest 用的样例配置（密钥均为公开示例值，不是真实凭据）。
const sampleJSON = `{
  "format": "homing-profile/1",
  "name": "示例配置（JSON）",
  "privateKey": "yAnz5TF+lXXJte14tji3zlMNq+hd2rYUIgJBgB3fBmk=",
  "addresses": ["10.8.0.5/32", "fdcc:ad94:bacf:61a4::cafe:5/128"],
  "mtu": 1420,
  "dns": ["192.168.1.1"],
  "peers": [{
    "publicKey": "xTIBA5rboUvnH4htodjb6e697QjLERt1NAB4mZqp8Dg=",
    "presharedKey": "FpCyhws9cxwWoV4xELtfJvjJN+zQVRPISllRWgeopVE=",
    "allowedIps": ["0.0.0.0/0", "::/0"],
    "endpoint": "203.0.113.10:9612",
    "persistentKeepalive": 25
  }],
  "discovery": {"enabled": true, "record": "vpn.example.com", "autoFollow": true, "preferred": "auto", "interval": 30}
}`

const sampleConf = `[Interface]
PrivateKey = yAnz5TF+lXXJte14tji3zlMNq+hd2rYUIgJBgB3fBmk=
Address = 10.8.0.9/32
DNS = 192.168.1.1
MTU = 1400
# homing:discovery.record=vpn.example.com
# homing:endpoints=203.0.113.10:9612,192.168.1.10:51830

[Peer]
PublicKey = xTIBA5rboUvnH4htodjb6e697QjLERt1NAB4mZqp8Dg=
AllowedIPs = 0.0.0.0/0
Endpoint = 203.0.113.10:9612
`

// runSelfTest 打印诊断信息（不需要管理员权限）。
func runSelfTest(dataDir string) int {
	failures := 0
	section := func(title string) {
		fmt.Printf("\n== %s ==\n", title)
	}
	fmt.Printf("归途 Homing Windows 客户端 %s\n", app.Version)
	fmt.Printf("构建信息：%s/%s，Go %s\n", runtime.GOOS, runtime.GOARCH, runtime.Version())
	fmt.Printf("管理员权限：%s\n", yesNo(app.IsElevated()))
	fmt.Printf("时间：%s\n", time.Now().Format("2006-01-02 15:04:05"))

	section("数据目录")
	dir := dataDir
	if dir == "" {
		dir = dataDirOrDefault()
	}
	fmt.Printf("目录：%s\n", dir)
	if st, err := os.Stat(dir); err == nil {
		fmt.Printf("状态：已存在（%s）\n", st.Mode())
	} else {
		fmt.Printf("状态：不存在（首次以管理员运行会自动创建）\n")
	}
	if canWriteDir(dir) {
		fmt.Printf("可写：是\n")
	} else {
		fmt.Printf("可写：否（普通权限下 ProgramData 可能不可写，属正常）\n")
	}

	section("wintun.dll")
	if ver, path, err := tunnel.CheckWintun(); err == nil {
		fmt.Printf("状态：正常\n版本：%s\n路径：%s\n", ver, path)
	} else {
		fmt.Printf("状态：不可用\n原因：%v\n", err)
		fmt.Printf("查找路径：\n")
		for _, p := range tunnel.WintunSearchPaths() {
			fmt.Printf("  - %s\n", p)
		}
		failures++
	}

	section("配置解析样例")
	if p, err := profile.Parse([]byte(sampleJSON)); err != nil {
		fmt.Printf("[失败] JSON 配置：%v\n", err)
		failures++
	} else {
		fmt.Printf("[OK] JSON：%s\n", p.Summary())
		fmt.Printf("     候选端点 %d 个，公告板=%v（%s），探针 %ds/%ds，MTU=%d\n",
			len(p.CandidateEndpoints()), p.Discovery.Enabled, p.Discovery.Record,
			p.Probe.Interval, p.Probe.IdleInterval, p.MTU)
	}
	if p, err := profile.Parse([]byte(sampleConf)); err != nil {
		fmt.Printf("[失败] .conf 配置：%v\n", err)
		failures++
	} else {
		fmt.Printf("[OK] .conf：%s\n", p.Summary())
		fmt.Printf("     候选端点 %d 个，DNS=%v\n", len(p.CandidateEndpoints()), p.DNS)
	}
	if _, err := profile.Parse([]byte("这不是配置")); err == nil {
		fmt.Printf("[失败] 非法配置没有被拒绝\n")
		failures++
	} else {
		fmt.Printf("[OK] 非法配置被正确拒绝：%v\n", err)
	}

	section("物理网络")
	snap, err := netmon.Collect()
	if err != nil {
		fmt.Printf("[失败] 采集网络状态：%v\n", err)
		failures++
	} else {
		fmt.Printf("%s\n", snap.Summary())
		fmt.Printf("默认接口 ifIndex：v4=%d v6=%d，有默认路由=%v\n", snap.BestV4Index, snap.BestV6Index, snap.HasDefault)
		fmt.Printf("公网 IPv6：%v\n", yesNo(snap.HasGlobalIPv6()))
		fmt.Printf("物理 DNS：%v\n", strings.Join(snap.PhysicalDNS(), "，"))
		fmt.Printf("网络签名指纹（sha256 前 16 位）：%s\n", shortHash(snap.Fingerprint()))
		fmt.Printf("签名明细：\n")
		for _, line := range strings.Split(snap.Fingerprint(), "\n") {
			fmt.Printf("  %s\n", line)
		}
		if netmon.HasDefaultRoute() {
			if route, err := netmon.RouteFor(net.ParseIP("223.5.5.5")); err == nil {
				fmt.Printf("到 223.5.5.5 的物理出口：%s（ifIndex=%d，网关=%v）\n", route.Interface, route.IfIndex, route.NextHop)
			}
		}
	}

	section("网络配置命令生成（dry-run 样例）")
	if p, err := profile.Parse([]byte(sampleJSON)); err == nil {
		var routes []netcfg.EndpointRoute
		if r, err := netmon.RouteFor(net.ParseIP("203.0.113.10")); err == nil {
			routes = append(routes, netcfg.EndpointRoute{IP: net.ParseIP("203.0.113.10"), Interface: r.Interface, NextHop: r.NextHop})
		}
		plan := netcfg.BuildPlan(netcfg.Request{Iface: tunnel.IfaceName, Profile: p, Endpoints: routes})
		fmt.Printf("将执行 %d 条连接命令、%d 条清理命令，例如：\n", len(plan.Setup), len(plan.Cleanup))
		for i, c := range plan.Setup {
			if i >= 5 {
				fmt.Printf("  …（共 %d 条，完整内容用 --dry-run-connect 查看）\n", len(plan.Setup))
				break
			}
			fmt.Printf("  %s\n", c.String())
		}
	}

	section("公告板 DNS 服务器候选")
	if p, err := profile.Parse([]byte(sampleJSON)); err == nil {
		fmt.Printf("%v\n", discovery.DNSServers(p, snap.PhysicalDNS()))
	}

	section("开机自启计划任务")
	if app.AutoStartTaskExists() {
		fmt.Printf("状态：已设置（任务名 %s）\n", app.AutoStartTaskName)
	} else {
		fmt.Printf("状态：未设置\n")
	}

	section("本地配置")
	if pf, err := readProfiles(dir); err != nil {
		fmt.Printf("读取失败（首次运行属正常）：%v\n", err)
	} else {
		fmt.Printf("共 %d 份配置\n", len(pf))
	}

	fmt.Printf("\n== 结论 ==\n")
	if failures > 0 {
		fmt.Printf("发现 %d 个问题（见上）。图形界面仍可能正常工作，但建议先解决 wintun.dll 问题。\n", failures)
		return 1
	}
	fmt.Printf("自检通过：wintun.dll 可用，配置解析与网络采集正常。\n")
	fmt.Printf("提示：真实隧道连接需要管理员权限，请双击 homing-win.exe（会弹 UAC）。\n")
	return 0
}

func dataDirOrDefault() string {
	return store.DefaultDir()
}

// canWriteDir 尝试写一个临时文件判断目录可写（不存在时尝试创建）。
func canWriteDir(dir string) bool {
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return false
	}
	f, err := os.CreateTemp(dir, ".selftest-*")
	if err != nil {
		return false
	}
	name := f.Name()
	_ = f.Close()
	_ = os.Remove(name)
	return true
}

// shortHash 用 FNV-1a 生成短的稳定摘要（仅用于打印，不是安全哈希）。
func shortHash(s string) string {
	var h uint64 = 14695981039346656037
	for i := 0; i < len(s); i++ {
		h ^= uint64(s[i])
		h *= 1099511628211
	}
	return fmt.Sprintf("%016x", h)
}

func yesNo(v bool) string {
	if v {
		return "是"
	}
	return "否"
}

// readProfiles 只读取配置数量（不创建目录，普通权限也能用）。
func readProfiles(dir string) ([]string, error) {
	s, err := store.New(dir)
	if err != nil {
		// 没有权限创建时，直接读已有文件。
		data, rerr := os.ReadFile(dir + `\profiles.json`)
		if rerr != nil {
			return nil, err
		}
		return []string{string(data)}, nil
	}
	pf, err := s.LoadProfiles()
	if err != nil {
		return nil, err
	}
	out := make([]string, 0, len(pf.Profiles))
	for _, p := range pf.Profiles {
		out = append(out, p.Name)
	}
	return out, nil
}
