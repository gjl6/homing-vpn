// Package netcfg 生成并执行 Windows 网络配置命令（netsh）。
//
// 设计要点：
//   - 所有命令都用纯函数生成（[]Cmd），不解析 netsh 的本地化输出，只依赖退出码，
//     因此中文 / 英文系统都能用；
//   - 命令序列先「地址 → MTU → 接口 metric → 端点旁路路由 → 默认路由 → DNS」，
//     拆除时反序删除（接口删除由关闭 Wintun 设备完成，地址/DNS 随之消失）；
//   - 可通过 Runner 接口注入 fake，在单元测试里断言具体命令，不需要管理员权限。
package netcfg

import (
	"fmt"
	"net"
	"os/exec"
	"strconv"
	"strings"
	"syscall"

	"homing/client-win/internal/profile"
)

// 常量（不随系统语言变化）。
const (
	// TunnelMetric 是 Homing 虚拟网卡的接口 metric：必须比物理网卡小，
	// 这样加在虚拟网卡上的默认路由才会胜出（Windows 用「接口 metric + 路由 metric」比大小）。
	TunnelMetric = 1
	// BypassMetric 是端点旁路路由的 metric，/32 最长前缀匹配，必定优先。
	BypassMetric = 1
	// DefaultRouteMetric 是加在 Homing 接口上的默认路由 metric。
	DefaultRouteMetric = 1
)

// Cmd 一条待执行的外部命令。
type Cmd struct {
	Name     string   `json:"name"`
	Args     []string `json:"args"`
	Critical bool     `json:"critical,omitempty"` // 失败时是否视为致命错误
	What     string   `json:"what,omitempty"`     // 给用户看的中文说明
}

// String 返回带引号的可读命令行（--dry-run-connect 输出用）。
func (c Cmd) String() string {
	parts := make([]string, 0, len(c.Args)+1)
	parts = append(parts, c.Name)
	for _, a := range c.Args {
		if a == "" || strings.ContainsAny(a, " \t\"") {
			parts = append(parts, strconv.Quote(a))
		} else {
			parts = append(parts, a)
		}
	}
	return strings.Join(parts, " ")
}

// Runner 外部命令执行器（单元测试注入 fake）。
type Runner interface {
	// Run 执行命令并返回合并输出；出错时返回 *RunError。
	Run(name string, args ...string) (string, error)
}

// RunError 是命令执行失败的错误（保留原始输出便于诊断）。
type RunError struct {
	Command string
	Output  string
	Err     error
}

func (e *RunError) Error() string {
	if strings.TrimSpace(e.Output) != "" {
		return fmt.Sprintf("%s 失败: %v: %s", e.Command, e.Err, strings.TrimSpace(e.Output))
	}
	return fmt.Sprintf("%s 失败: %v", e.Command, e.Err)
}

func (e *RunError) Unwrap() error { return e.Err }

// ExecRunner 是生产环境用的执行器：隐藏子进程控制台窗口，避免 GUI 程序闪黑框。
type ExecRunner struct{}

// Run 实现 Runner。
func (ExecRunner) Run(name string, args ...string) (string, error) {
	cmd := exec.Command(name, args...)
	cmd.SysProcAttr = &syscall.SysProcAttr{
		HideWindow:    true,
		CreationFlags: 0x08000000, // CREATE_NO_WINDOW
	}
	out, err := cmd.CombinedOutput()
	text := string(out)
	if err != nil {
		return text, &RunError{Command: name + " " + strings.Join(args, " "), Output: text, Err: err}
	}
	return text, nil
}

// ExecPlan 依次执行计划里的命令。Critical 命令失败立即返回错误；
// 非致命命令失败只记录进 returned errors（调用方决定是否打警告）。
func ExecPlan(r Runner, cmds []Cmd) (criticalErr error, softErrs []error) {
	for _, c := range cmds {
		if _, err := r.Run(c.Name, c.Args...); err != nil {
			if c.Critical {
				return &stepError{What: c.What, Cmd: c, Err: err}, softErrs
			}
			softErrs = append(softErrs, &stepError{What: c.What, Cmd: c, Err: err})
		}
	}
	return nil, softErrs
}

type stepError struct {
	What string
	Cmd  Cmd
	Err  error
}

func (e *stepError) Error() string {
	what := e.What
	if what == "" {
		what = e.Cmd.String()
	}
	return fmt.Sprintf("%s: %v", what, e.Err)
}

func (e *stepError) Unwrap() error { return e.Err }

// EndpointRoute 一个「需要旁路隧道」的物理路由信息（由 netmon 采集）。
type EndpointRoute struct {
	IP        net.IP // 端点 IP（v4 或 v6）
	Interface string // 物理网卡 FriendlyName
	NextHop   net.IP // 物理网关；空表示 on-link（无网关，例如 PPPoE）
}

// Request 生成网络配置计划的输入。
type Request struct {
	Iface     string // 虚拟网卡名（Wintun 适配器名，固定 "Homing"）
	Profile   *profile.Profile
	Endpoints []EndpointRoute // 每个 peer 解析后的端点物理路由
}

// Plan 一次连接需要执行的命令集合。
type Plan struct {
	Setup   []Cmd `json:"setup"`
	Cleanup []Cmd `json:"cleanup"`
}

// BuildPlan 生成连接 / 清理命令。
//
// 顺序：地址 → MTU → 接口 metric → 端点旁路路由 → 隧道路由（默认路由最后） → DNS。
// 端点旁路路由必须在默认路由之前完成，否则加密后的 UDP 包会被默认路由送回隧道形成环路；
// 接口 metric 也要先于默认路由设置，因为 Windows 在路由加入时按当时的接口 metric 计算代价。
func BuildPlan(req Request) Plan {
	p := req.Profile
	iface := req.Iface
	if req.Iface == "" {
		iface = "Homing"
	}
	var plan Plan
	if p == nil {
		return plan
	}
	hasV4 := p.HasAddressFamily(false)
	hasV6 := p.HasAddressFamily(true)

	// 1) 地址。
	for _, addr := range p.Addresses {
		addr = strings.TrimSpace(addr)
		if addr == "" {
			continue
		}
		if strings.Contains(addr, ":") {
			if !strings.Contains(addr, "/") {
				addr += "/128"
			}
			plan.Setup = append(plan.Setup, Cmd{
				Name: "netsh", Args: []string{"interface", "ipv6", "add", "address", "interface=" + iface, "address=" + addr, "store=active"},
				// 只有配置不含 IPv4 地址时，IPv6 地址失败才算致命（部分系统禁用了 IPv6）。
				Critical: !hasV4, What: "配置 IPv6 地址 " + addr,
			})
		} else {
			if !strings.Contains(addr, "/") {
				addr += "/32"
			}
			plan.Setup = append(plan.Setup, Cmd{
				Name: "netsh", Args: []string{"interface", "ipv4", "add", "address", "name=" + iface, "address=" + addr, "store=active"},
				Critical: hasV4, What: "配置 IPv4 地址 " + addr,
			})
		}
	}

	// 2) MTU（只对配置里存在的协议族设置）。
	if hasV4 {
		plan.Setup = append(plan.Setup, Cmd{
			Name: "netsh", Args: []string{"interface", "ipv4", "set", "subinterface", "interface=" + iface, "mtu=" + strconv.Itoa(p.MTU), "store=active"},
			Critical: true, What: "设置 IPv4 MTU=" + strconv.Itoa(p.MTU),
		})
	}
	if hasV6 {
		plan.Setup = append(plan.Setup, Cmd{
			Name: "netsh", Args: []string{"interface", "ipv6", "set", "subinterface", "interface=" + iface, "mtu=" + strconv.Itoa(p.MTU), "store=active"},
			What: "设置 IPv6 MTU=" + strconv.Itoa(p.MTU),
		})
	}

	// 3) 接口 metric：让虚拟网卡的默认路由胜出。
	if hasV4 {
		plan.Setup = append(plan.Setup, Cmd{
			Name: "netsh", Args: []string{"interface", "ipv4", "set", "interface", "interface=" + iface, "metric=" + strconv.Itoa(TunnelMetric), "store=active"},
			Critical: true, What: "设置 Homing 接口 IPv4 metric=" + strconv.Itoa(TunnelMetric),
		})
	}
	if hasV6 {
		plan.Setup = append(plan.Setup, Cmd{
			Name: "netsh", Args: []string{"interface", "ipv6", "set", "interface", "interface=" + iface, "metric=" + strconv.Itoa(TunnelMetric), "store=active"},
			What: "设置 Homing 接口 IPv6 metric=" + strconv.Itoa(TunnelMetric),
		})
	}

	// 4) 端点旁路路由：让 WireGuard 的 UDP 加密包走物理网卡（最长前缀 /32 或 /128）。
	for _, ep := range req.Endpoints {
		if ep.IP == nil {
			continue
		}
		add, del := BypassRoute(ep)
		plan.Setup = append(plan.Setup, add)
		plan.Cleanup = append(plan.Cleanup, del)
	}

	// 5) 隧道路由：默认路由 / 配置的 AllowedIPs 网段走虚拟网卡。
	tunnelRoutes := tunnelRouteCmds(iface, p)
	plan.Setup = append(plan.Setup, tunnelRoutes...)
	for i := len(tunnelRoutes) - 1; i >= 0; i-- {
		plan.Cleanup = append(plan.Cleanup, deleteRouteCmd(tunnelRoutes[i]))
	}

	// 6) DNS 接管。
	if len(p.DNS) > 0 {
		plan.Setup = append(plan.Setup, dnsCmds(iface, p.DNS)...)
		plan.Cleanup = append(plan.Cleanup, dnsResetCmds(iface, p.DNS)...)
	}

	// 清理时先删隧道路由，最后再清 DNS；这里把 DNS 清理放到最前（反序执行时最后做）。
	// 实际拆除由 tunnel.Down 保证「先删路由/DNS，再关设备」，见 tunnel 包。
	return plan
}

// BypassRoute 生成「端点 IP 走物理网卡」的路由命令。
func BypassRoute(ep EndpointRoute) (add Cmd, del Cmd) {
	ip := ep.IP
	prefix := "128"
	family := "ipv6"
	if v4 := ip.To4(); v4 != nil {
		ip = v4
		prefix = "32"
		family = "ipv4"
	}
	routePrefix := ip.String() + "/" + prefix
	addArgs := []string{"interface", family, "add", "route", "prefix=" + routePrefix, "interface=" + ep.Interface}
	delArgs := []string{"interface", family, "delete", "route", "prefix=" + routePrefix, "interface=" + ep.Interface}
	if nh := ep.NextHop; nh != nil && !nh.IsUnspecified() {
		addArgs = append(addArgs, "nexthop="+nh.String())
		delArgs = append(delArgs, "nexthop="+nh.String())
	}
	addArgs = append(addArgs, "metric="+strconv.Itoa(BypassMetric), "store=active")
	delArgs = append(delArgs, "store=active")
	return Cmd{Name: "netsh", Args: addArgs, Critical: true, What: "添加端点旁路路由 " + routePrefix + " → " + ep.Interface},
		Cmd{Name: "netsh", Args: delArgs, What: "删除端点旁路路由 " + routePrefix}
}

// tunnelRouteCmds 生成走虚拟网卡的路由命令：默认路由（及配置的其它 AllowedIPs 网段）。
func tunnelRouteCmds(iface string, p *profile.Profile) []Cmd {
	var out []Cmd
	hasV4 := p.HasAddressFamily(false)
	seen := map[string]bool{}
	for _, peer := range p.Peers {
		for _, cidr := range peer.AllowedIPs {
			cidr = strings.TrimSpace(cidr)
			if cidr == "" {
				continue
			}
			ip, ipnet, err := net.ParseCIDR(cidr)
			if err != nil {
				continue
			}
			_ = ip
			norm := ipnet.String()
			if seen[norm] {
				continue
			}
			seen[norm] = true
			family := "ipv4"
			if strings.Contains(norm, ":") {
				family = "ipv6"
			}
			isDefault := norm == "0.0.0.0/0" || norm == "::/0"
			// 纯 IPv6 配置里 ::/0 失败才是致命的；双栈配置 IPv6 路由失败只记警告。
			critical := isDefault && (family == "ipv4" || !hasV4)
			out = append(out, Cmd{
				Name: "netsh", Args: []string{"interface", family, "add", "route", "prefix=" + norm,
					"interface=" + iface, "metric=" + strconv.Itoa(DefaultRouteMetric), "store=active"},
				Critical: critical, What: "添加隧道路由 " + norm + " → " + iface,
			})
		}
	}
	return out
}

// deleteRouteCmd 由「添加路由」命令生成对应的删除命令（metric 在删除时不需要）。
func deleteRouteCmd(add Cmd) Cmd {
	args := make([]string, 0, len(add.Args))
	for _, arg := range add.Args {
		switch {
		case arg == "add":
			args = append(args, "delete")
		case strings.HasPrefix(arg, "metric="):
			continue
		default:
			args = append(args, arg)
		}
	}
	return Cmd{Name: add.Name, Args: args, What: "删除隧道路由"}
}

// dnsCmds 生成接管 DNS 的命令（第一个为静态主 DNS，其余追加）。
func dnsCmds(iface string, servers []string) []Cmd {
	var out []Cmd
	v4Idx, v6Idx := 0, 0
	for _, s := range servers {
		s = strings.TrimSpace(s)
		if s == "" {
			continue
		}
		// 允许 "dns:port" 写法：netsh 只接受纯 IP，端口忽略。
		if host, _, err := net.SplitHostPort(s); err == nil {
			s = host
		}
		ip := net.ParseIP(strings.Trim(s, "[]"))
		if ip == nil {
			continue
		}
		family := "ipv4"
		idx := &v4Idx
		if ip.To4() == nil {
			family = "ipv6"
			idx = &v6Idx
		}
		(*idx)++
		if *idx == 1 {
			out = append(out, Cmd{
				Name: "netsh", Args: []string{"interface", family, "set", "dnsservers", "name=" + iface,
					"source=static", "address=" + ip.String(), "register=primary", "validate=no"},
				What: "设置 " + family + " DNS=" + ip.String(),
			})
		} else {
			out = append(out, Cmd{
				Name: "netsh", Args: []string{"interface", family, "add", "dnsservers", "name=" + iface,
					"address=" + ip.String(), "index=" + strconv.Itoa(*idx), "validate=no"},
				What: "追加 " + family + " DNS=" + ip.String(),
			})
		}
	}
	return out
}

// dnsResetCmds 生成还原 DNS 的命令（接口删除后本会随之消失，这里做幂等兜底）。
func dnsResetCmds(iface string, servers []string) []Cmd {
	hasV4, hasV6 := false, false
	for _, s := range servers {
		ip := net.ParseIP(strings.Trim(strings.TrimSpace(s), "[]"))
		if ip == nil {
			continue
		}
		if ip.To4() != nil {
			hasV4 = true
		} else {
			hasV6 = true
		}
	}
	var out []Cmd
	if hasV4 {
		// 注意：netsh 的 set dnsservers 没有 store= 参数（加上会被判参数错误）。
		out = append(out, Cmd{Name: "netsh", Args: []string{"interface", "ipv4", "set", "dnsservers", "name=" + iface, "source=dhcp"}, What: "还原 IPv4 DNS"})
	}
	if hasV6 {
		out = append(out, Cmd{Name: "netsh", Args: []string{"interface", "ipv6", "set", "dnsservers", "name=" + iface, "source=dhcp"}, What: "还原 IPv6 DNS"})
	}
	return out
}

// StaleCleanupCommands 返回「进程异常退出后下次启动」用来清理残留的命令：
// 删除默认路由、删除旁路路由、还原 DNS。地址 / MTU / metric 随接口消失自动清理。
func StaleCleanupCommands(iface string, p *profile.Profile, endpoints []EndpointRoute) []Cmd {
	plan := BuildPlan(Request{Iface: iface, Profile: p, Endpoints: endpoints})
	return plan.Cleanup
}

// FormatPlan 把计划渲染成多行文本（诊断 / --dry-run-connect 输出）。
func FormatPlan(plan Plan) string {
	var sb strings.Builder
	sb.WriteString("将执行以下 netsh 命令：\n\n[连接]\n")
	for i, c := range plan.Setup {
		fmt.Fprintf(&sb, "  %2d. %s\n", i+1, c.String())
	}
	if len(plan.Cleanup) > 0 {
		sb.WriteString("\n[断开清理]\n")
		for i, c := range plan.Cleanup {
			fmt.Fprintf(&sb, "  %2d. %s\n", i+1, c.String())
		}
	}
	return sb.String()
}
