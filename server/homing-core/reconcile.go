package main

// 周期校准（reconcile）：把内核数据面收敛到数据文件描述的期望状态。
//
// 1.3.0 自愈改造后每轮 reconcile 都会：
//   - 校验接口存在、UP、MTU 正确；
//   - 读取内核 WireGuard 设备，发现私钥/端口/peer 漂移时做最小修补（见 wireguard.go）；
//   - 收敛接口地址（补齐缺失、删除不属于期望集合的 global 地址，保留 link-local）；
//   - 用 iptables -C 校验 NAT/FORWARD/INPUT 规则，缺失时清掉自己带注释的旧规则后全量重加；
//   - 检查 ip_forward 等 sysctl 实际值，并把结果缓存给 /readyz；
//   - 对齐 /data/core-port 内容（启动、端口变更、文件不一致时原子写）。
//
// readyz 只读这里的缓存，不会在 HTTP handler 里 fork ip/iptables。

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"log"
	"net"
	"os"
	"os/exec"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"
)

const (
	// cmdTimeout 是 ip/iptables 等外部命令的超时，避免 xtables 锁或内核异常把 reconcile 卡死。
	cmdTimeout = 10 * time.Second
	// iptablesWait 是等待 xtables 锁的秒数（-w 参数），用有限等待避免关机时被卡住。
	iptablesWait = "5"
	// wgReadFailureLimit 是连续读取内核设备失败多少次后重建接口。
	wgReadFailureLimit = 3
)

// ---------------- 日志去重 ----------------

var (
	logChangeMu   sync.Mutex
	logChangeLast = map[string]string{}
)

// logChange 只在同一个 key 的日志内容变化时打印，避免周期 reconcile 刷屏。
func logChange(key, format string, args ...interface{}) {
	msg := fmt.Sprintf(format, args...)
	logChangeMu.Lock()
	if logChangeLast[key] == msg {
		logChangeMu.Unlock()
		return
	}
	logChangeLast[key] = msg
	logChangeMu.Unlock()
	log.Print(msg)
}

// logChangeReset 清除某个 key 的去重状态；错误恢复后再出现时能重新打印。
func logChangeReset(key string) {
	logChangeMu.Lock()
	delete(logChangeLast, key)
	logChangeMu.Unlock()
}

// ---------------- 文件与命令基础设施 ----------------

// writeFileAtomic 先写同目录临时文件再 rename：读者要么看到旧内容，要么看到完整的新内容。
// 临时文件名带 pid，避免 core 与管理台同时写 /data/core-port 时互相踩踏。
func writeFileAtomic(path string, data []byte, perm os.FileMode) error {
	dir := dirOf(path)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return err
	}
	tmp := fmt.Sprintf("%s.tmp.%d", path, os.Getpid())
	if err := os.WriteFile(tmp, data, perm); err != nil {
		return err
	}
	if err := os.Chmod(tmp, perm); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	if err := os.Rename(tmp, path); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	return nil
}

// corePortFile 返回端口公告文件路径，与 -data 同目录（默认 /data/core-port）。
func corePortFile() string {
	return dirOf(*dataPath) + "/core-port"
}

// syncCorePortFile 在启动、端口变更、文件内容不一致时原子写 core-port（内容 "端口\n"），
// 供 stun-runner 等只读组件感知隧道监听端口；内容一致时不动文件。
func syncCorePortFile(port int) {
	if port <= 0 {
		return
	}
	path := corePortFile()
	want := []byte(strconv.Itoa(port) + "\n")
	if cur, err := os.ReadFile(path); err == nil && bytes.Equal(cur, want) {
		return
	}
	if err := writeFileAtomic(path, want, 0o644); err != nil {
		logChange("core-port", "写入 %s 失败: %v", path, err)
		return
	}
	logChangeReset("core-port")
	log.Printf("已写入 %s（%d）", path, port)
}

// run 执行外部命令并返回合并输出；统一带超时，失败时返回原始输出便于排查。
func run(name string, args ...string) (string, error) {
	ctx, cancel := context.WithTimeout(context.Background(), cmdTimeout)
	defer cancel()
	cmd := exec.CommandContext(ctx, name, args...)
	out, err := cmd.CombinedOutput()
	if ctx.Err() == context.DeadlineExceeded {
		return strings.TrimSpace(string(out)), fmt.Errorf("%s 执行超时（%s）", name, cmdTimeout)
	}
	return strings.TrimSpace(string(out)), err
}

func fileExists(path string) bool {
	_, err := os.Stat(path)
	return err == nil
}

func readFileTrim(path string) string {
	b, err := os.ReadFile(path)
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(b))
}

func truncateMsg(s string, max int) string {
	if len(s) <= max {
		return s
	}
	return s[:max] + "…"
}

// ---------------- 链路（ip link） ----------------

func detectOutIface() string {
	if *outIface != "" {
		return *outIface
	}
	out, err := run("sh", "-c", "ip route show default 2>/dev/null | awk '{print $5; exit}'")
	if err == nil && out != "" {
		return out
	}
	return "eth0"
}

// parseLinkInfo 从 `ip link show` 输出解析接口是否 UP 以及 MTU。
// 例：3: homing0: <POINTOPOINT,NOARP,UP,LOWER_UP> mtu 1420 qdisc noqueue ...
func parseLinkInfo(out string) (up bool, mtu int) {
	for _, line := range strings.Split(out, "\n") {
		line = strings.TrimSpace(line)
		if !strings.Contains(line, "<") {
			continue
		}
		left := strings.Index(line, "<")
		if right := strings.Index(line, ">"); right > left {
			for _, f := range strings.Split(line[left+1:right], ",") {
				if strings.TrimSpace(f) == "UP" {
					up = true
				}
			}
		}
		if i := strings.Index(line, " mtu "); i >= 0 {
			fields := strings.Fields(line[i+len(" mtu "):])
			if len(fields) > 0 {
				mtu, _ = strconv.Atoi(fields[0])
			}
		}
		break // 只看第一行（接口头）
	}
	return up, mtu
}

// ensureLinkConverged 确保 WireGuard 接口存在、UP 且 MTU 正确。
// created=true 表示本轮新建了接口，调用方需要做一次全量设备配置。
func ensureLinkConverged(snap coreSnapshot) (created bool, ok bool, detail string) {
	out, err := run("ip", "link", "show", "dev", *iface)
	if err != nil {
		if addOut, addErr := run("ip", "link", "add", "dev", *iface, "type", "wireguard"); addErr != nil {
			return false, false, fmt.Sprintf("创建接口 %s 失败（内核无 wireguard 模块？）: %v %s", *iface, addErr, addOut)
		}
		log.Printf("已创建接口 %s", *iface)
		created = true
		out, err = run("ip", "link", "show", "dev", *iface)
		if err != nil {
			return created, false, fmt.Sprintf("接口 %s 已创建但读取状态失败: %v", *iface, err)
		}
	}
	up, mtu := parseLinkInfo(out)
	mtuWanted := snap.MTU
	if mtuWanted <= 0 {
		mtuWanted = 1420
	}
	if up && mtu == mtuWanted {
		return created, true, ""
	}
	if setOut, setErr := run("ip", "link", "set", "dev", *iface, "mtu", strconv.Itoa(mtuWanted), "up"); setErr != nil {
		return created, false, fmt.Sprintf("设置接口 MTU/UP 失败: %v %s", setErr, setOut)
	}
	return created, true, ""
}

// recreateLink 在连续读取内核设备失败时重建接口（接口类型被破坏、内核模块异常等）。
func recreateLink(snap coreSnapshot) error {
	_, _ = run("ip", "link", "del", "dev", *iface)
	created, ok, detail := ensureLinkConverged(snap)
	if !ok {
		return fmt.Errorf("%s", detail)
	}
	if !created {
		return fmt.Errorf("接口删除后未重建")
	}
	return configureDeviceFull(snap)
}

// ---------------- 地址收敛 ----------------

// addrEntry 是接口上的一个地址；Family 为 4 或 6。
type addrEntry struct {
	CIDR   string
	Family int
}

// canonicalAddr 返回规范化地址（IPv4 点分、IPv6 压缩小写）和地址族。
func canonicalAddr(s string) (string, int, bool) {
	ip, n, err := net.ParseCIDR(strings.TrimSpace(s))
	if err != nil {
		return "", 0, false
	}
	ones, bits := n.Mask.Size()
	if bits != 32 && bits != 128 {
		return "", 0, false
	}
	if ip4 := ip.To4(); ip4 != nil {
		if bits != 32 {
			return "", 0, false
		}
		return fmt.Sprintf("%s/%d", ip4.String(), ones), 4, true
	}
	if bits != 128 {
		return "", 0, false
	}
	return fmt.Sprintf("%s/%d", ip.String(), ones), 6, true
}

// parseAddrShow 解析 `ip addr show dev X` 中的 global 地址。
// link/host 作用域与 IPv6 link-local 不算漂移，避免误删邻居发现等系统地址。
func parseAddrShow(out string) []addrEntry {
	var entries []addrEntry
	for _, line := range strings.Split(out, "\n") {
		fields := strings.Fields(line)
		if len(fields) < 2 || (fields[0] != "inet" && fields[0] != "inet6") {
			continue
		}
		scope := ""
		for i := 1; i+1 < len(fields); i++ {
			if fields[i] == "scope" {
				scope = fields[i+1]
			}
		}
		if scope == "link" || scope == "host" {
			continue
		}
		cidr, family, ok := canonicalAddr(fields[1])
		if !ok {
			continue
		}
		if family == 6 {
			ip, _, err := net.ParseCIDR(cidr)
			if err != nil || ip.IsLinkLocalUnicast() {
				continue
			}
		}
		entries = append(entries, addrEntry{CIDR: cidr, Family: family})
	}
	return entries
}

// diffAddrSets 计算同一地址族的差集：toAdd=期望有但实际没有；toRemove=实际有但期望没有。
func diffAddrSets(actual, desired []string) (toAdd, toRemove []string) {
	haveActual := make(map[string]bool, len(actual))
	for _, a := range actual {
		haveActual[a] = true
	}
	haveDesired := make(map[string]bool, len(desired))
	for _, d := range desired {
		haveDesired[d] = true
	}
	for _, d := range desired {
		if !haveActual[d] {
			toAdd = append(toAdd, d)
		}
	}
	for _, a := range actual {
		if !haveDesired[a] {
			toRemove = append(toRemove, a)
		}
	}
	sort.Strings(toAdd)
	sort.Strings(toRemove)
	return toAdd, toRemove
}

func addrEntries(cidrs []string, family int) []addrEntry {
	out := make([]addrEntry, 0, len(cidrs))
	for _, c := range cidrs {
		out = append(out, addrEntry{CIDR: c, Family: family})
	}
	return out
}

// desiredAddrs 从数据快照得到期望地址集合。
// ipv6=false（宿主机未启用 IPv6）时不期望 IPv6 地址，避免 IPv4-only 部署被判 failed。
func desiredAddrs(snap coreSnapshot, ipv6 bool) ([]addrEntry, []string) {
	var out []addrEntry
	var problems []string
	add := func(value, label string, wantFamily int) {
		if strings.TrimSpace(value) == "" {
			return
		}
		cidr, family, ok := canonicalAddr(value)
		if !ok || family != wantFamily {
			problems = append(problems, fmt.Sprintf("%s 无效: %q", label, value))
			return
		}
		out = append(out, addrEntry{CIDR: cidr, Family: family})
	}
	add(snap.AddressV4, "AddressV4", 4)
	if ipv6 {
		add(snap.AddressV6, "AddressV6", 6)
	}
	return out, problems
}

// convergeAddresses 补齐缺失地址，删除不在期望集合里的 global 地址（link-local 不碰）。
func convergeAddresses(snap coreSnapshot) (bool, string) {
	out, err := run("ip", "addr", "show", "dev", *iface)
	if err != nil {
		return false, fmt.Sprintf("读取接口地址失败: %v", err)
	}
	ipv6 := fileExists("/proc/sys/net/ipv6/conf/all/forwarding")
	actual := parseAddrShow(out)
	desired, problems := desiredAddrs(snap, ipv6)
	if len(problems) > 0 {
		return false, strings.Join(problems, "；")
	}

	var toAdd, toRemove []addrEntry
	for _, family := range []int{4, 6} {
		var actualCIDRs, desiredCIDRs []string
		for _, e := range actual {
			if e.Family == family {
				actualCIDRs = append(actualCIDRs, e.CIDR)
			}
		}
		for _, e := range desired {
			if e.Family == family {
				desiredCIDRs = append(desiredCIDRs, e.CIDR)
			}
		}
		// 该地址族没有期望地址时不动它，避免把用户手工配置的地址删掉。
		if len(desiredCIDRs) == 0 {
			continue
		}
		add, remove := diffAddrSets(actualCIDRs, desiredCIDRs)
		toAdd = append(toAdd, addrEntries(add, family)...)
		toRemove = append(toRemove, addrEntries(remove, family)...)
	}

	var failures []string
	for _, e := range toAdd {
		if cmdOut, err := run("ip", "addr", "add", e.CIDR, "dev", *iface); err != nil {
			failures = append(failures, fmt.Sprintf("添加 %s 失败: %v %s", e.CIDR, err, cmdOut))
		}
	}
	for _, e := range toRemove {
		if cmdOut, err := run("ip", "addr", "del", e.CIDR, "dev", *iface); err != nil {
			failures = append(failures, fmt.Sprintf("删除 %s 失败: %v %s", e.CIDR, err, cmdOut))
		}
	}
	if len(failures) > 0 {
		detail := truncateMsg(strings.Join(failures, "；"), 500)
		logChange("addrs", "地址收敛失败: %s", detail)
		return false, detail
	}
	logChangeReset("addrs")
	if len(toAdd)+len(toRemove) > 0 {
		log.Printf("地址已收敛：新增 %d 个、删除 %d 个", len(toAdd), len(toRemove))
	}
	return true, ""
}

// ---------------- sysctl ----------------

// sysctlWarned 避免每 10 秒 reconcile 都重复打印同一条权限提示。
var (
	sysctlWarnMu sync.Mutex
	sysctlWarned = map[string]bool{}
)

func sysctlKey(path string) string {
	return strings.ReplaceAll(strings.TrimPrefix(path, "/proc/sys/"), "/", ".")
}

// ensureSysctl 在值不符时尝试写入；没有权限就提示一次，交给宿主机 sysctl 负责。
// 单容器/多容器两种部署都适用：
//   - core 有权限（root/privileged/root init）：自动写入；
//   - core 没有权限（非 root 且未给 DAC_OVERRIDE）：只提示，不阻塞启动。
func ensureSysctl(path, value string) {
	if b, err := os.ReadFile(path); err == nil && strings.TrimSpace(string(b)) == value {
		return
	}
	if err := os.WriteFile(path, []byte(value), 0o644); err == nil {
		sysctlWarnMu.Lock()
		delete(sysctlWarned, path)
		sysctlWarnMu.Unlock()
		return
	} else {
		sysctlWarnMu.Lock()
		already := sysctlWarned[path]
		sysctlWarned[path] = true
		sysctlWarnMu.Unlock()
		if already {
			return
		}
		key := sysctlKey(path)
		switch {
		case os.IsNotExist(err):
			log.Printf("sysctl %s 不存在（宿主机可能未启用 IPv6）", key)
		case os.IsPermission(err):
			log.Printf("无法写入 %s=%s（权限不足）；如果宿主机已预置该值可忽略，否则请在宿主机执行: sysctl -w %s=%s，或让 core 以 root/privileged 运行", path, value, key, value)
		default:
			log.Printf("设置 %s=%s 失败: %v（宿主机已预置时可忽略）", path, value, err)
		}
	}
}

// checkForwarding 读取 sysctl 实际值作为 readyz 的 forwarding 检查（ip_forward 是 critical 项）。
func checkForwarding(ipv6 bool) (bool, string) {
	v4 := readFileTrim("/proc/sys/net/ipv4/ip_forward")
	ok := v4 == "1"
	var details []string
	if !ok {
		details = append(details, fmt.Sprintf("ip_forward 实际值 %q（期望 1）；无写入权限时请在宿主机执行: sysctl -w net.ipv4.ip_forward=1", v4))
	}
	if ipv6 {
		if v6 := readFileTrim("/proc/sys/net/ipv6/conf/all/forwarding"); v6 != "1" {
			details = append(details, fmt.Sprintf("IPv6 转发实际值 %q（期望 1）", v6))
		}
	}
	return ok, strings.Join(details, "；")
}

// ---------------- iptables/NAT 收敛 ----------------

// natRule 是一条期望的 iptables/ip6tables 规则。
type natRule struct {
	Bin   string
	Table string
	Chain string
	Spec  []string
}

func (r natRule) baseArgs() []string {
	args := []string{"-w", iptablesWait}
	if r.Table != "" {
		args = append(args, "-t", r.Table)
	}
	return args
}

func (r natRule) checkArgs() []string {
	args := append(r.baseArgs(), "-C", r.Chain)
	return append(args, r.Spec...)
}

func (r natRule) addArgs() []string {
	args := append(r.baseArgs(), "-A", r.Chain)
	return append(args, r.Spec...)
}

func (r natRule) key() string {
	return r.Bin + " " + r.Table + " " + r.Chain + " " + strings.Join(r.Spec, " ")
}

// expectedNATRules 生成 homing-core 期望的规则集。
// ipv6=false 时跳过 v6 规则：宿主机未启用 IPv6 的部署不应因此被判 failed。
func expectedNATRules(ifaceName, outIfaceName string, listenPort int, v4cidr, v6cidr string, ipv6 bool) []natRule {
	port := strconv.Itoa(listenPort)
	rules := []natRule{
		{Bin: "iptables", Table: "nat", Chain: "POSTROUTING", Spec: []string{
			"-s", v4cidr, "-o", outIfaceName,
			"-m", "comment", "--comment", "homing-core-nat", "-j", "MASQUERADE",
		}},
		{Bin: "iptables", Table: "filter", Chain: "INPUT", Spec: []string{
			"-p", "udp", "--dport", port,
			"-m", "comment", "--comment", "homing-core-in", "-j", "ACCEPT",
		}},
		{Bin: "iptables", Table: "filter", Chain: "FORWARD", Spec: []string{
			"-i", ifaceName, "-m", "comment", "--comment", "homing-core-fwd", "-j", "ACCEPT",
		}},
		{Bin: "iptables", Table: "filter", Chain: "FORWARD", Spec: []string{
			"-o", ifaceName, "-m", "comment", "--comment", "homing-core-fwd", "-j", "ACCEPT",
		}},
	}
	if ipv6 {
		rules = append(rules,
			natRule{Bin: "ip6tables", Table: "nat", Chain: "POSTROUTING", Spec: []string{
				"-s", v6cidr, "-o", outIfaceName,
				"-m", "comment", "--comment", "homing-core-nat6", "-j", "MASQUERADE",
			}},
			natRule{Bin: "ip6tables", Table: "filter", Chain: "FORWARD", Spec: []string{
				"-i", ifaceName, "-m", "comment", "--comment", "homing-core-fwd6", "-j", "ACCEPT",
			}},
			natRule{Bin: "ip6tables", Table: "filter", Chain: "FORWARD", Spec: []string{
				"-o", ifaceName, "-m", "comment", "--comment", "homing-core-fwd6", "-j", "ACCEPT",
			}},
		)
	}
	return rules
}

func natRulePresent(r natRule) bool {
	_, err := run(r.Bin, r.checkArgs()...)
	return err == nil
}

// cleanupOwnedRules 删除上一次运行遗留的、带 homing-core 注释的规则。
// 宿主机网络模式下 iptables 规则会留在宿主命名空间，启动时先清一遍，
// 避免端口/网段变化后旧规则一直挂着。
func cleanupOwnedRules() {
	refs := []struct{ bin, table, chain string }{
		{"iptables", "filter", "INPUT"},
		{"iptables", "filter", "FORWARD"},
		{"iptables", "nat", "POSTROUTING"},
		{"ip6tables", "filter", "FORWARD"},
		{"ip6tables", "nat", "POSTROUTING"},
	}
	for _, ref := range refs {
		args := []string{"-w", iptablesWait}
		if ref.table != "" {
			args = append(args, "-t", ref.table)
		}
		args = append(args, "-S", ref.chain)
		out, err := run(ref.bin, args...)
		if err != nil {
			continue
		}
		for _, line := range strings.Split(out, "\n") {
			if !strings.HasPrefix(line, "-A ") || !strings.Contains(line, "homing-core-") {
				continue
			}
			fields := strings.Fields(line)
			if len(fields) < 3 {
				continue
			}
			del := []string{"-w", iptablesWait}
			if ref.table != "" {
				del = append(del, "-t", ref.table)
			}
			del = append(del, "-D", ref.chain)
			del = append(del, fields[2:]...)
			_, _ = run(ref.bin, del...)
		}
	}
}

// v6NATUnsupported 记录宿主机内核是否不支持 IPv6 NAT66。
// 一旦某条 v6 规则添加失败（部分内核没编 nf_nat_ipv6），就不再把它算进期望集合，
// 避免每轮都误判“规则缺失→全量重建”造成 churn，也不让 IPv4 隧道就绪受牵连。
var v6NATUnsupported atomic.Bool

// convergeNAT 收敛 NAT/FORWARD/INPUT 规则与转发 sysctl。
// 检查只用 `iptables -C`（无副作用）；只有发现缺失或出口网卡变化时才 cleanupOwnedRules() 后全量重加，
// 避免每轮把规则全清全建。
func convergeNAT(snap coreSnapshot) (natOK bool, natDetail string, fwdOK bool, fwdDetail string) {
	out := detectOutIface()
	ensureSysctl("/proc/sys/net/ipv4/ip_forward", "1")
	ipv6 := fileExists("/proc/sys/net/ipv6/conf/all/forwarding")
	if ipv6 {
		ensureSysctl("/proc/sys/net/ipv6/conf/all/forwarding", "1")
	}
	ensureSysctl("/proc/sys/net/ipv4/conf/all/src_valid_mark", "1")
	fwdOK, fwdDetail = checkForwarding(ipv6)

	rules := expectedNATRules(*iface, out, snap.ListenPort, snap.IPv4CIDR, snap.IPv6CIDR, ipv6)
	if v6NATUnsupported.Load() {
		// 宿主内核不支持 IPv6 NAT66：只去掉 v6 NAT 规则，IPv6 FORWARD 放行仍然保留
		// （filter 表总是可用，且 v6 直连/转发仍可能工作）。
		kept := rules[:0]
		for _, r := range rules {
			if r.Bin == "ip6tables" && r.Table == "nat" {
				continue
			}
			kept = append(kept, r)
		}
		rules = kept
	}
	var missing []string
	for _, r := range rules {
		if !natRulePresent(r) {
			missing = append(missing, r.key())
		}
	}
	prevOut := recState.outIfaceValue()
	outChanged := prevOut != "" && prevOut != out
	if len(missing) == 0 && !outChanged {
		recState.setOutIface(out)
		recState.clearNATWarned()
		return true, "", fwdOK, fwdDetail
	}

	recState.markNATWarned()
	reason := fmt.Sprintf("缺失 %d 条规则", len(missing))
	if outChanged {
		reason += fmt.Sprintf("，出口网卡变化 %s→%s", prevOut, out)
	}
	logChange("nat-rebuild", "NAT 规则需重建（出口 %s，%s）", out, reason)

	cleanupOwnedRules()
	var failures, v6Warns []string
	for _, r := range rules {
		if cmdOut, err := run(r.Bin, r.addArgs()...); err != nil {
			msg := fmt.Sprintf("%s -A %s 失败: %v %s", r.Bin, r.Chain, err, cmdOut)
			// IPv6 NAT66 在部分宿主机内核上不可用（1.2.x 也一直只提示不阻塞）。
			// 这里按“best effort”处理：v6 规则失败只记 detail，不影响 IPv4 隧道就绪判定，
			// 避免 healthd 因宿主 IPv6 能力差异反复重启 core。
			if r.Bin == "ip6tables" {
				v6Warns = append(v6Warns, msg)
				v6NATUnsupported.Store(true)
				continue
			}
			failures = append(failures, msg)
		}
	}
	v6Detail := ""
	if len(v6Warns) > 0 {
		v6Detail = "IPv6 规则未生效（不影响 IPv4）: " + truncateMsg(strings.Join(v6Warns, "；"), 300)
		logChange("nat-v6-warn", "IPv6 NAT/FORWARD 规则不可用（best effort）: %s", v6Detail)
	}
	if len(failures) > 0 {
		detail := truncateMsg(strings.Join(failures, "；"), 500)
		recState.setOutIface(out)
		logChange("nat-fail", "NAT 规则重建失败: %s", detail)
		return false, detail, fwdOK, fwdDetail
	}
	// 重建后再用 -C 校验一遍，确保 IPv4 规则真的生效。
	for _, r := range rules {
		if r.Bin == "ip6tables" {
			continue
		}
		if !natRulePresent(r) {
			detail := "重建后仍缺少规则: " + r.key()
			recState.setOutIface(out)
			logChange("nat-fail", "NAT 规则重建失败: %s", detail)
			return false, detail, fwdOK, fwdDetail
		}
	}
	recState.setOutIface(out)
	if recState.clearNATWarned() {
		log.Printf("NAT 规则已恢复（出口 %s，共 %d 条）", out, len(rules))
	}
	logChangeReset("nat-rebuild")
	logChangeReset("nat-fail")
	return true, v6Detail, fwdOK, fwdDetail
}

// ---------------- reconcile 状态缓存（供 /readyz 读取） ----------------

// checkState 是单项健康检查的缓存结果。
type checkState struct {
	OK     bool
	Detail string
}

// reconcileState 保存最近一轮 reconcile 的检查结果。
// reconcile 由 reconcileMu 串行化；HTTP /readyz 通过 snapshot 并发读取。
type reconcileState struct {
	mu             sync.Mutex
	lastAt         time.Time
	errorCount     int64
	iface          checkState
	wg             checkState
	addrs          checkState
	nat            checkState
	forwarding     checkState
	outIface       string
	wgReadFailures int
	natWarned      bool
}

var recState = &reconcileState{}

func (st *reconcileState) setIface(ok bool, detail string) {
	st.mu.Lock()
	st.iface = checkState{OK: ok, Detail: detail}
	st.mu.Unlock()
}

func (st *reconcileState) setWG(ok bool, detail string) {
	st.mu.Lock()
	st.wg = checkState{OK: ok, Detail: detail}
	st.mu.Unlock()
}

func (st *reconcileState) setAddrs(ok bool, detail string) {
	st.mu.Lock()
	st.addrs = checkState{OK: ok, Detail: detail}
	st.mu.Unlock()
}

func (st *reconcileState) setNAT(ok bool, detail string) {
	st.mu.Lock()
	st.nat = checkState{OK: ok, Detail: detail}
	st.mu.Unlock()
}

func (st *reconcileState) setForwarding(ok bool, detail string) {
	st.mu.Lock()
	st.forwarding = checkState{OK: ok, Detail: detail}
	st.mu.Unlock()
}

func (st *reconcileState) finish(at time.Time, err error) {
	st.mu.Lock()
	st.lastAt = at
	if err != nil {
		st.errorCount++
	}
	st.mu.Unlock()
}

func (st *reconcileState) outIfaceValue() string {
	st.mu.Lock()
	defer st.mu.Unlock()
	return st.outIface
}

func (st *reconcileState) setOutIface(v string) {
	st.mu.Lock()
	st.outIface = v
	st.mu.Unlock()
}

func (st *reconcileState) noteWGReadFailure() int {
	st.mu.Lock()
	defer st.mu.Unlock()
	st.wgReadFailures++
	return st.wgReadFailures
}

func (st *reconcileState) resetWGReadFailure() {
	st.mu.Lock()
	st.wgReadFailures = 0
	st.mu.Unlock()
}

func (st *reconcileState) markNATWarned() {
	st.mu.Lock()
	st.natWarned = true
	st.mu.Unlock()
}

func (st *reconcileState) clearNATWarned() bool {
	st.mu.Lock()
	defer st.mu.Unlock()
	was := st.natWarned
	st.natWarned = false
	return was
}

// reconcileSnapshot 是 /readyz 读取的状态快照。
type reconcileSnapshot struct {
	LastAt     time.Time
	ErrorCount int64
	Iface      checkState
	WG         checkState
	Addrs      checkState
	NAT        checkState
	Forwarding checkState
}

func (st *reconcileState) snapshot() reconcileSnapshot {
	st.mu.Lock()
	defer st.mu.Unlock()
	return reconcileSnapshot{
		LastAt:     st.lastAt,
		ErrorCount: st.errorCount,
		Iface:      st.iface,
		WG:         st.wg,
		Addrs:      st.addrs,
		NAT:        st.nat,
		Forwarding: st.forwarding,
	}
}

// ---------------- 单轮 reconcile ----------------

var reconcileMu sync.Mutex

// reconcile 执行一轮数据面校准。返回 error 只表示接口/WireGuard 设备这类硬失败
// （启动时会导致进程退出）；地址/NAT 问题记录在 recState 里由 /readyz 暴露并持续重试。
func reconcile() error {
	reconcileMu.Lock()
	defer reconcileMu.Unlock()

	roundStart := time.Now()
	snap := snapshotData()
	var firstErr error
	setErr := func(stage string, err error) {
		if err == nil || firstErr != nil {
			return
		}
		firstErr = fmt.Errorf("%s: %w", stage, err)
	}

	// 端口公告与链路状态无关，先做内容比对：启动、端口变更、文件不一致时写。
	syncCorePortFile(snap.ListenPort)

	created, linkOK, linkDetail := ensureLinkConverged(snap)
	recState.setIface(linkOK, linkDetail)
	if !linkOK {
		setErr("接口", fmt.Errorf("%s", linkDetail))
	}

	if linkOK {
		wgOK, wgDetail := reconcileWireGuard(snap, created)
		recState.setWG(wgOK, wgDetail)
		if !wgOK {
			setErr("WireGuard", fmt.Errorf("%s", wgDetail))
		}
		addrOK, addrDetail := convergeAddresses(snap)
		recState.setAddrs(addrOK, addrDetail)
	} else {
		recState.setWG(false, "接口不可用")
		recState.setAddrs(false, "接口不可用")
	}

	natOK, natDetail, fwdOK, fwdDetail := convergeNAT(snap)
	recState.setNAT(natOK, natDetail)
	recState.setForwarding(fwdOK, fwdDetail)

	recState.finish(roundStart, firstErr)
	return firstErr
}

// reconcileWireGuard 校准内核 WireGuard 设备。
// forceFull=true（接口刚新建/重建）时全量配置；否则读取设备做 diff，只做最小修补。
// API 变更通过 configDirty 标记并同步触发本轮校准（快路径），但周期轮询不再依赖 dirty：
// 即使没有 API 变更，每轮也会读内核对比，发现漂移立即修复。
func reconcileWireGuard(snap coreSnapshot, forceFull bool) (bool, string) {
	dirty := takeConfigDirty()

	if forceFull {
		if err := configureDeviceFull(snap); err != nil {
			markConfigDirty()
			return false, fmt.Sprintf("全量配置设备失败: %v", err)
		}
		if dev, err := readDevice(); err == nil {
			updateStatsFromDevice(dev)
		}
		return true, ""
	}

	dev, err := readDevice()
	if err != nil {
		failures := recState.noteWGReadFailure()
		detail := fmt.Sprintf("读取内核 WireGuard 设备失败: %v", err)
		if errors.Is(err, errWGClientUnavailable) {
			// 运行环境问题（如缺少权限/驱动）：重建接口没有意义，只重试读取。
			recState.resetWGReadFailure()
			markConfigDirty()
			return false, detail
		}
		if failures >= wgReadFailureLimit {
			recState.resetWGReadFailure()
			if rebuildErr := recreateLink(snap); rebuildErr != nil {
				return false, detail + "；重建接口失败: " + rebuildErr.Error()
			}
			log.Printf("接口 %s 读取失败 %d 次，已重建并全量下发配置", *iface, failures)
			if dev2, err2 := readDevice(); err2 == nil {
				updateStatsFromDevice(dev2)
			}
			return true, ""
		}
		markConfigDirty()
		return false, detail
	}
	recState.resetWGReadFailure()
	updateStatsFromDevice(dev)

	exp, problems := buildDeviceExpect(snap)
	if exp.PrivateKey == (wgtypes.Key{}) {
		markConfigDirty()
		return false, "服务端私钥无效（core.json 中的 privateKey 无法解析）"
	}
	detail := strings.Join(problems, "；")
	patch, changed := diffDevice(dev, exp)
	if !changed {
		if dirty && *verbose {
			log.Printf("API 变更后校准：内核设备已与期望一致，无需修补")
		}
		return true, detail
	}
	if err := applyDeviceConfig(patch); err != nil {
		markConfigDirty()
		return false, fmt.Sprintf("修补设备配置失败: %v%s", err, detailSuffix(detail))
	}
	logChange("wg", "已修复 WireGuard 设备漂移：%s", summarizeDevicePatch(patch))
	return true, detail
}

func detailSuffix(detail string) string {
	if detail == "" {
		return ""
	}
	return "（" + detail + "）"
}
