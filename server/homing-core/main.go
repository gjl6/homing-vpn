// homing-core —— 归途自研隧道核心（替代 隧道核心）
//
// 职责：
//  1. 管理内核 隧道 接口（默认 homing0）：服务端密钥、peer、监听端口；
//  2. 配 NAT/转发（iptables v4 + ip6tables NAT66 + sysctl）；
//  3. 提供客户端管理 API（供 homing-admin 管理台使用）：
//     /api/client*、/api/admin/interface、/api/admin/userconfig（兼容原管理台调用形状）；
//  4. 数据持久化：/data/core.json（0600，含服务端私钥与各客户端私钥）；
//  5. 1.3.1 自愈：周期 reconcile 漂移修复（wireguard.go/reconcile.go）、地址与 NAT 收敛、
//     探针回显管理（probe.go）、peer 统计缓存（stats.go）、/readyz 就绪检查（readyz.go）、
//     /data/core-port 端口公告（启动、端口变更、文件不一致时原子写）。
//
// 用法：
//
//	homing-core -api 127.0.0.1:51821 -data /data/core.json -iface homing0 -port 51820
package main

import (
	"encoding/binary"
	"encoding/json"
	"flag"
	"fmt"
	"log"
	"net"
	"net/http"
	"os"
	"os/signal"
	"sort"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"
)

// Version 是组件版本，随 /readyz、/api/status 暴露，与镜像 1.3.1 保持一致。
const Version = "1.3.1"

// ---------------- 数据模型 ----------------

type Client struct {
	ID                  int      `json:"id"`
	Name                string   `json:"name"`
	PrivateKey          string   `json:"privateKey"`
	PublicKey           string   `json:"publicKey"`
	PresharedKey        string   `json:"presharedKey"`
	IPv4                string   `json:"ipv4"`
	IPv6                string   `json:"ipv6"`
	Enabled             bool     `json:"enabled"`
	PersistentKeepalive int      `json:"persistentKeepalive"`
	DNS                 []string `json:"dns"`
	AllowedIPs          []string `json:"allowedIps,omitempty"`
	// ProxyEgress 表示该客户端是否走宿主机 mihomo 出口。
	// core 只保存/下发这个标记，实际分流由 homing-plumber 按源地址完成。
	ProxyEgress bool `json:"proxyEgress,omitempty"`
	// ProxySelfService 表示是否允许客户端通过隧道内自助接口切换 ProxyEgress。
	ProxySelfService bool  `json:"proxySelfService,omitempty"`
	CreatedAt        int64 `json:"createdAt"`
}

type userConfig struct {
	Host string `json:"host"`
	Port int    `json:"port"`
}

type coreData struct {
	PrivateKey string     `json:"privateKey"`
	PublicKey  string     `json:"publicKey"`
	ListenPort int        `json:"listenPort"`
	IPv4CIDR   string     `json:"ipv4Cidr"`
	IPv6CIDR   string     `json:"ipv6Cidr"`
	AddressV4  string     `json:"addressV4"`
	AddressV6  string     `json:"addressV6"`
	MTU        int        `json:"mtu"`
	DNS        []string   `json:"dns"`
	OutIface   string     `json:"outIface"`
	Clients    []Client   `json:"clients"`
	NextID     int        `json:"nextId"`
	UserConfig userConfig `json:"userConfig"`
}

type peerStat struct {
	Endpoint  string
	Handshake time.Time
	Rx        int64
	Tx        int64
}

// ---------------- 全局 ----------------

var (
	apiAddr        = flag.String("api", "127.0.0.1:51821", "管理 API 监听地址")
	dataPath       = flag.String("data", "/data/core.json", "数据文件")
	iface          = flag.String("iface", "homing0", "WireGuard 接口名")
	outIface       = flag.String("out", "", "出口网卡（默认自动探测默认路由网卡）")
	v4cidr         = flag.String("v4cidr", "", "隧道 IPv4 网段（留空自动使用 10.8.0.0/24）")
	v6cidr         = flag.String("v6cidr", "fdcc:ad94:bacf:61a4::cafe:0/112", "隧道 IPv6 网段")
	addrV4         = flag.String("addr4", "", "服务端 IPv4 地址（留空按 -v4cidr 推导网络地址+1）")
	addrV6         = flag.String("addr6", "fdcc:ad94:bacf:61a4::cafe:1/112", "服务端 IPv6 地址")
	mtu            = flag.Int("mtu", 1420, "MTU")
	dnsList        = flag.String("dns", "", "下发给客户端的 DNS，逗号分隔（留空自动探测默认网关）")
	listen         = flag.Int("port", 51820, "WireGuard 监听端口")
	probePort      = flag.Int("probe-port", 51824, "隧道内 UDP 探针回显端口（0=关闭）")
	verbose        = flag.Bool("verbose", false, "打印详细日志")
	reconcileEvery = flag.Duration("reconcile", 10*time.Second, "周期校准间隔（0=只校准一次）")

	dataMu sync.Mutex
	data   *coreData
	// configDirty=true 时表示刚有 API 变更，handler 会同步触发一次 reconcile 快速校准；
	// 周期轮询不再依赖它——每轮都会读内核对比，发现漂移立即修复。
	configDirtyMu sync.Mutex
	configDirty   = true

	statMu         sync.Mutex
	stats          = map[string]peerStat{}
	statsUpdatedAt time.Time
	statsErr       string
)

const (
	// defaultTunnelIPv4CIDR 是未通过 -v4cidr/env 指定时的隧道 IPv4 网段。
	defaultTunnelIPv4CIDR = "10.8.0.0/24"
	// fallbackDNS 是自动探测默认网关失败时下发给客户端的兜底 DNS。
	fallbackDNS = "223.5.5.5"
)

// coreSnapshot 是 data 的一致性只读快照。
// reconcile/探针/后台统计等协程从这里读配置，避免与 API handler 并发改写 data 产生数据竞争。
type coreSnapshot struct {
	PrivateKey string
	PublicKey  string
	ListenPort int
	IPv4CIDR   string
	IPv6CIDR   string
	AddressV4  string
	AddressV6  string
	MTU        int
	DNS        []string
	Clients    []Client
}

// snapshotData 在锁内复制出一份配置快照（切片深拷贝一层，元素内字符串不可变）。
func snapshotData() coreSnapshot {
	dataMu.Lock()
	defer dataMu.Unlock()
	var snap coreSnapshot
	if data == nil {
		return snap
	}
	snap = coreSnapshot{
		PrivateKey: data.PrivateKey,
		PublicKey:  data.PublicKey,
		ListenPort: data.ListenPort,
		IPv4CIDR:   data.IPv4CIDR,
		IPv6CIDR:   data.IPv6CIDR,
		AddressV4:  data.AddressV4,
		AddressV6:  data.AddressV6,
		MTU:        data.MTU,
	}
	if len(data.DNS) > 0 {
		snap.DNS = append([]string(nil), data.DNS...)
	}
	if len(data.Clients) > 0 {
		snap.Clients = append([]Client(nil), data.Clients...)
	}
	return snap
}

func currentAddressV4() string {
	dataMu.Lock()
	defer dataMu.Unlock()
	if data == nil {
		return ""
	}
	return data.AddressV4
}

func currentListenPort() int {
	dataMu.Lock()
	defer dataMu.Unlock()
	if data == nil {
		return 0
	}
	return data.ListenPort
}

// ---------------- 持久化 ----------------

func dataFile() string { return *dataPath }

func loadData() error {
	if b, err := os.ReadFile(dataFile()); err == nil {
		var d coreData
		if err := json.Unmarshal(b, &d); err != nil {
			return fmt.Errorf("解析 %s 失败: %w", dataFile(), err)
		}
		data = &d
	} else {
		// 新部署：生成服务端密钥
		priv, err := wgtypes.GeneratePrivateKey()
		if err != nil {
			return err
		}
		data = &coreData{
			PrivateKey: priv.String(),
			PublicKey:  priv.PublicKey().String(),
			ListenPort: *listen,
			IPv6CIDR:   *v6cidr,
			AddressV6:  *addrV6,
			MTU:        *mtu,
			NextID:     1,
		}
	}
	if data.ListenPort == 0 {
		data.ListenPort = *listen
	}
	if data.MTU == 0 {
		data.MTU = *mtu
	}
	// 下面只补空值：已有 core.json 中用户配置过的值不会被覆盖。
	if data.IPv4CIDR == "" {
		if *v4cidr != "" {
			data.IPv4CIDR = *v4cidr
		} else {
			data.IPv4CIDR = defaultTunnelIPv4CIDR
		}
	}
	if data.IPv6CIDR == "" {
		data.IPv6CIDR = *v6cidr
	}
	if data.AddressV4 == "" {
		if *addrV4 != "" {
			data.AddressV4 = *addrV4
		} else {
			// 未显式指定时按 -v4cidr/实际网段推导网络地址+1，如 10.8.0.1/24。
			data.AddressV4 = addressFromCIDR(data.IPv4CIDR)
		}
	}
	if data.AddressV6 == "" {
		data.AddressV6 = *addrV6
	}
	if len(data.DNS) == 0 {
		if *dnsList != "" {
			data.DNS = splitList(*dnsList)
		} else if gw := detectDefaultGateway(); gw != "" {
			data.DNS = []string{gw}
		} else {
			data.DNS = []string{fallbackDNS}
		}
	}
	if data.NextID <= 0 {
		data.NextID = 1
	}
	for _, c := range data.Clients {
		if c.ID >= data.NextID {
			data.NextID = c.ID + 1
		}
	}
	return nil
}

func saveData() error {
	dataMu.Lock()
	defer dataMu.Unlock()
	b, _ := json.MarshalIndent(data, "", "  ")
	return writeFileAtomic(dataFile(), b, 0o600)
}

// dirOf 返回路径的目录部分；同时兼容 POSIX "/" 与 Windows "\"（便于在 Windows 上跑单测）。
func dirOf(p string) string {
	if i := strings.LastIndexAny(p, `/\`); i > 0 {
		return p[:i]
	}
	return "."
}

func splitList(s string) []string {
	var out []string
	for _, p := range strings.Split(s, ",") {
		if v := strings.TrimSpace(p); v != "" {
			out = append(out, v)
		}
	}
	return out
}

// ---------------- 默认值探测 ----------------

// addressFromCIDR 返回 IPv4 网段的第一个可用地址（网络地址+1），形如 10.8.0.1/24。
func addressFromCIDR(cidr string) string {
	_, n, err := net.ParseCIDR(strings.TrimSpace(cidr))
	if err != nil {
		return ""
	}
	base, ok := ipv4Uint32(n.IP)
	if !ok {
		return ""
	}
	ones, bits := n.Mask.Size()
	if bits != 32 || ones >= 32 {
		return ""
	}
	return fmt.Sprintf("%s/%d", ipv4String(base+1), ones)
}

// ipv4Uint32 把 IPv4 地址转成大端序 uint32，便于做网段偏移计算。
func ipv4Uint32(ip net.IP) (uint32, bool) {
	ip4 := ip.To4()
	if ip4 == nil {
		return 0, false
	}
	return binary.BigEndian.Uint32(ip4), true
}

// ipv4String 把大端序 uint32 还原成点分十进制 IPv4 地址。
func ipv4String(v uint32) string {
	return fmt.Sprintf("%d.%d.%d.%d", byte(v>>24), byte(v>>16), byte(v>>8), byte(v))
}

// detectDefaultGateway 从 /proc/net/route 解析默认路由的网关 IPv4 地址。
// 不依赖 shell；非 host 网络（例如 bridge 网络没有默认路由）或读取失败时返回 ""。
func detectDefaultGateway() string {
	b, err := os.ReadFile("/proc/net/route")
	if err != nil {
		return ""
	}
	best, bestMetric := "", -1
	for i, line := range strings.Split(string(b), "\n") {
		if i == 0 || strings.TrimSpace(line) == "" {
			continue
		}
		f := strings.Fields(line)
		// 字段：Iface Destination Gateway Flags RefCnt Use Metric Mask MTU Window IRTT
		if len(f) < 8 {
			continue
		}
		// 默认路由：Destination 与 Mask 都是 0.0.0.0。
		if f[1] != "00000000" || f[7] != "00000000" {
			continue
		}
		flags, err := strconv.ParseUint(f[3], 16, 32)
		if err != nil || flags&0x1 == 0 { // RTF_UP
			continue
		}
		gw, ok := routeIPv4(f[2])
		if !ok || gw == "0.0.0.0" {
			continue
		}
		metric := 0
		if m, err := strconv.Atoi(f[6]); err == nil {
			metric = m
		}
		if bestMetric < 0 || metric < bestMetric {
			best, bestMetric = gw, metric
		}
	}
	return best
}

// routeIPv4 解析 /proc/net/route 中小端序十六进制表示的 IPv4 字段，如 0101A8C0 -> 192.168.1.1。
func routeIPv4(s string) (string, bool) {
	if len(s) != 8 {
		return "", false
	}
	v, err := strconv.ParseUint(s, 16, 32)
	if err != nil {
		return "", false
	}
	return fmt.Sprintf("%d.%d.%d.%d", byte(v), byte(v>>8), byte(v>>16), byte(v>>24)), true
}

// ---------------- 配置变更标记 ----------------

func markConfigDirty() {
	configDirtyMu.Lock()
	configDirty = true
	configDirtyMu.Unlock()
}

func takeConfigDirty() bool {
	configDirtyMu.Lock()
	d := configDirty
	configDirty = false
	configDirtyMu.Unlock()
	return d
}

// ---------------- HTTP API ----------------

func writeJSON(w http.ResponseWriter, code int, v interface{}) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(v)
}

func allowedIPsOf(c Client) []string {
	if len(c.AllowedIPs) > 0 {
		return c.AllowedIPs
	}
	// 兼容旧 core.json：没有该字段的客户端按全流量处理
	return []string{"0.0.0.0/0", "::/0"}
}

func clientJSON(c Client) map[string]interface{} {
	statMu.Lock()
	st := stats[c.PublicKey]
	statMu.Unlock()
	hs := ""
	if !st.Handshake.IsZero() {
		hs = st.Handshake.UTC().Format(time.RFC3339)
	}
	return map[string]interface{}{
		"id": c.ID, "name": c.Name, "enabled": c.Enabled,
		"ipv4Address": c.IPv4, "ipv6Address": c.IPv6,
		"latestHandshakeAt": hs, "endpoint": st.Endpoint,
		"transferRx": st.Rx, "transferTx": st.Tx,
		"persistentKeepalive": c.PersistentKeepalive,
		"dns":                 c.DNS, "allowedIps": allowedIPsOf(c),
		"proxyEgress":      c.ProxyEgress,
		"proxySelfService": c.ProxySelfService,
		"publicKey":        c.PublicKey,
	}
}

func findClient(id int) *Client {
	for i := range data.Clients {
		if data.Clients[i].ID == id {
			return &data.Clients[i]
		}
	}
	return nil
}

// nextIPsFrom 按已用末位分配一对 IPv4/IPv6 地址：网络地址+2 起，跳过已占用末位。
// 做成纯函数便于单测；调用方应在 dataMu 锁内调用。
func nextIPsFrom(clients []Client, v4cidr, v6cidr string) (string, string) {
	used := map[int]bool{}
	for _, c := range clients {
		if i := lastOctet(c.IPv4); i > 0 {
			used[i] = true
		}
	}
	// 网段以 v4cidr/v6cidr 为准（管理台可以改隧道网段，
	// 改完后新建的客户端必须落在新网段里）。
	base4 := uint32(0)
	if _, n, err := net.ParseCIDR(v4cidr); err == nil {
		if v, ok := ipv4Uint32(n.IP); ok {
			base4 = v
		}
	}
	if base4 == 0 {
		base4 = 0x0a080000 // 10.8.0.0
	}
	base6 := net.ParseIP("fdcc:ad94:bacf:61a4::cafe:0").To16()
	if _, n, err := net.ParseCIDR(v6cidr); err == nil {
		if v := n.IP.To16(); v != nil {
			base6 = v
		}
	}
	for i := 2; i < 254; i++ {
		if used[i] {
			continue
		}
		v4 := ipv4String(base4 + uint32(i))
		v6 := make(net.IP, 16)
		copy(v6, base6)
		last := binary.BigEndian.Uint16(v6[14:])
		binary.BigEndian.PutUint16(v6[14:], last+uint16(i))
		return v4, v6.String()
	}
	return "", ""
}

func lastOctet(ip string) int {
	if i := strings.LastIndex(ip, "."); i > 0 {
		if n, err := strconv.Atoi(ip[i+1:]); err == nil {
			return n
		}
	}
	return 0
}

func handleClients(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case "GET":
		// 统计由后台每 5s 刷新缓存，这里只拷贝缓存，不再同步跑 wgctrl。
		dataMu.Lock()
		clients := make([]map[string]interface{}, 0, len(data.Clients))
		for _, c := range data.Clients {
			clients = append(clients, clientJSON(c))
		}
		dataMu.Unlock()
		sort.Slice(clients, func(i, j int) bool {
			return clients[i]["id"].(int) < clients[j]["id"].(int)
		})
		writeJSON(w, 200, clients)
	case "POST":
		var req struct {
			Name string `json:"name"`
		}
		_ = json.NewDecoder(r.Body).Decode(&req)
		name := strings.TrimSpace(req.Name)
		if name == "" {
			writeJSON(w, 400, map[string]string{"error": "名称不能为空"})
			return
		}
		priv, err := wgtypes.GeneratePrivateKey()
		if err != nil {
			writeJSON(w, 500, map[string]string{"error": err.Error()})
			return
		}
		psk, _ := wgtypes.GenerateKey()
		dataMu.Lock()
		v4, v6 := nextIPsFrom(data.Clients, data.IPv4CIDR, data.IPv6CIDR)
		if v4 == "" {
			dataMu.Unlock()
			writeJSON(w, 409, map[string]string{"error": "地址池已满"})
			return
		}
		c := Client{
			ID: data.NextID, Name: name, PrivateKey: priv.String(),
			PublicKey: priv.PublicKey().String(), PresharedKey: psk.String(),
			IPv4: v4, IPv6: v6, Enabled: true, PersistentKeepalive: 25,
			DNS: append([]string(nil), data.DNS...), AllowedIPs: []string{"0.0.0.0/0", "::/0"},
			CreatedAt: time.Now().Unix(),
		}
		data.NextID++
		data.Clients = append(data.Clients, c)
		dataMu.Unlock()
		if err := saveData(); err != nil {
			writeJSON(w, 500, map[string]string{"error": err.Error()})
			return
		}
		markConfigDirty()
		_ = reconcile()
		writeJSON(w, 200, map[string]interface{}{"clientId": c.ID})
	default:
		http.Error(w, "method not allowed", 405)
	}
}

func handleClientByID(w http.ResponseWriter, r *http.Request, idStr string) {
	id, _ := strconv.Atoi(idStr)
	switch r.Method {
	case "DELETE":
		dataMu.Lock()
		if findClient(id) == nil {
			dataMu.Unlock()
			writeJSON(w, 404, map[string]string{"error": "客户端不存在"})
			return
		}
		out := data.Clients[:0]
		for _, x := range data.Clients {
			if x.ID != id {
				out = append(out, x)
			}
		}
		data.Clients = out
		dataMu.Unlock()
		_ = saveData()
		markConfigDirty()
		_ = reconcile()
		writeJSON(w, 200, map[string]interface{}{"ok": true})
	case "POST", "PATCH", "PUT":
		var req map[string]interface{}
		_ = json.NewDecoder(r.Body).Decode(&req)
		peerDirty := false
		dataMu.Lock()
		c := findClient(id)
		if c == nil {
			dataMu.Unlock()
			writeJSON(w, 404, map[string]string{"error": "客户端不存在"})
			return
		}
		if v, ok := req["name"].(string); ok && strings.TrimSpace(v) != "" {
			c.Name = v
		}
		if v, ok := req["enabled"].(bool); ok && v != c.Enabled {
			c.Enabled = v
			peerDirty = true
		}
		if v, ok := req["proxyEgress"].(bool); ok {
			c.ProxyEgress = v
		}
		if v, ok := req["proxySelfService"].(bool); ok {
			c.ProxySelfService = v
		}
		if v, ok := req["persistentKeepalive"].(float64); ok && int(v) != c.PersistentKeepalive {
			c.PersistentKeepalive = int(v)
			peerDirty = true
		}
		if arr, ok := req["dns"].([]interface{}); ok {
			var dns []string
			for _, x := range arr {
				if s, ok := x.(string); ok && s != "" {
					dns = append(dns, s)
				}
			}
			c.DNS = dns
		}
		if arr, ok := req["allowedIps"].([]interface{}); ok {
			var ips []string
			for _, x := range arr {
				if s, ok := x.(string); ok && strings.TrimSpace(s) != "" {
					ips = append(ips, strings.TrimSpace(s))
				}
			}
			if len(ips) > 0 {
				c.AllowedIPs = ips
			}
		}
		dataMu.Unlock()
		_ = saveData()
		// 只有会影响服务端 WireGuard peer 的字段才触发内核校准；改代理开关/备注/DNS
		// 等不需要动 peer，避免切一下代理就把客户端会话重置。
		if peerDirty {
			markConfigDirty()
			_ = reconcile()
		}
		writeJSON(w, 200, map[string]interface{}{"ok": true})
	default:
		http.Error(w, "method not allowed", 405)
	}
}

// clientProfile 返回该客户端的原生 profile（endpoint 由管理台按当前打洞端点补）
func clientProfile(c *Client) map[string]interface{} {
	peer := map[string]interface{}{
		"publicKey":           data.PublicKey,
		"presharedKey":        c.PresharedKey,
		"allowedIps":          allowedIPsOf(*c),
		"persistentKeepalive": c.PersistentKeepalive,
		"endpoint":            "",
	}
	return map[string]interface{}{
		"format":     "homing-profile/1",
		"name":       c.Name,
		"privateKey": c.PrivateKey,
		"addresses":  []string{c.IPv4 + "/32", c.IPv6 + "/128"},
		"mtu":        data.MTU,
		"dns":        c.DNS,
		"peers":      []interface{}{peer},
	}
}

func handleInterface(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case "GET":
		dataMu.Lock()
		out := map[string]interface{}{
			"port": data.ListenPort, "listenPort": data.ListenPort, "mtu": data.MTU,
			"ipv4Cidr": data.IPv4CIDR, "ipv6Cidr": data.IPv6CIDR,
			"addresses": []string{data.AddressV4, data.AddressV6},
			"publicKey": data.PublicKey, "dns": data.DNS,
			"clients": len(data.Clients),
		}
		dataMu.Unlock()
		writeJSON(w, 200, out)
	case "POST":
		var req struct {
			Port     int      `json:"port"`
			DNS      []string `json:"dns"`
			IPv4CIDR string   `json:"ipv4Cidr"`
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			writeJSON(w, 400, map[string]string{"error": "请求体不是合法 JSON"})
			return
		}
		// port 省略（0）表示不修改；显式传入时保持原有 1024-65535 校验。
		if req.Port != 0 && (req.Port < 1024 || req.Port > 65535) {
			writeJSON(w, 400, map[string]string{"error": "端口范围 1024-65535"})
			return
		}
		var newCIDR *net.IPNet
		if strings.TrimSpace(req.IPv4CIDR) != "" {
			n, err := parseTunnelIPv4CIDR(req.IPv4CIDR)
			if err != nil {
				writeJSON(w, 400, map[string]string{"error": err.Error()})
				return
			}
			newCIDR = n
		}
		var newDNS []string
		for _, s := range req.DNS {
			if v := strings.TrimSpace(s); v != "" {
				newDNS = append(newDNS, v)
			}
		}

		reconfigure := req.Port != 0
		dataMu.Lock()
		if req.Port != 0 {
			data.ListenPort = req.Port
		}
		if len(newDNS) > 0 {
			// 用于之后新建客户端的默认 DNS；已有客户端各自保存的 DNS 不变。
			data.DNS = newDNS
		}
		if newCIDR != nil {
			cidr := newCIDR.String()
			if cidr != data.IPv4CIDR {
				base, _ := ipv4Uint32(newCIDR.IP)
				ones, _ := newCIDR.Mask.Size()
				data.IPv4CIDR = cidr
				data.AddressV4 = fmt.Sprintf("%s/%d", ipv4String(base+1), ones)
				// 现有客户端按当前顺序重新编号为 网络地址+2、+3……；IPv6 保持不变。
				// 客户端配置因此需要重新下载，这是预期行为。
				for i := range data.Clients {
					data.Clients[i].IPv4 = ipv4String(base + 2 + uint32(i))
				}
				reconfigure = true
			}
		}
		out := map[string]interface{}{
			"ok":         true,
			"port":       data.ListenPort,
			"listenPort": data.ListenPort,
			"ipv4Cidr":   data.IPv4CIDR,
			"addresses":  []string{data.AddressV4, data.AddressV6},
			"dns":        data.DNS,
		}
		dataMu.Unlock()
		_ = saveData()
		if reconfigure {
			markConfigDirty()
			_ = reconcile()
		}
		// 端口变更同步写 /data/core-port；内容一致时不会重复写。
		syncCorePortFile(currentListenPort())
		writeJSON(w, 200, out)
	default:
		http.Error(w, "method not allowed", 405)
	}
}

// parseTunnelIPv4CIDR 校验管理台提交的隧道 IPv4 网段：仅 IPv4、前缀 16~30、拒绝 0.0.0.0/0。
// 返回规范化后的网络地址（主机位清零）。
func parseTunnelIPv4CIDR(s string) (*net.IPNet, error) {
	ip, n, err := net.ParseCIDR(strings.TrimSpace(s))
	if err != nil {
		return nil, fmt.Errorf("IPv4 网段格式无效: %v", err)
	}
	if ip.To4() == nil || n.IP.To4() == nil {
		return nil, fmt.Errorf("仅支持 IPv4 网段")
	}
	ones, bits := n.Mask.Size()
	if bits != 32 {
		return nil, fmt.Errorf("仅支持 IPv4 网段")
	}
	if ones == 0 {
		return nil, fmt.Errorf("不能使用 0.0.0.0/0")
	}
	if ones < 16 || ones > 30 {
		return nil, fmt.Errorf("IPv4 网段前缀长度需在 16~30 之间")
	}
	return n, nil
}

func handleUserConfig(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case "GET":
		dataMu.Lock()
		uc := data.UserConfig
		dataMu.Unlock()
		writeJSON(w, 200, map[string]interface{}{"host": uc.Host, "port": uc.Port})
	case "POST":
		var req userConfig
		_ = json.NewDecoder(r.Body).Decode(&req)
		dataMu.Lock()
		if req.Host != "" {
			data.UserConfig.Host = req.Host
		}
		if req.Port != 0 {
			data.UserConfig.Port = req.Port
		}
		uc := data.UserConfig
		dataMu.Unlock()
		_ = saveData()
		writeJSON(w, 200, map[string]interface{}{"host": uc.Host, "port": uc.Port})
	default:
		http.Error(w, "method not allowed", 405)
	}
}

func startAPI() {
	mux := http.NewServeMux()
	// /healthz 保持 liveness 语义：只要能响应就返回 "ok"，兼容旧健康检查脚本。
	mux.HandleFunc("/healthz", func(w http.ResponseWriter, r *http.Request) { _, _ = w.Write([]byte("ok")) })
	// /readyz 是 1.3.1 新增的功能级就绪检查（读 reconcile 缓存，不 fork 系统命令）。
	mux.HandleFunc("/readyz", handleReadyz)
	mux.HandleFunc("/api/auth/password", func(w http.ResponseWriter, r *http.Request) {
		http.SetCookie(w, &http.Cookie{Name: "homing", Value: "ok", Path: "/"})
		writeJSON(w, 200, map[string]interface{}{"ok": true})
	})
	mux.HandleFunc("/api/client", handleClients)
	mux.HandleFunc("/api/client/", func(w http.ResponseWriter, r *http.Request) {
		rest := strings.TrimPrefix(r.URL.Path, "/api/client/")
		parts := strings.Split(strings.Trim(rest, "/"), "/")
		if len(parts) == 2 && parts[1] == "configuration" {
			id, _ := strconv.Atoi(parts[0])
			dataMu.Lock()
			c := findClient(id)
			var prof map[string]interface{}
			if c != nil {
				prof = clientProfile(c)
			}
			dataMu.Unlock()
			if prof == nil {
				writeJSON(w, 404, map[string]string{"error": "客户端不存在"})
				return
			}
			writeJSON(w, 200, prof)
			return
		}
		if len(parts) >= 1 {
			handleClientByID(w, r, parts[0])
			return
		}
		http.NotFound(w, r)
	})
	mux.HandleFunc("/api/admin/interface", handleInterface)
	mux.HandleFunc("/api/admin/userconfig", handleUserConfig)
	mux.HandleFunc("/api/status", handleStatus)
	log.Printf("homing-core %s API listening on %s（iface=%s port=%d）", Version, *apiAddr, *iface, currentListenPort())
	if err := http.ListenAndServe(*apiAddr, mux); err != nil {
		log.Fatalf("API 监听失败: %v", err)
	}
}

var startedAt = time.Now()

// ---------------- main ----------------

func main() {
	flag.Parse()
	log.SetFlags(log.LstdFlags | log.Lmicroseconds)
	log.Printf("homing-core %s 启动（iface=%s api=%s）", Version, *iface, *apiAddr)

	if err := loadData(); err != nil {
		log.Fatalf("%v", err)
	}
	if err := saveData(); err != nil {
		log.Printf("写数据文件失败（可能是权限问题）: %v", err)
	}
	// 启动时先清掉上次运行遗留的、带 homing-core 注释的旧规则，避免端口/网段变化后残留。
	cleanupOwnedRules()
	if err := reconcile(); err != nil {
		log.Fatalf("初始化隧道失败: %v", err)
	}
	// 启动成功：确保 /data/core-port 与当前监听端口一致（reconcile 内已做过内容比对）。
	syncCorePortFile(currentListenPort())

	snap := snapshotData()
	log.Printf("homing-core %s 就绪：接口 %s，端口 %d，IPv4 网段 %s（服务端 %s），DNS %s，客户端 %d 个，NAT 出口 %s",
		Version, *iface, snap.ListenPort, snap.IPv4CIDR, snap.AddressV4, strings.Join(snap.DNS, ","), len(snap.Clients), detectOutIface())

	startProbeEcho()
	startStatsRefresher()

	// 正常退出（docker stop / sv restart）时清掉自己写的 iptables 规则，
	// 避免宿主网络模式下残留 NAT/FORWARD 规则。
	go func() {
		ch := make(chan os.Signal, 1)
		signal.Notify(ch, syscall.SIGTERM, syscall.SIGINT)
		<-ch
		log.Printf("收到退出信号，清理 homing-core iptables 规则")
		cleanupOwnedRules()
		os.Exit(0)
	}()

	if *reconcileEvery > 0 {
		go func() {
			t := time.NewTicker(*reconcileEvery)
			defer t.Stop()
			lastErr := ""
			for range t.C {
				err := reconcile()
				if err != nil {
					msg := err.Error()
					if msg != lastErr {
						log.Printf("reconcile 失败: %v", err)
						lastErr = msg
					}
					continue
				}
				if lastErr != "" {
					log.Printf("reconcile 已恢复")
					lastErr = ""
				}
			}
		}()
	}

	startAPI()
}
