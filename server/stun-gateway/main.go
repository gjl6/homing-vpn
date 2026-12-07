// gateway-stun: 自研 STUN 打洞 + 隧道 中继 + 端点发布 + 状态接口（1.3.2 版）
//
//  1. 用同一个 UDP socket 向多个 STUN 服务器查询公网映射：稳定后 15s 保活，
//     启动/失联期间自动 3s 快重试；STUN 服务器域名直连公共 DNS 解析（绕过容器
//     /etc/resolv.conf 的 fake-ip）；
//  2. 端点稳定化投票：候选 mapping 连续 2 轮一致（或单服务器）才采纳，避免抖动；
//  3. 发布协调器单协程：endpoint.json 原子写 → notify → on-change-cmd → DNS，
//     失败指数退避重试，支持每 10min 对账重发与 POST /reconcile；
//  4. 同一 socket 接收 隧道 客户端包，中继给本机 隧道核心（默认 127.0.0.1:500），
//     回包按会话送回；会话数/每源 IP 数有上限，buffer 池复用；
//  5. HTTP 状态接口（默认 :51831）：/healthz liveness、/readyz 功能健康、/status 详情；
//  6. 运行配置热加载：/data/stun/config.json（STUN 服务器、推送、TXT），3s 轮询，无需重启。
package main

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha1"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/signal"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"
)

// Version 是组件版本号（/readyz、/status 对外暴露，healthd 据此判定部署版本）。
const Version = "1.3.2"

// ---------- STUN 常量 ----------
const (
	stunMagicCookie = 0x2112A442
	stunBindingReq  = 0x0001
	stunBindingResp = 0x0101
	attrMappedAddr  = 0x0001
	attrXorMapped   = 0x0020
)

// ---------- 配置 ----------
var (
	listenAddr       = flag.String("listen", "", "本地监听地址（打洞 socket / 中继入口，如 :51830 / 127.0.0.1:0；留空=按 settings-file 的 stunPort 自动选择，未配置则随机端口）")
	settingsFile     = flag.String("settings-file", "/data/settings.json", "管理台设置文件（只读 stunPort；文件缺失或字段为 0 时用随机端口）")
	targetAddr       = flag.String("target", "127.0.0.1:51820", "隧道服务地址（隧道核心 发布端口）")
	stunServers      = flag.String("stun", "stun.miwifi.com:3478,stun.chat.bilibili.com:3478,stun.l.google.com:19302", "STUN 服务器，逗号分隔")
	keepalive        = flag.Duration("keepalive", 10*time.Second, "STUN 保活间隔（失联时自动降为 3s 快重试）")
	stunFailedAfter  = flag.Duration("stun-failed-after", 10*time.Minute, "STUN 连续无响应超过该时长才判 /readyz failed（此前为 degraded，避免误重启打洞进程）")
	sessionTTL       = flag.Duration("session-ttl", 3*time.Minute, "中继会话空闲回收时间")
	maxSessions      = flag.Int("max-sessions", 4096, "中继会话总数上限（超限丢弃并计数）")
	maxSessionsPerIP = flag.Int("max-sessions-per-ip", 32, "每源 IP 中继会话上限（超限丢弃并计数）")
	stateFile        = flag.String("state-file", "/data/stun/endpoint.json", "端点状态文件")
	configFile       = flag.String("config-file", "/data/stun/config.json", "热加载配置文件")
	httpAddr         = flag.String("http", ":51831", "状态 HTTP 接口地址（供管理页使用）")
	publicHTTP       = flag.String("public-http", ":18081", "打洞自检页 HTTP 地址（0.0.0.0，可从公网/IPv6 访问）")
	upnpEnabled      = flag.Bool("upnp", false, "启动时用 UPnP 自动建立 UDP 端口映射（免手配端口转发）")
	upnpExternalPort = flag.Int("upnp-external-port", 0, "UPnP 外部端口（0=优先与本地监听端口相同，占用则随机）")
	upnpInterval     = flag.Duration("upnp-interval", 5*time.Minute, "UPnP 映射检查/续租间隔")
	notifyURL        = flag.String("notify-url", "", "可选：ntfy 主题 URL")
	onChangeCmd      = flag.String("on-change-cmd", "", "可选：端点变化时执行的 shell 命令")
	cfToken          = flag.String("cf-token", "", "可选：Cloudflare API Token")
	cfZone           = flag.String("cf-zone", "", "可选：Cloudflare Zone ID")
	cfRecord         = flag.String("cf-record", "", "可选：TXT 记录名")
	once             = flag.Bool("once", false, "只查询一次 STUN 并打印后退出（调试用）")
	verbose          = flag.Bool("verbose", false, "打印每个中继包（调试用）")
	requireEndpoint  = flag.Bool("require-endpoint", false, "强制要求公网端点：/readyz 在启动 5 分钟后仍无端点时判 failed（默认随 DNS 公告板 enabled 自动判定）")
)

// 实际监听地址：-listen 与 settings-file 决策后由内核分配的真实地址/端口。
// -listen 里可能是 :0（随机端口），所以状态接口和 UPnP 映射都必须用这里的实际值。
var (
	actualListenAddr string
	actualListenPort int
)

// settingsData 是管理台维护的 settings.json 中网关关心的字段。
// 文件不存在、字段缺失或 JSON 解析失败都按 0（随机端口）处理。
type settingsData struct {
	StunPort int `json:"stunPort"`
}

// readSettingsStunPort 读取 settings-file 的 stunPort，任何异常都返回 0。
func readSettingsStunPort() int {
	if *settingsFile == "" {
		return 0
	}
	b, err := os.ReadFile(*settingsFile)
	if err != nil {
		return 0
	}
	var s settingsData
	if err := json.Unmarshal(b, &s); err != nil {
		return 0
	}
	return s.StunPort
}

// resolveListenAddr 决定 UDP 打洞/中继 socket 的监听地址：
//   - -listen 非空：直接用（支持 :0 / 127.0.0.1:0 / :51830）
//   - settings-file 的 stunPort > 0：":<stunPort>"
//   - 其余（stunPort=0、文件缺失/解析失败）：":0"（内核分配随机端口）
func resolveListenAddr() string {
	if s := strings.TrimSpace(*listenAddr); s != "" {
		// 兼容只写端口数字（例如 STUN_PORT=51830），也支持 :51830 / 127.0.0.1:0。
		if n, err := strconv.Atoi(s); err == nil && n >= 0 && n <= 65535 {
			return fmt.Sprintf(":%d", n)
		}
		return s
	}
	if p := readSettingsStunPort(); p > 0 {
		return fmt.Sprintf(":%d", p)
	}
	return ":0"
}

// 热加载配置
//
// DNS 公告板做成"模板 + provider"结构：
//
//	provider: cloudflare | aliyun | dnspod | custom | ""
//	record   : 完整记录名，如 vpn.example.com
//	domain   : 主域名，如 example.com（阿里云/DNSPod 需要）
//	custom*  : 自定义 Webhook 模板（{{endpoint}} {{ip}} {{port}} {{record}} {{domain}} {{value}}）
type dnsConfig struct {
	Enabled    bool   `json:"enabled"`
	Provider   string `json:"provider"`
	Record     string `json:"record"`
	Domain     string `json:"domain"`
	ValueTpl   string `json:"valueTpl"`   // 记录内容模板，默认 v1;v4={{endpoint}};ts={{ts}}
	AutoCreate *bool  `json:"autoCreate"` // 记录不存在时自动创建（默认 true）

	CFToken  string `json:"cloudflareToken"`
	CFZoneID string `json:"cloudflareZoneId"`

	AliKeyID  string `json:"aliyunAccessKeyId"`
	AliSecret string `json:"aliyunAccessKeySecret"`

	DPTokenID string `json:"dnspodTokenId"`
	DPToken   string `json:"dnspodToken"`

	CustomURL     string `json:"customUrl"`
	CustomMethod  string `json:"customMethod"`
	CustomHeaders string `json:"customHeaders"`
	CustomBody    string `json:"customBody"`
}

type v6Config struct {
	Enabled bool   `json:"enabled"`
	Address string `json:"address"` // 留空自动探测本机全局 IPv6
	Port    int    `json:"port"`    // IPv6 直连端口（默认 500，与 隧道 监听一致）
}

type fileConfig struct {
	StunServers []string  `json:"stunServers"`
	NotifyURL   string    `json:"notifyURL"`
	DNS         dnsConfig `json:"dns"`
	Target      string    `json:"target"` // 隧道 服务地址，如 127.0.0.1:51820
	V6          v6Config  `json:"v6"`

	// 兼容旧字段
	CFToken  string `json:"cfToken"`
	CFZone   string `json:"cfZone"`
	CFRecord string `json:"cfRecord"`
}

var (
	cfgMu        sync.RWMutex
	configLoadMu sync.Mutex // 串行化配置读取，避免多个 goroutine 同时加载
	activeNotify string
	activeCF     fileConfig
	activeV6     v6Config
	activeTarget string
	cfgMtime     time.Time
)

// currentConfig 返回热加载配置快照（发布协调器/DNS 发布用）。
func currentConfig() fileConfig {
	cfgMu.RLock()
	defer cfgMu.RUnlock()
	return activeCF
}

func loadFileConfig(force bool) {
	loadFileConfigEx(force, true)
}

// loadFileConfigEx 加载配置；publish 为 false 时只更新配置、不触发发布
// （/publish-test 手动测试自定义值时要避免被后台发布覆盖）。
func loadFileConfigEx(force, publish bool) {
	if *configFile == "" {
		return
	}
	configLoadMu.Lock()
	defer configLoadMu.Unlock()
	st, err := os.Stat(*configFile)
	if err != nil {
		return
	}
	cfgMu.RLock()
	same := !st.ModTime().After(cfgMtime)
	cfgMu.RUnlock()
	if same && !force {
		return
	}
	b, err := os.ReadFile(*configFile)
	if err != nil {
		return
	}
	var fc fileConfig
	if err := json.Unmarshal(b, &fc); err != nil {
		log.Printf("配置解析失败: %v", err)
		return
	}
	// 兼容旧 Cloudflare 字段
	if fc.DNS.Provider == "" && fc.CFToken != "" {
		fc.DNS = dnsConfig{Enabled: true, Provider: "cloudflare", Record: fc.CFRecord, CFToken: fc.CFToken, CFZoneID: fc.CFZone}
	}
	specs := fc.StunServers
	if len(specs) == 0 {
		specs = defaultServerSpecs()
	}
	cfgMu.Lock()
	activeNotify = fc.NotifyURL
	activeCF = fc
	activeV6 = fc.V6
	if strings.TrimSpace(fc.Target) != "" {
		activeTarget = strings.TrimSpace(fc.Target)
	}
	cfgMtime = st.ModTime()
	cfgMu.Unlock()

	// STUN 服务器配置交给解析器：直连公共 DNS 解析 + 过滤 + last-known-good 缓存。
	serverRes.setSpecs(specs)
	if !fc.DNS.Enabled {
		// 关闭 DNS 公告板后清掉旧错误，避免 /readyz 一直 degraded。
		lastDNSErr.Store("")
	}
	log.Printf("配置已热加载：stunServers=%d notify=%t dnsProvider=%s dnsRecord=%s",
		len(specs), fc.NotifyURL != "", fc.DNS.Provider, fc.DNS.Record)
	if publish {
		// 配置热加载后主动发布一次（值没变也重发，覆盖对方丢失/过期的情况）。
		requestPublish("配置热加载")
	}
}

func currentServers() []*net.UDPAddr {
	return serverRes.currentAddrs()
}

// ---------- 端点与状态 ----------
type Endpoint struct {
	IP        string    `json:"ip"`
	Port      int       `json:"port"`
	Address   string    `json:"address"`
	Source    string    `json:"source"`
	UpdatedAt time.Time `json:"updated_at"`
}

var (
	epMu            sync.Mutex
	currentEP       *Endpoint // 最近一次采纳的端点（任意协议族），只用于保活判断/兼容旧接口
	lastEPV4        *Endpoint // 最近一次被选举采纳的 IPv4 映射（仅调试用，可能是对称 NAT 的无效映射）
	lastEPV6        *Endpoint // 最近一次采纳的 IPv6 映射端点（仅作 v6 兜底，绝不写进 v4）
	verifiedEPV4    *Endpoint // 经 ≥2 台 v4 STUN 服务器一致确认的映射（只有它可以发布到 v4 槽）
	v4Symmetric     bool      // 观察到 IPv4 对称 NAT：同一轮不同服务器映射互不相同，打洞端点不可用
	v4ServersSeen   int       // 最近一轮有回包的 v4 STUN 服务器数
	v4MappingsSeen  int       // 最近一轮看到的 v4 映射种类数（>1 即对称 NAT 特征）
	lastV4AuditLog  string    // 上一次记录的 v4 审计状态（避免刷日志）
	firstSeen       time.Time
	stunOK          int64
	lastStunOKNanos atomic.Int64 // lastStunOK 的 UnixNano（0=从未成功），避免数据竞争
	history         []Endpoint
	relayPkts       int64
	startedAt       = time.Now()
)

// publishedEndpointTTL 是「已确认、但最近没有再次确认」的端点继续用于发布的时长。
// STUN 回包可能短时抖动/丢包（尤其是 IPv4），保留一小段时间避免公告板来回翻转；
// 超过后就不再发布该协议族的端点，等下一次回包重新确认。
const publishedEndpointTTL = 5 * time.Minute

// markStunOK 记录一次成功的 STUN 响应（原子写，读侧用 lastStunOKTime）。
func markStunOK(at time.Time) {
	lastStunOKNanos.Store(at.UnixNano())
	atomic.AddInt64(&stunOK, 1)
}

// lastStunOKTime 返回最近一次 STUN 成功时间；从未成功返回零值。
func lastStunOKTime() time.Time {
	n := lastStunOKNanos.Load()
	if n == 0 {
		return time.Time{}
	}
	return time.Unix(0, n)
}

// adoptEndpoint 采纳稳定化投票确认后的端点：更新当前端点/历史并交给发布协调器。
// 采纳时按协议族归档：v4 打洞端点与 v6 映射端点分开保存，发布时各走各的槽位。
func adoptEndpoint(ep Endpoint) {
	epMu.Lock()
	old := ""
	first := currentEP == nil
	if currentEP != nil {
		old = currentEP.Address
		if old == ep.Address {
			epMu.Unlock()
			return
		}
	}
	if firstSeen.IsZero() {
		firstSeen = ep.UpdatedAt
	}
	currentEP = &ep
	if ip := net.ParseIP(ep.IP); ip != nil && ip.To4() != nil {
		lastEPV4 = &ep
	} else {
		lastEPV6 = &ep
	}
	history = append(history, ep)
	if len(history) > 50 {
		history = history[len(history)-50:]
	}
	epMu.Unlock()

	if first {
		log.Printf("发现公网端点：%s（source=%s）", ep.Address, ep.Source)
	} else {
		log.Printf("端点变化：%s -> %s（source=%s）", old, ep.Address, ep.Source)
	}
	requestPublish("端点变化")
}

func getEndpoint() *Endpoint {
	epMu.Lock()
	defer epMu.Unlock()
	return currentEP
}

// endpointFresh 判断端点是否还在发布有效期内（按最近一次确认时间计算）。
func endpointFresh(ep *Endpoint, now time.Time) bool {
	return ep != nil && !ep.UpdatedAt.IsZero() && now.Sub(ep.UpdatedAt) <= publishedEndpointTTL
}

// publishedV4 返回当前应发布到公告板 v4 槽的端点，只会是 IPv4。
//
// 只有「至少 2 台 v4 STUN 服务器看到同一映射」的端点才可信（对称 NAT 下每台服务器
// 看到的公网端口都不同，这种映射对外不可达，不能发布）；只配置了 1 台 v4 STUN
// 服务器时无法做多数验证，退化为采纳单回包。
func publishedV4() string {
	epMu.Lock()
	defer epMu.Unlock()
	if endpointFresh(verifiedEPV4, time.Now()) {
		return verifiedEPV4.Address
	}
	return ""
}

// publishedV6 返回当前应发布到 v6 槽的端点：优先公网 IPv6 直连地址（IPv6 不需要打洞），
// 配置未启用 IPv6 直连时回退到最近一次采纳的 IPv6 映射（有效期同 v4）。
func publishedV6() string {
	if _, _, ep := currentV6(); ep != "" {
		return ep
	}
	epMu.Lock()
	defer epMu.Unlock()
	if endpointFresh(lastEPV6, time.Now()) {
		return lastEPV6.Address
	}
	return ""
}

// publishedKey 是发布去重键：只有 v4/v6 槽内容发生变化时才需要重写公告板。
func publishedKey() string { return publishedV4() + "|" + publishedV6() }

// publishedPrimary 返回通知/回调脚本使用的主端点（v4 优先，其次 v6）。
func publishedPrimary() (string, string) {
	addr := publishedV4()
	if addr == "" {
		addr = publishedV6()
	}
	if addr == "" {
		return "", ""
	}
	host, port, err := net.SplitHostPort(addr)
	if err != nil {
		return strings.Trim(addr, "[]"), ""
	}
	return strings.Trim(host, "[]"), port
}

// configuredV4Servers 返回当前配置里 IPv4 STUN 服务器的数量。
func configuredV4Servers() int {
	n := 0
	for _, a := range currentServers() {
		if a.IP.To4() != nil {
			n++
		}
	}
	return n
}

// v4PunchStatus 是 /status 里 IPv4 打洞可用性的诊断信息。
type v4PunchStatus struct {
	Verified     string `json:"verified,omitempty"` // 已确认可发布的 v4 打洞端点
	Symmetric    bool   `json:"symmetric"`          // 是否检测到对称 NAT（打洞不可用）
	ServersSeen  int    `json:"serversSeen"`        // 最近一轮有回包的 v4 STUN 服务器数
	MappingsSeen int    `json:"mappingsSeen"`       // 最近一轮不同 v4 映射数（>1 即对称 NAT 特征）
	Detail       string `json:"detail,omitempty"`
}

func snapshotV4Punch() v4PunchStatus {
	epMu.Lock()
	defer epMu.Unlock()
	st := v4PunchStatus{Symmetric: v4Symmetric, ServersSeen: v4ServersSeen, MappingsSeen: v4MappingsSeen}
	if endpointFresh(verifiedEPV4, time.Now()) {
		st.Verified = verifiedEPV4.Address
	}
	switch {
	case st.Symmetric:
		st.Detail = "检测到 IPv4 对称 NAT（运营商 CGNAT 常见），打洞端点对外不可达，不会发布"
	case st.Verified != "":
		st.Detail = "IPv4 打洞端点已由多台 STUN 服务器一致确认"
	case st.ServersSeen > 0:
		st.Detail = "IPv4 打洞端点未确认（回包不足 2 台服务器，继续观察）"
	default:
		st.Detail = "还没有 IPv4 STUN 回包"
	}
	return st
}

// auditV4RoundLocked 审计上一轮的 IPv4 映射，决定 v4 打洞端点是否可信。
// configuredV4 是配置里 IPv4 STUN 服务器的数量（由调用方传入，便于单测）。
// 必须在 election.mu 持有期间调用（内部只加 epMu，与 adoptEndpoint 的锁顺序一致）。
func (e *endpointElection) auditV4RoundLocked(v4resp map[string]string, configuredV4 int) {
	counts := map[string]int{}
	servers := len(v4resp)
	for _, m := range v4resp {
		counts[m]++
	}
	if servers == 0 {
		return // 本轮没有 v4 回包：沿用已有状态，不清空已确认端点
	}
	best, bestN := "", 0
	for m, n := range counts {
		if n > bestN {
			best, bestN = m, n
		}
	}
	epMu.Lock()
	v4ServersSeen = servers
	v4MappingsSeen = len(counts)
	// 同一轮里 ≥2 种映射且没有任意两台服务器一致 == 对称 NAT 特征：
	// 不同服务器看到不同公网端口，这种映射只对该服务器方向有效，对外部客户端不可达。
	symmetric := len(counts) >= 2 && bestN < 2
	v4Symmetric = symmetric
	credible := false
	// 用「配置的 v4 服务器数」和「本轮实际回包数」里较大的那个判断：
	// 解析还没完成/配置被热加载时，observed 数更可靠。
	effectiveV4 := configuredV4
	if servers > effectiveV4 {
		effectiveV4 = servers
	}
	if effectiveV4 <= 1 {
		credible = best != "" // 只配了一台 v4 STUN 服务器：无法做多数验证，单回包即采纳
	} else if bestN >= 2 {
		credible = true
	}
	if credible {
		if ep, ok := endpointFromMapping(best); ok {
			verifiedEPV4 = &ep
		}
	}
	auditLog := fmt.Sprintf("sym=%v servers=%d mappings=%d verified=%v", symmetric, servers, len(counts), credible)
	if auditLog != lastV4AuditLog {
		lastV4AuditLog = auditLog
		switch {
		case symmetric:
			log.Printf("STUN：检测到 IPv4 对称 NAT（单轮 %d 台服务器映射互不相同），IPv4 打洞端点不可发布", len(counts))
		case credible:
			log.Printf("STUN：IPv4 打洞端点已确认 %s（%d 台服务器一致）", best, bestN)
		}
	}
	epMu.Unlock()
}

// ---------- 端点稳定化投票 ----------
//
// 每轮向所有 STUN 服务器发同一个事务请求，把各服务器的回包记成
// server → mapping 的票；一轮结束后取票数最多的候选 mapping。全体一致/单服务器
// 本轮即采纳；只有绝对多数但非全体一致才要求连续 2 轮，避免 NAT 抖动导致端点乱跳；
// 两次变更发布之间至少间隔 5s。
const endpointMinChangeInterval = 5 * time.Second

// mappingVote 是跨轮的候选一致性状态机（纯逻辑，便于单测）。
type mappingVote struct {
	prevCandidate string
	streak        int
}

// observe 记录一轮 server→mapping 结果，返回本轮候选 mapping 与是否达到采纳条件。
//
// 采纳规则（1.3.1 起加速）：
//   - 所有回包一致（典型家庭 NAT：多个 STUN 服务器看到同一公网映射）→ 本轮立即采纳；
//   - 只有一个服务器回包 → 本轮立即采纳；
//   - 有绝对多数但回包不完全一致（例如 2/3 一致）→ 需要连续 2 轮一致，避免 NAT 抖动。
func (v *mappingVote) observe(serverMappings map[string]string) (string, bool) {
	if len(serverMappings) == 0 {
		v.prevCandidate = ""
		v.streak = 0
		return "", false
	}
	candidate := majorityMapping(serverMappings)
	if candidate == "" {
		v.prevCandidate = ""
		v.streak = 0
		return "", false
	}
	if len(serverMappings) == 1 || allSameMapping(serverMappings) {
		// 唯一回包或全部一致：本轮即可采纳，不再多等一个 keepalive 周期。
		v.prevCandidate = candidate
		v.streak = 2
		return candidate, true
	}
	if candidate == v.prevCandidate {
		v.streak++
	} else {
		v.prevCandidate = candidate
		v.streak = 1
	}
	return candidate, v.streak >= 2
}

// allSameMapping 判断本轮所有服务器的回包是否完全一致。
func allSameMapping(serverMappings map[string]string) bool {
	first := ""
	for _, m := range serverMappings {
		if m == "" {
			continue
		}
		if first == "" {
			first = m
			continue
		}
		if m != first {
			return false
		}
	}
	return first != ""
}

// majorityMapping 返回票数最多的 mapping；没有绝对多数（平票）时返回空，
// 表示本轮无法形成共识，避免两个服务器结果不一致时来回抖动。
func majorityMapping(serverMappings map[string]string) string {
	counts := make(map[string]int, len(serverMappings))
	for _, m := range serverMappings {
		counts[m]++
	}
	best, bestN := "", 0
	for m, n := range counts {
		if n > bestN || (n == bestN && m < best) {
			best, bestN = m, n
		}
	}
	if len(counts) > 1 && bestN*2 <= len(serverMappings) {
		return ""
	}
	return best
}

// endpointFromMapping 把 "ip:port" / "[v6]:port" 形式的 mapping 转成 Endpoint。
func endpointFromMapping(mapping string) (Endpoint, bool) {
	host, portStr, err := net.SplitHostPort(mapping)
	if err != nil {
		return Endpoint{}, false
	}
	port, err := strconv.Atoi(portStr)
	if err != nil || port <= 0 || port > 65535 {
		return Endpoint{}, false
	}
	ip := net.ParseIP(strings.Trim(host, "[]"))
	if ip == nil || ip.IsUnspecified() {
		return Endpoint{}, false
	}
	return Endpoint{
		IP:        ip.String(),
		Port:      port,
		Address:   net.JoinHostPort(ip.String(), strconv.Itoa(port)),
		Source:    "stun",
		UpdatedAt: time.Now(),
	}, true
}

// endpointElection 维护本轮回包、按协议族分开的投票状态与最小变更间隔。
//
// 1.3.2 起 v4/v6 分开投票：同一轮里 IPv4 与 IPv6 映射放在同一个投票池里会互相平票
// （例如 5 台 v4 服务器映射互不相同时，唯一一个 v6 回包也跟着被丢弃），
// 导致端点选不出来或在 v4/v6 之间乱跳。
type endpointElection struct {
	mu          sync.Mutex
	round       int64
	roundStart  time.Time
	responses   map[string]string // server -> mapping（本轮）
	v4Vote      mappingVote
	v6Vote      mappingVote
	pendingV4   string // 因最小间隔暂缓采纳的 v4 候选
	pendingV6   string
	lastAdoptV4 time.Time
	lastAdoptV6 time.Time
	zeroRounds  int
	// 本轮是否已提前采纳过某个协议族的端点（同一轮每族只提前采纳一次）。
	adoptedV4ThisRound bool
	adoptedV6ThisRound bool
}

var election = &endpointElection{responses: map[string]string{}}

// startRound 结束上一轮并开始新一轮，返回新轮次 ID。
func (e *endpointElection) startRound() int64 {
	e.mu.Lock()
	var adopted []Endpoint
	if e.round > 0 {
		adopted = e.finishRoundLocked(time.Now())
	}
	e.round++
	id := e.round
	e.roundStart = time.Now()
	e.adoptedV4ThisRound = false
	e.adoptedV6ThisRound = false
	e.responses = map[string]string{}
	e.mu.Unlock()
	for _, ep := range adopted {
		adoptEndpoint(ep)
	}
	return id
}

// splitResponsesByFamily 把 server→mapping 按映射地址族拆分（各自投票，避免互相平票）。
func splitResponsesByFamily(responses map[string]string) (map[string]string, map[string]string) {
	v4 := make(map[string]string, len(responses))
	v6 := make(map[string]string, 1)
	for server, mapping := range responses {
		ip := endpointIP(mapping)
		if ip == nil {
			continue
		}
		if ip.To4() != nil {
			v4[server] = mapping
		} else {
			v6[server] = mapping
		}
	}
	return v4, v6
}

// mappingAgreement 统计 responses 里对某个 mapping 的一致票数与本轮总数。
func mappingAgreement(responses map[string]string, mapping string) (agree, total int) {
	for _, m := range responses {
		total++
		if m == mapping {
			agree++
		}
	}
	return agree, total
}

// familyEndpoint 返回某协议族最近采纳的端点（epMu 保护）。
func familyEndpoint(fam string) *Endpoint {
	epMu.Lock()
	defer epMu.Unlock()
	if fam == "v6" {
		return lastEPV6
	}
	return lastEPV4
}

// addResponse 记录某个服务器在本轮的回包 mapping；迟到的旧轮次回包直接忽略。
//
// 提速：某个协议族内已有 ≥2 台服务器给出相同 mapping 时立即采纳，典型家庭 NAT
// 第一轮回包即可恢复端点；同一轮每族只提前采纳一次。v4 在「多台 v4 服务器」配置下
// 必须多台一致才采纳——对称 NAT 下每台服务器看到的公网端口不同，那种映射对外不可达。
func (e *endpointElection) addResponse(roundID int64, server, mapping string) {
	if mapping == "" {
		return
	}
	e.mu.Lock()
	if roundID != e.round {
		e.mu.Unlock()
		return
	}
	e.responses[server] = mapping
	ip := endpointIP(mapping)
	fam := "v4"
	if ip != nil && ip.To4() == nil {
		fam = "v6"
	}
	v4resp, v6resp := splitResponsesByFamily(e.responses)
	resp := v4resp
	adoptedFlag, lastAdopt := &e.adoptedV4ThisRound, &e.lastAdoptV4
	if fam == "v6" {
		resp, adoptedFlag, lastAdopt = v6resp, &e.adoptedV6ThisRound, &e.lastAdoptV6
	}
	var adopt *Endpoint
	if !*adoptedFlag && len(resp) >= 2 {
		best, bestN := "", 0
		for _, m := range resp {
			n := 0
			for _, x := range resp {
				if x == m {
					n++
				}
			}
			if n > bestN {
				best, bestN = m, n
			}
		}
		credible := bestN >= 2
		if fam == "v4" && configuredV4Servers() > 1 {
			credible = bestN >= 2
		}
		if credible && best != "" {
			if ep, ok := endpointFromMapping(best); ok {
				if cur := familyEndpoint(fam); cur != nil && cur.Address == ep.Address {
					*adoptedFlag = true
				} else if time.Since(*lastAdopt) >= endpointMinChangeInterval {
					*lastAdopt = time.Now()
					*adoptedFlag = true
					adopt = &ep
				}
			}
		}
	}
	e.mu.Unlock()
	if adopt != nil {
		adoptEndpoint(*adopt)
	}
}

// roundExpiredAfter 判断当前轮是否「已经过了给回包的时间但一个回包都没有」。
// 用于把零响应轮的判断从 keepalive 周期（15s）缩短到 5s，实现快速重试。
func (e *endpointElection) roundExpiredAfter(d time.Duration) bool {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.round > 0 && len(e.responses) == 0 && !e.roundStart.IsZero() &&
		time.Since(e.roundStart) >= d
}

// finishRoundLocked 结算上一轮：按协议族分别投票 → 判定采纳条件 → 受最小变更间隔约束。
func (e *endpointElection) finishRoundLocked(now time.Time) []Endpoint {
	if len(e.responses) == 0 {
		e.zeroRounds++
		return nil
	}
	e.zeroRounds = 0
	v4resp, v6resp := splitResponsesByFamily(e.responses)
	// 先审计 IPv4 映射：对称 NAT 下的映射对外不可达，不能作为 v4 端点发布。
	e.auditV4RoundLocked(v4resp, configuredV4Servers())
	var out []Endpoint
	settle := func(fam string, resp map[string]string, vote *mappingVote, pending *string, lastAdopt *time.Time, adopted bool) {
		if adopted || len(resp) == 0 {
			return
		}
		candidate, stable := vote.observe(resp)
		if !stable || candidate == "" {
			return
		}
		if fam == "v4" && configuredV4Servers() > 1 {
			if agree, _ := mappingAgreement(resp, candidate); agree < 2 {
				return
			}
		}
		ep, ok := endpointFromMapping(candidate)
		if !ok {
			return
		}
		if cur := familyEndpoint(fam); cur != nil && cur.Address == ep.Address {
			*pending = ""
			return
		}
		if now.Sub(*lastAdopt) < endpointMinChangeInterval {
			// 变更太频繁：先记下候选，等最小间隔后再采纳
			*pending = candidate
			return
		}
		*lastAdopt = now
		*pending = ""
		out = append(out, ep)
	}
	settle("v4", v4resp, &e.v4Vote, &e.pendingV4, &e.lastAdoptV4, e.adoptedV4ThisRound)
	settle("v6", v6resp, &e.v6Vote, &e.pendingV6, &e.lastAdoptV6, e.adoptedV6ThisRound)
	return out
}

// flushPending 应用排队等待最小发布间隔的候选端点（每秒调用一次）。
func (e *endpointElection) flushPending() {
	e.mu.Lock()
	now := time.Now()
	var adopt []Endpoint
	apply := func(pending *string, lastAdopt *time.Time) {
		if *pending == "" || now.Sub(*lastAdopt) < endpointMinChangeInterval {
			return
		}
		candidate := *pending
		*pending = ""
		*lastAdopt = now
		if ep, ok := endpointFromMapping(candidate); ok {
			adopt = append(adopt, ep)
		}
	}
	apply(&e.pendingV4, &e.lastAdoptV4)
	apply(&e.pendingV6, &e.lastAdoptV6)
	e.mu.Unlock()
	for _, ep := range adopt {
		adoptEndpoint(ep)
	}
}

// consecutiveZeroRounds 返回连续零响应轮数（用于触发强制重解析）。
func (e *endpointElection) consecutiveZeroRounds() int {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.zeroRounds
}

// resetZeroRounds 清零零响应计数（触发重解析后调用，避免每轮都触发）。
func (e *endpointElection) resetZeroRounds() {
	e.mu.Lock()
	e.zeroRounds = 0
	e.mu.Unlock()
}

// ---------- STUN 报文 ----------
func newTransactionID() []byte {
	b := make([]byte, 12)
	_, _ = rand.Read(b)
	return b
}

func buildBindingRequest(txID []byte) []byte {
	msg := make([]byte, 20)
	binary.BigEndian.PutUint16(msg[0:2], stunBindingReq)
	binary.BigEndian.PutUint16(msg[2:4], 0)
	binary.BigEndian.PutUint32(msg[4:8], stunMagicCookie)
	copy(msg[8:20], txID)
	return msg
}

func isSTUN(b []byte) bool {
	return len(b) >= 20 && binary.BigEndian.Uint32(b[4:8]) == stunMagicCookie
}

func stunTxID(b []byte) string {
	if len(b) < 20 {
		return ""
	}
	return hex.EncodeToString(b[8:20])
}

// parseMapped 解析 Binding 响应里的 MAPPED-ADDRESS / XOR-MAPPED-ADDRESS
// （RFC 5389），同时支持 IPv4（family=0x01）与 IPv6（family=0x02，
// IPv6 地址按 magic cookie + 12 字节 transaction ID 做 16 字节 XOR）。
func parseMapped(b []byte) (net.IP, int, bool) {
	if len(b) < 20 {
		return nil, 0, false
	}
	if binary.BigEndian.Uint16(b[0:2]) != stunBindingResp {
		return nil, 0, false
	}
	length := int(binary.BigEndian.Uint16(b[2:4]))
	pos, end := 20, 20+length
	if end > len(b) {
		end = len(b)
	}
	magic := make([]byte, 4)
	binary.BigEndian.PutUint32(magic, stunMagicCookie)
	txID := b[8:20]
	for pos+4 <= end {
		atype := binary.BigEndian.Uint16(b[pos : pos+2])
		alen := int(binary.BigEndian.Uint16(b[pos+2 : pos+4]))
		if pos+4+alen > end {
			break
		}
		val := b[pos+4 : pos+4+alen]
		if atype == attrXorMapped || atype == attrMappedAddr {
			if ip, port, ok := parseMappedAttr(atype, val, magic, txID); ok {
				return ip, port, true
			}
		}
		pos += 4 + alen
		if pad := alen % 4; pad != 0 { // STUN 属性按 4 字节对齐
			pos += 4 - pad
		}
	}
	return nil, 0, false
}

// parseMappedAttr 解析单个地址属性；magic 是 4 字节 magic cookie，txID 是 12 字节事务 ID。
func parseMappedAttr(atype uint16, val, magic, txID []byte) (net.IP, int, bool) {
	if len(val) < 8 {
		return nil, 0, false
	}
	family := val[1]
	port := int(binary.BigEndian.Uint16(val[2:4]))
	switch family {
	case 0x01: // IPv4
		ip := net.IP(append([]byte(nil), val[4:8]...))
		if atype == attrXorMapped {
			port ^= int(stunMagicCookie >> 16)
			for i := 0; i < 4; i++ {
				ip[i] ^= magic[i]
			}
		}
		return ip, port, true
	case 0x02: // IPv6
		if len(val) < 20 {
			return nil, 0, false
		}
		ip := net.IP(append([]byte(nil), val[4:20]...))
		if atype == attrXorMapped {
			port ^= int(stunMagicCookie >> 16)
			key := make([]byte, 16)
			copy(key[0:4], magic)
			if len(txID) >= 12 {
				copy(key[4:16], txID[:12])
			}
			for i := 0; i < 16; i++ {
				ip[i] ^= key[i]
			}
		}
		return ip, port, true
	}
	return nil, 0, false
}

// ---------- 中继 ----------
//
// 每个客户端只保留一条「入站 socket -> 上游 socket」会话，复用同一个上游源端口。
// 之前按包新建上游 socket 的写法会为每个 UDP 包泄漏一个 fd + goroutine（最长
// sessionTTL 才回收），大流量下会把进程 fd 打满、中继变慢甚至丢包——这就是
// 「隧道用一会儿就断」的根因之一。
type session struct {
	upstream *net.UDPConn
	target   string
	lastSeen time.Time
}

// relaySessionView 是状态页用的中继会话快照：
//   - Client: 客户端在公网侧的真实地址（NAT 后的公网 IP:端口）
//   - Local:  中继转发给隧道核心时使用的本机源地址（core 的 wg endpoint 看到的就是它）
type relaySessionView struct {
	Client      string `json:"client"`
	Local       string `json:"local"`
	Target      string `json:"target,omitempty"`
	LastSeen    string `json:"lastSeen"`
	IdleSeconds int64  `json:"idleSeconds"`
}

var (
	sessMu    sync.Mutex
	sessions  = map[string]*session{}
	sessPerIP = map[string]int{} // 源 IP -> 会话数（中继防护用）

	relayDropTotal int64 // 超过全局会话上限丢弃的包数
	relayDropPerIP int64 // 超过每源 IP 上限丢弃的包数

	// relayBufPool 复用 64KB 收包 buffer，避免每个 UDP 包一次堆分配。
	relayBufPool = sync.Pool{New: func() interface{} {
		b := make([]byte, 65535)
		return &b
	}}
)

var (
	errRelaySessionLimit = errors.New("中继会话总数超限")
	errRelayPerIPLimit   = errors.New("每源 IP 中继会话数超限")
)

func snapshotRelaySessions() []relaySessionView {
	sessMu.Lock()
	defer sessMu.Unlock()
	out := make([]relaySessionView, 0, len(sessions))
	for key, s := range sessions {
		local := ""
		if s.upstream != nil {
			local = s.upstream.LocalAddr().String()
		}
		out = append(out, relaySessionView{
			Client:      key,
			Local:       local,
			Target:      s.target,
			LastSeen:    s.lastSeen.Format(time.RFC3339),
			IdleSeconds: int64(time.Since(s.lastSeen).Seconds()),
		})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].IdleSeconds < out[j].IdleSeconds })
	return out
}

// relaySessionCount 返回当前中继会话数（状态页诊断用）。
func relaySessionCount() int {
	sessMu.Lock()
	defer sessMu.Unlock()
	return len(sessions)
}

func relayLoop(conn *net.UDPConn) {
	readErrs := 0
	for {
		bufp := relayBufPool.Get().(*[]byte)
		buf := *bufp
		n, from, err := conn.ReadFromUDP(buf)
		if err != nil {
			relayBufPool.Put(bufp)
			readErrs++
			if readErrs >= 5 {
				socketOK.Store(false)
			}
			log.Printf("中继 socket 读取失败：%v", err)
			// 读错误不能紧循环空转，稍等再试；socket 关闭时由进程退出兜底。
			time.Sleep(100 * time.Millisecond)
			continue
		}
		readErrs = 0
		socketOK.Store(true)
		pkt := buf[:n]
		if isSTUN(pkt) {
			handleSTUN(pkt, from)
			relayBufPool.Put(bufp)
			continue
		}
		atomic.AddInt64(&relayPkts, 1)
		rec := classifyProbe(from, pkt)
		tgt := currentTarget()
		if tgt == nil {
			recordProbe(rec)
			relayBufPool.Put(bufp)
			continue
		}
		s, created, serr := sessionFor(conn, from, tgt)
		if serr != nil || s == nil {
			if serr != nil && *verbose &&
				!errors.Is(serr, errRelaySessionLimit) && !errors.Is(serr, errRelayPerIPLimit) {
				log.Printf("连接隧道目标失败：%v", serr)
			}
			rec.Forwarded = false
			rec.Target = tgt.String()
			recordProbe(rec)
			relayBufPool.Put(bufp)
			continue
		}
		if !created {
			sessMu.Lock()
			s.lastSeen = time.Now()
			sessMu.Unlock()
		}
		_, werr := s.upstream.Write(pkt)
		rec.Forwarded = werr == nil
		rec.Target = tgt.String()
		recordProbe(rec)
		if *verbose && created {
			log.Printf("中继会话已建立：%s -> %s", from, tgt)
		}
		relayBufPool.Put(bufp)
	}
}

// sessionFor 取客户端已有会话，没有（或目标变了）就新建一条；返回是否新建。
// 全局会话数与每源 IP 会话数都有上限，超限丢弃并计数，防止被刷爆 fd。
func sessionFor(conn *net.UDPConn, client *net.UDPAddr, tgt *net.UDPAddr) (*session, bool, error) {
	key := client.String()
	target := tgt.String()
	ipKey := client.IP.String()

	sessMu.Lock()
	if s := sessions[key]; s != nil && s.target == target {
		s.lastSeen = time.Now()
		sessMu.Unlock()
		return s, false, nil
	}
	var old *session
	if s := sessions[key]; s != nil {
		old = s
		delete(sessions, key)
		sessReleaseIPLocked(ipKey)
	}
	if len(sessions) >= *maxSessions {
		sessMu.Unlock()
		if old != nil {
			_ = old.upstream.Close()
		}
		atomic.AddInt64(&relayDropTotal, 1)
		return nil, false, errRelaySessionLimit
	}
	if sessPerIP[ipKey] >= *maxSessionsPerIP {
		sessMu.Unlock()
		if old != nil {
			_ = old.upstream.Close()
		}
		atomic.AddInt64(&relayDropPerIP, 1)
		return nil, false, errRelayPerIPLimit
	}
	sessMu.Unlock()

	up, err := net.DialUDP("udp", nil, tgt)
	if err != nil {
		if old != nil {
			_ = old.upstream.Close()
		}
		return nil, false, err
	}
	_ = up.SetReadBuffer(1 << 20)
	_ = up.SetWriteBuffer(1 << 20)
	s := &session{upstream: up, target: target, lastSeen: time.Now()}

	sessMu.Lock()
	if existing := sessions[key]; existing != nil {
		// 正常单 goroutine 读不会走到这里；并发下已有会话则复用之。
		sessMu.Unlock()
		_ = up.Close()
		if old != nil {
			_ = old.upstream.Close()
		}
		return existing, false, nil
	}
	sessions[key] = s
	sessPerIP[ipKey]++
	sessMu.Unlock()

	if old != nil {
		_ = old.upstream.Close()
	}
	go upstreamReader(conn, client, s)
	return s, true, nil
}

// sessReleaseIPLocked 递减源 IP 会话计数（调用方必须持有 sessMu）。
func sessReleaseIPLocked(ipKey string) {
	if ipKey == "" {
		return
	}
	if n := sessPerIP[ipKey]; n > 1 {
		sessPerIP[ipKey] = n - 1
	} else {
		delete(sessPerIP, ipKey)
	}
}

func upstreamReader(conn *net.UDPConn, client *net.UDPAddr, s *session) {
	ipKey := client.IP.String()
	for {
		bufp := relayBufPool.Get().(*[]byte)
		buf := *bufp
		_ = s.upstream.SetReadDeadline(time.Now().Add(30 * time.Second))
		n, err := s.upstream.Read(buf)
		if err != nil {
			relayBufPool.Put(bufp)
			// 读超时不一定代表会话死亡（可能只是暂时没有回包），
			// 只有客户端也长时间没有发包才回收，避免频繁重建源端口。
			sessMu.Lock()
			idle := time.Since(s.lastSeen)
			current := sessions[client.String()] == s
			if !current {
				// 会话已被替换/删除：直接退出，避免对已关闭 socket 空转
				sessMu.Unlock()
				_ = s.upstream.Close()
				return
			}
			if idle > *sessionTTL {
				delete(sessions, client.String())
				sessReleaseIPLocked(ipKey)
			}
			sessMu.Unlock()
			if idle > *sessionTTL {
				_ = s.upstream.Close()
				if *verbose {
					log.Printf("中继会话已回收（%s），当前活跃 %d", client, relaySessionCount())
				}
				return
			}
			continue
		}
		sessMu.Lock()
		s.lastSeen = time.Now()
		sessMu.Unlock()
		_, _ = conn.WriteToUDP(buf[:n], client)
		relayBufPool.Put(bufp)
	}
}

// ---------- STUN 保活 ----------
var (
	stunMu    sync.Mutex
	pendingTx = map[string]pendingSTUN{}
)

// pendingSTUN 记录一次 STUN 事务所属的轮次，回包按轮次归档参与投票。
type pendingSTUN struct {
	roundID int64
	sentAt  time.Time
}

func handleSTUN(pkt []byte, from *net.UDPAddr) {
	tx := stunTxID(pkt)
	if tx == "" {
		return
	}
	stunMu.Lock()
	pending, ok := pendingTx[tx]
	stunMu.Unlock()
	if !ok {
		return
	}
	// 注意：这里不能删除 pendingTx——同一轮里多台 STUN 服务器的回包共用同一个事务 ID，
	// 只有把它们全部计入投票才能做多数/一致性判断（1.3.2 修复：之前第一台回包就删事务，
	// 导致每轮只剩 1 票、端点实际上是在各服务器映射之间随机跳）。
	// 过期事务由 sendRound 每轮统一清理。
	ip, port, ok := parseMapped(pkt)
	if !ok || ip == nil || ip.IsUnspecified() || port <= 0 {
		return
	}
	markStunOK(time.Now())
	server := ""
	if from != nil {
		server = from.String()
	}
	// 记录 server→mapping 票，由每轮结束时的稳定化投票决定是否采纳。
	election.addResponse(pending.roundID, server, net.JoinHostPort(ip.String(), strconv.Itoa(port)))
}

// stunLoop 向 STUN 服务器发送 Binding 请求并结算投票：
//   - 启动/失联期间用 3s 快重试，且「3s 内零回包」就被判定为零响应轮，不必等满 keepalive；
//   - 稳定后按 -keepalive（默认 10s）保活；
//   - 连续 2 轮零响应即强制重新解析服务器地址（最少间隔 30s，避免阻塞时刷 DNS）；
//   - 重新解析/零响应后保持 60s 快重试，网络一恢复就能在 3s 内重新发现端点。
func stunLoop(conn *net.UDPConn) {
	fastInterval := 3 * time.Second
	const responseWait = 3 * time.Second
	var lastForce time.Time
	var fastUntil time.Time
	sendRound := func() {
		roundID := election.startRound()
		if z := election.consecutiveZeroRounds(); z >= 2 {
			fastUntil = time.Now().Add(60 * time.Second)
			if time.Since(lastForce) >= 30*time.Second {
				log.Printf("连续 %d 轮 STUN 无响应，强制重新解析 STUN 服务器地址", z)
				election.resetZeroRounds()
				lastForce = time.Now()
				serverRes.forceResolve()
			}
		}
		tx := newTransactionID()
		req := buildBindingRequest(tx)
		now := time.Now()
		stunMu.Lock()
		pendingTx[hex.EncodeToString(tx)] = pendingSTUN{roundID: roundID, sentAt: now}
		// 清理超时事务，避免 map 无限增长（正常回包会即时删除）
		for k, p := range pendingTx {
			if now.Sub(p.sentAt) > 5*time.Second {
				delete(pendingTx, k)
			}
		}
		stunMu.Unlock()
		for _, srv := range currentServers() {
			_, _ = conn.WriteToUDP(req, srv)
		}
	}
	nextInterval := func() time.Duration {
		lsk := lastStunOKTime()
		if lsk.IsZero() || election.consecutiveZeroRounds() > 0 ||
			time.Since(lsk) > 2*(*keepalive) || time.Now().Before(fastUntil) {
			return fastInterval
		}
		return *keepalive
	}
	sendRound()
	nextSend := time.Now().Add(nextInterval())
	// 1s 心跳：到点发送新轮；或当前轮 5s 无任何回包时提前结算，进入快重试。
	tick := time.NewTicker(1 * time.Second)
	defer tick.Stop()
	for now := range tick.C {
		if now.Before(nextSend) && !election.roundExpiredAfter(responseWait) {
			election.flushPending()
			continue
		}
		loadFileConfig(false)
		sendRound()
		nextSend = time.Now().Add(nextInterval())
		election.flushPending()
	}
}

// ---------- 发布 ----------
//
// 发布流程（endpoint.json → notify → on-change-cmd → DNS）由 publish.go 的单协程
// 协调器串行执行；这里只保留 DNS 发布结果快照，兼容 /status 旧字段（管理端在用）。
var (
	lastDNSOK  atomic.Value
	lastDNSErr atomic.Value
)

func init() { lastDNSOK.Store(""); lastDNSErr.Store("") }

type v6Cand struct {
	Iface  string `json:"iface"`
	Addr   string `json:"addr"`
	Prefix int    `json:"prefix"`
}

// v6Candidates 枚举宿主机全局 IPv6（容器是 host 网络，看到的就是宿主机网卡）
func v6Candidates() []v6Cand {
	ifaces, err := net.Interfaces()
	if err != nil {
		return nil
	}
	var out []v6Cand
	for _, ifc := range ifaces {
		if ifc.Flags&net.FlagUp == 0 || ifc.Flags&net.FlagLoopback != 0 {
			continue
		}
		addrs, err := ifc.Addrs()
		if err != nil {
			continue
		}
		for _, a := range addrs {
			ipn, ok := a.(*net.IPNet)
			if !ok {
				continue
			}
			ip := ipn.IP
			if ip.To4() != nil || !ip.IsGlobalUnicast() || ip.IsPrivate() || ip.IsLinkLocalUnicast() {
				continue
			}
			plen, _ := ipn.Mask.Size()
			out = append(out, v6Cand{Iface: ifc.Name, Addr: ip.String(), Prefix: plen})
		}
	}
	return out
}

// detectGlobalV6 选一个最稳定的全局 IPv6：优先非 /64（DHCPv6/静态），否则取 /64
func detectGlobalV6() string {
	cands := v6Candidates()
	if len(cands) == 0 {
		return ""
	}
	for _, c := range cands {
		if c.Prefix != 64 {
			return c.Addr
		}
	}
	return cands[len(cands)-1].Addr
}

var (
	targetMu       sync.Mutex
	targetResolved *net.UDPAddr
	targetStr      string
)

// currentTarget 返回当前 隧道 服务地址（配置热加载可变）
func currentTarget() *net.UDPAddr {
	cfgMu.RLock()
	s := activeTarget
	cfgMu.RUnlock()
	if s == "" {
		s = *targetAddr
	}
	targetMu.Lock()
	defer targetMu.Unlock()
	if s == targetStr && targetResolved != nil {
		return targetResolved
	}
	if a, err := net.ResolveUDPAddr("udp", s); err == nil {
		targetResolved, targetStr = a, s
	}
	return targetResolved
}

func targetPort() int {
	cfgMu.RLock()
	s := activeTarget
	cfgMu.RUnlock()
	if s == "" {
		s = *targetAddr
	}
	if i := strings.LastIndex(s, ":"); i >= 0 {
		if n, err := strconv.Atoi(s[i+1:]); err == nil {
			return n
		}
	}
	return 0
}

func currentV6() (addr string, port int, endpoint string) {
	cfgMu.RLock()
	v := activeV6
	cfgMu.RUnlock()
	if !v.Enabled {
		return "", 0, ""
	}
	addr = strings.TrimSpace(v.Address)
	if addr == "" {
		addr = detectGlobalV6()
	}
	if addr == "" {
		return "", 0, ""
	}
	addr = strings.Trim(addr, "[]")
	port = targetPort() // IPv6 直连端口 = 隧道 监听端口（自动跟随）
	if port == 0 {
		port = v.Port
	}
	if port == 0 {
		port = 51820
	}
	return addr, port, "[" + addr + "]:" + strconv.Itoa(port)
}

// splitEndpointParts 拆出 "ip:port" / "[v6]:port" 的 host 与 port（空值返回空串）。
func splitEndpointParts(endpoint string) (string, string) {
	if endpoint == "" {
		return "", ""
	}
	host, port, err := net.SplitHostPort(endpoint)
	if err != nil {
		return strings.Trim(endpoint, "[]"), ""
	}
	return strings.Trim(host, "[]"), port
}

// renderRecord 按模板生成公告板记录内容。
//
// 槽位语义（1.3.2 起）：
//   - v4 槽只放 IPv4 打洞端点，没有就留空；
//   - v6 槽放 IPv6 直连端点（[v6]:隧道端口），配置未启用直连时回退到 v6 映射；
//   - {{endpoint}} 为兼容旧模板保留，含义等同 {{v4endpoint}}（历史上它就是 v4 打洞端点）；
//   - {{anyendpoint}} 是 v4 优先、其次 v6 的通用值，供自定义模板使用。
func renderRecord(d dnsConfig, v4, v6 string, ts time.Time) string {
	tpl := d.ValueTpl
	if tpl == "" {
		tpl = "v1;v4={{endpoint}};v6={{v6endpoint}};ts={{ts}}"
	}
	if ts.IsZero() {
		ts = time.Now()
	}
	v4host, v4port := splitEndpointParts(v4)
	v6host, v6port := splitEndpointParts(v6)
	any := v4
	if any == "" {
		any = v6
	}
	repl := map[string]string{
		"{{endpoint}}":    v4,
		"{{v4endpoint}}":  v4,
		"{{ip}}":          v4host,
		"{{port}}":        v4port,
		"{{v6endpoint}}":  v6,
		"{{v6addr}}":      v6host,
		"{{v6port}}":      v6port,
		"{{anyendpoint}}": any,
		"{{record}}":      d.Record,
		"{{domain}}":      d.Domain,
		"{{ts}}":          strconv.FormatInt(ts.Unix(), 10),
	}
	for k, v := range repl {
		tpl = strings.ReplaceAll(tpl, k, v)
	}
	return tpl
}

// recordValue 用「当前已发布的 v4/v6 端点」渲染公告板记录；ts 用发布时刻，
// 保证重试时的值和戳一致（不会出现旧值配新时间）。
func recordValue(d dnsConfig, ts time.Time) string {
	return renderRecord(d, publishedV4(), publishedV6(), ts)
}

// recordValueWithEndpoint 渲染时允许覆盖某一个协议族的端点（/publish-test 手动测试用）。
func recordValueWithEndpoint(d dnsConfig, endpoint string, ts time.Time) string {
	v4, v6 := publishedV4(), publishedV6()
	if endpoint != "" {
		if ip := endpointIP(endpoint); ip != nil && ip.To4() == nil {
			v6 = endpoint
		} else {
			v4 = endpoint
		}
	}
	return renderRecord(d, v4, v6, ts)
}

// endpointIP 解析 "ip:port" / "[v6]:port" 的 IP 部分（失败返回 nil）。
func endpointIP(endpoint string) net.IP {
	host, _, err := net.SplitHostPort(endpoint)
	if err != nil {
		host = endpoint
	}
	return net.ParseIP(strings.Trim(host, "[]"))
}

// publishDNS 用当前 v4/v6 端点渲染并发布 DNS 公告板；ctx 由发布协调器控制 10s 超时。
func publishDNS(ctx context.Context, d dnsConfig, ts time.Time) error {
	return publishDNSValue(ctx, d, recordValue(d, ts))
}

// publishDNSValue 发布已经渲染好的记录内容（provider 分发）。
func publishDNSValue(ctx context.Context, d dnsConfig, value string) error {
	switch d.Provider {
	case "cloudflare":
		return publishCloudflare(ctx, d, value)
	case "aliyun":
		return publishAliyun(ctx, d, value)
	case "dnspod":
		return publishDNSPod(ctx, d, value)
	case "custom":
		host, port := publishedPrimary()
		endpoint := ""
		if host != "" {
			endpoint = net.JoinHostPort(host, port)
		}
		return publishCustom(ctx, d, endpoint, value, time.Now())
	default:
		return fmt.Errorf("未知的 DNS provider %q", d.Provider)
	}
}

func subDomain(record, domain string) string {
	if domain == "" {
		return record
	}
	r := strings.TrimSuffix(record, "."+strings.TrimSuffix(domain, "."))
	return strings.TrimSuffix(r, ".")
}

// httpJSON 用带超时的 dnsHTTPClient 发请求（禁止 DefaultClient）。
func httpJSON(ctx context.Context, req *http.Request, out interface{}) error {
	req = req.WithContext(ctx)
	resp, err := dnsHTTPClient.Do(req)
	if err != nil {
		return err
	}
	defer func() { _ = resp.Body.Close() }()
	b, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if resp.StatusCode >= 300 {
		return fmt.Errorf("HTTP %d: %s", resp.StatusCode, truncate(string(b), 200))
	}
	if out != nil {
		return json.Unmarshal(b, out)
	}
	return nil
}

func truncate(s string, n int) string {
	if len(s) > n {
		return s[:n] + "…"
	}
	return s
}

// ---------- Cloudflare ----------
type cfDNSRecord struct {
	ID      string `json:"id"`
	Name    string `json:"name"`
	Type    string `json:"type"`
	Content string `json:"content"`
}

func autoCreate(d dnsConfig) bool {
	if d.AutoCreate == nil {
		return true
	}
	return *d.AutoCreate
}

func cfDo(ctx context.Context, method, url, token string, body interface{}, out interface{}) error {
	var rd io.Reader
	if body != nil {
		b, _ := json.Marshal(body)
		rd = bytes.NewReader(b)
	}
	req, err := http.NewRequest(method, url, rd)
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", "Bearer "+token)
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	return httpJSON(ctx, req, out)
}

func publishCloudflare(ctx context.Context, d dnsConfig, value string) error {
	zone := d.CFZoneID
	if zone == "" {
		if d.Domain == "" {
			return fmt.Errorf("Cloudflare 需要 Zone ID 或 Domain")
		}
		var zr struct {
			Success bool `json:"success"`
			Result  []struct {
				ID string `json:"id"`
			} `json:"result"`
		}
		u := "https://api.cloudflare.com/client/v4/zones?name=" + url.QueryEscape(d.Domain)
		if err := cfDo(ctx, "GET", u, d.CFToken, nil, &zr); err != nil {
			return fmt.Errorf("查询 zone 失败: %w", err)
		}
		if !zr.Success || len(zr.Result) == 0 {
			return fmt.Errorf("未找到 domain %s 的 zone", d.Domain)
		}
		zone = zr.Result[0].ID
	}
	base := "https://api.cloudflare.com/client/v4/zones/" + zone + "/dns_records"

	// 先查同名 TXT 记录，存在则更新，避免每次发布产生重复记录
	var list struct {
		Success bool          `json:"success"`
		Result  []cfDNSRecord `json:"result"`
	}
	u := base + "?type=TXT&name=" + url.QueryEscape(d.Record) + "&per_page=50"
	if err := cfDo(ctx, "GET", u, d.CFToken, nil, &list); err != nil {
		return fmt.Errorf("查询 TXT 记录失败: %w", err)
	}
	if !list.Success {
		return fmt.Errorf("cloudflare: 查询 TXT 记录失败")
	}
	body := map[string]interface{}{"type": "TXT", "name": d.Record, "content": value, "ttl": 60}
	var out struct {
		Success bool `json:"success"`
		Errors  []struct {
			Message string `json:"message"`
		} `json:"errors"`
	}
	if len(list.Result) > 0 {
		if err := cfDo(ctx, "PUT", base+"/"+list.Result[0].ID, d.CFToken, body, &out); err != nil {
			return fmt.Errorf("更新 TXT 记录失败: %w", err)
		}
	} else {
		if !autoCreate(d) {
			return fmt.Errorf("TXT 记录 %s 不存在，且未开启自动创建", d.Record)
		}
		if err := cfDo(ctx, "POST", base, d.CFToken, body, &out); err != nil {
			return fmt.Errorf("创建 TXT 记录失败: %w", err)
		}
	}
	if !out.Success {
		if len(out.Errors) > 0 {
			return fmt.Errorf("cloudflare: %s", out.Errors[0].Message)
		}
		return fmt.Errorf("cloudflare: 未知错误")
	}
	return nil
}

// ---------- 阿里云 AliDNS（RPC 签名 v1） ----------
func aliEncode(s string) string {
	e := url.QueryEscape(s)
	e = strings.ReplaceAll(e, "+", "%20")
	e = strings.ReplaceAll(e, "*", "%2A")
	e = strings.ReplaceAll(e, "%7E", "~")
	return e
}

func aliSignedURL(params map[string]string, secret string) string {
	keys := make([]string, 0, len(params))
	for k := range params {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	var parts []string
	for _, k := range keys {
		parts = append(parts, aliEncode(k)+"="+aliEncode(params[k]))
	}
	canonical := strings.Join(parts, "&")
	stringToSign := "GET&%2F&" + aliEncode(canonical)
	mac := hmac.New(sha1.New, []byte(secret+"&"))
	mac.Write([]byte(stringToSign))
	sig := base64.StdEncoding.EncodeToString(mac.Sum(nil))
	return "https://alidns.aliyuncs.com/?" + canonical + "&Signature=" + aliEncode(sig)
}

func aliyunCall(ctx context.Context, d dnsConfig, action string, extra map[string]string) ([]byte, error) {
	params := map[string]string{
		"AccessKeyId":      d.AliKeyID,
		"Action":           action,
		"Format":           "JSON",
		"SignatureMethod":  "HMAC-SHA1",
		"SignatureNonce":   strconv.FormatInt(time.Now().UnixNano(), 10),
		"SignatureVersion": "1.0",
		"Timestamp":        time.Now().UTC().Format("2006-01-02T15:04:05Z"),
		"Version":          "2015-01-09",
	}
	for k, v := range extra {
		params[k] = v
	}
	req, err := http.NewRequest("GET", aliSignedURL(params, d.AliSecret), nil)
	if err != nil {
		return nil, err
	}
	req = req.WithContext(ctx)
	resp, err := dnsHTTPClient.Do(req)
	if err != nil {
		return nil, err
	}
	defer func() { _ = resp.Body.Close() }()
	b, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if resp.StatusCode >= 300 {
		return nil, fmt.Errorf("aliyun %s HTTP %d: %s", action, resp.StatusCode, truncate(string(b), 200))
	}
	return b, nil
}

func publishAliyun(ctx context.Context, d dnsConfig, value string) error {
	if d.Domain == "" {
		return fmt.Errorf("阿里云需要 Domain（如 example.com）")
	}
	rr := subDomain(d.Record, d.Domain)
	b, err := aliyunCall(ctx, d, "DescribeDomainRecords", map[string]string{
		"DomainName": d.Domain, "RRKeyWord": rr, "Type": "TXT", "PageSize": "50",
	})
	if err != nil {
		return err
	}
	var list struct {
		DomainRecords struct {
			Record []struct {
				RecordID string `json:"RecordId"`
				RR       string `json:"RR"`
				Type     string `json:"Type"`
			} `json:"Record"`
		} `json:"DomainRecords"`
	}
	if err := json.Unmarshal(b, &list); err != nil {
		return fmt.Errorf("解析 DescribeDomainRecords 失败: %w", err)
	}
	recordID := ""
	for _, r := range list.DomainRecords.Record {
		if r.RR == rr && r.Type == "TXT" {
			recordID = r.RecordID
			break
		}
	}
	if recordID == "" {
		if !autoCreate(d) {
			return fmt.Errorf("阿里云未找到 TXT 记录 %s，且未开启自动创建", d.Record)
		}
		_, err := aliyunCall(ctx, d, "AddDomainRecord", map[string]string{
			"DomainName": d.Domain, "RR": rr, "Type": "TXT", "Value": value, "TTL": "600",
		})
		return err
	}
	_, err = aliyunCall(ctx, d, "UpdateDomainRecord", map[string]string{
		"RecordId": recordID, "RR": rr, "Type": "TXT", "Value": value, "TTL": "600",
	})
	return err
}

// ---------- 腾讯云 DNSPod ----------
func publishDNSPod(ctx context.Context, d dnsConfig, value string) error {
	if d.Domain == "" {
		return fmt.Errorf("DNSPod 需要 Domain（如 example.com）")
	}
	loginToken := d.DPTokenID + "," + d.DPToken
	rr := subDomain(d.Record, d.Domain)
	form := url.Values{}
	form.Set("login_token", loginToken)
	form.Set("format", "json")
	form.Set("domain", d.Domain)
	form.Set("sub_domain", rr)
	form.Set("record_type", "TXT")
	req, _ := http.NewRequest("POST", "https://dnsapi.cn/Record.List", strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	var list struct {
		Status struct {
			Code    string `json:"code"`
			Message string `json:"message"`
		} `json:"status"`
		Records []struct {
			ID   string `json:"id"`
			Name string `json:"name"`
			Type string `json:"type"`
		} `json:"records"`
	}
	if err := httpJSON(ctx, req, &list); err != nil {
		return err
	}
	if list.Status.Code != "1" {
		return fmt.Errorf("dnspod Record.List: %s", list.Status.Message)
	}
	recordID := ""
	for _, r := range list.Records {
		if r.Name == rr && strings.EqualFold(r.Type, "TXT") {
			recordID = r.ID
			break
		}
	}
	if recordID == "" {
		if !autoCreate(d) {
			return fmt.Errorf("DNSPod 未找到 TXT 记录 %s，且未开启自动创建", d.Record)
		}
		cf := url.Values{}
		cf.Set("login_token", loginToken)
		cf.Set("format", "json")
		cf.Set("domain", d.Domain)
		cf.Set("sub_domain", rr)
		cf.Set("record_type", "TXT")
		cf.Set("record_line", "默认")
		cf.Set("value", value)
		cf.Set("ttl", "60")
		creq, _ := http.NewRequest("POST", "https://dnsapi.cn/Record.Create", strings.NewReader(cf.Encode()))
		creq.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		var cout struct {
			Status struct {
				Code    string `json:"code"`
				Message string `json:"message"`
			} `json:"status"`
		}
		if err := httpJSON(ctx, creq, &cout); err != nil {
			return err
		}
		if cout.Status.Code != "1" {
			return fmt.Errorf("dnspod Record.Create: %s", cout.Status.Message)
		}
		return nil
	}
	form2 := url.Values{}
	form2.Set("login_token", loginToken)
	form2.Set("format", "json")
	form2.Set("domain", d.Domain)
	form2.Set("record_id", recordID)
	form2.Set("sub_domain", rr)
	form2.Set("record_type", "TXT")
	form2.Set("record_line", "默认")
	form2.Set("value", value)
	form2.Set("ttl", "600")
	req2, _ := http.NewRequest("POST", "https://dnsapi.cn/Record.Modify", strings.NewReader(form2.Encode()))
	req2.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	var out struct {
		Status struct {
			Code    string `json:"code"`
			Message string `json:"message"`
		} `json:"status"`
	}
	if err := httpJSON(ctx, req2, &out); err != nil {
		return err
	}
	if out.Status.Code != "1" {
		return fmt.Errorf("dnspod Record.Modify: %s", out.Status.Message)
	}
	return nil
}

// ---------- 自定义 Webhook 模板 ----------
func renderTpl(tpl string, d dnsConfig, endpoint, value string, ts time.Time) string {
	if ts.IsZero() {
		ts = time.Now()
	}
	host, port := splitEndpointParts(endpoint)
	v4, v6 := publishedV4(), publishedV6()
	v4host, v4port := splitEndpointParts(v4)
	v6host, v6port := splitEndpointParts(v6)
	any := v4
	if any == "" {
		any = v6
	}
	r := strings.NewReplacer(
		"{{endpoint}}", endpoint, "{{ip}}", host, "{{port}}", port,
		"{{v4endpoint}}", v4, "{{v4addr}}", v4host, "{{v4port}}", v4port,
		"{{v6endpoint}}", v6, "{{v6addr}}", v6host, "{{v6port}}", v6port,
		"{{anyendpoint}}", any,
		"{{record}}", d.Record, "{{domain}}", d.Domain, "{{value}}", value,
		"{{ts}}", strconv.FormatInt(ts.Unix(), 10),
	)
	return r.Replace(tpl)
}

func publishCustom(ctx context.Context, d dnsConfig, endpoint, value string, ts time.Time) error {
	if d.CustomURL == "" {
		return fmt.Errorf("自定义 Webhook 需要 URL")
	}
	method := d.CustomMethod
	if method == "" {
		method = "POST"
	}
	body := renderTpl(d.CustomBody, d, endpoint, value, ts)
	req, err := http.NewRequest(method, renderTpl(d.CustomURL, d, endpoint, value, ts), strings.NewReader(body))
	if err != nil {
		return err
	}
	if d.CustomHeaders != "" {
		var headers map[string]string
		if json.Unmarshal([]byte(renderTpl(d.CustomHeaders, d, endpoint, value, ts)), &headers) == nil {
			for k, v := range headers {
				req.Header.Set(k, v)
			}
		}
	}
	if req.Header.Get("Content-Type") == "" {
		req.Header.Set("Content-Type", "application/json")
	}
	req = req.WithContext(ctx)
	resp, err := dnsHTTPClient.Do(req)
	if err != nil {
		return err
	}
	defer func() { _ = resp.Body.Close() }()
	b, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if resp.StatusCode >= 300 {
		return fmt.Errorf("webhook HTTP %d: %s", resp.StatusCode, truncate(string(b), 200))
	}
	return nil
}

func dirOf(p string) string {
	i := strings.LastIndex(p, "/")
	if i <= 0 {
		return "."
	}
	return p[:i]
}

// ---------- 状态 HTTP 接口 ----------
type statusResp struct {
	Version          string             `json:"version"`
	Listen           string             `json:"listen"`    // 实际本地监听地址，如 0.0.0.0:49262
	LocalPort        int                `json:"localPort"` // 实际本地监听端口（随机端口时由内核分配）
	SocketOK         bool               `json:"socketOk"`
	Target           string             `json:"target"`
	Servers          []string           `json:"servers"`
	ServerResolveErr string             `json:"serverResolveErr,omitempty"`
	ServerResolvedAt string             `json:"serverResolvedAt,omitempty"`
	DNSServers       []string           `json:"dnsServers,omitempty"`
	Current          *Endpoint          `json:"current"`
	FirstSeen        *time.Time         `json:"firstSeen"`
	LastStunOK       string             `json:"lastStunOk"`
	StunOkCount      int64              `json:"stunOkCount"`
	MappingChanges   []Endpoint         `json:"mappingChanges"`
	RelaySessions    int                `json:"relaySessions"`
	RelayPackets     int64              `json:"relayPackets"`
	RelayDropTotal   int64              `json:"relayDropTotalCount"`
	RelayDropPerIP   int64              `json:"relayDropPerIpCount"`
	RelaySessionList []relaySessionView `json:"relaySessionList"`
	Goroutines       int                `json:"goroutines"`
	UptimeSeconds    int64              `json:"uptimeSeconds"`
	UPnP             upnpState          `json:"upnp"`

	V6Enabled    bool     `json:"v6Enabled"`
	V6Address    string   `json:"v6Address"`
	V6Endpoint   string   `json:"v6Endpoint"`
	V6Candidates []v6Cand `json:"v6Candidates"`

	// 实际发布到公告板的端点（1.3.2 起按协议族分开：
	// v4 只可能是经多台服务器确认的 IPv4 打洞端点；v6 是 IPv6 直连端点，
	// 未启用直连时回退到 v6 映射）。
	EndpointV4 string `json:"endpointV4"`
	EndpointV6 string `json:"endpointV6"`
	// IPv4 打洞可用性诊断（对称 NAT / 回包不足时 v4 槽会留空）。
	V4Punch v4PunchStatus `json:"v4Punch"`

	// 发布协调器状态（1.3.1 自愈：管理端/healthd 据此判定发布是否落后）
	LastPublish        string `json:"lastPublish"`
	LastPublishedValue string `json:"lastPublishedValue"`
	LastPublishError   string `json:"lastPublishError"`
	PublishRetries     int    `json:"publishRetries"`
	PublishRetrying    bool   `json:"publishRetrying"`

	DNSEnabled  bool   `json:"dnsEnabled"`
	DNSProvider string `json:"dnsProvider"`
	DNSRecord   string `json:"dnsRecord"`
	DNSValue    string `json:"dnsValue"`
	LastDNSOK   string `json:"lastDnsOk"`
	LastDNSErr  string `json:"lastDnsErr"`
}

func targetDisplay() string {
	if a := currentTarget(); a != nil {
		return a.String()
	}
	cfgMu.RLock()
	s := activeTarget
	cfgMu.RUnlock()
	if s != "" {
		return s
	}
	return *targetAddr
}

func statusHandler(w http.ResponseWriter, r *http.Request) {
	epMu.Lock()
	ep := currentEP
	var fs *time.Time
	if !firstSeen.IsZero() {
		t := firstSeen
		fs = &t
	}
	hist := make([]Endpoint, len(history))
	copy(hist, history)
	epMu.Unlock()

	var servers []string
	for _, s := range currentServers() {
		servers = append(servers, s.String())
	}
	lsk := ""
	if t := lastStunOKTime(); !t.IsZero() {
		lsk = t.Format(time.RFC3339)
	}
	cfgMu.RLock()
	dcfg := activeCF.DNS
	v6c := activeV6
	cfgMu.RUnlock()
	dnsVal := ""
	endpointV4, endpointV6 := publishedV4(), publishedV6()
	if dcfg.Enabled && (endpointV4 != "" || endpointV6 != "") {
		dnsVal = renderRecord(dcfg, endpointV4, endpointV6, time.Now())
	}
	v6addr, _, v6ep := currentV6()
	dnsOK, _ := lastDNSOK.Load().(string)
	dnsErr, _ := lastDNSErr.Load().(string)

	pub := publishSnapshot()
	lastPub, lastPubValue := "", ""
	if !pub.LastPublish.IsZero() {
		lastPub = pub.LastPublish.Format(time.RFC3339)
	}
	lastPubValue = pub.LastValue
	resolveAt := ""
	rs := serverRes.status()
	if !rs.ResolvedAt.IsZero() {
		resolveAt = rs.ResolvedAt.Format(time.RFC3339)
	}

	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	_ = json.NewEncoder(w).Encode(statusResp{
		Version: Version, Listen: actualListenAddr, LocalPort: actualListenPort,
		SocketOK: socketOK.Load(), Target: targetDisplay(), Servers: servers,
		ServerResolveErr: rs.LastErr, ServerResolvedAt: resolveAt, DNSServers: rs.DNSServers,
		Current: ep, FirstSeen: fs, LastStunOK: lsk,
		StunOkCount: atomic.LoadInt64(&stunOK), MappingChanges: hist,
		RelaySessions:      relaySessionCount(),
		RelayPackets:       atomic.LoadInt64(&relayPkts),
		RelayDropTotal:     atomic.LoadInt64(&relayDropTotal),
		RelayDropPerIP:     atomic.LoadInt64(&relayDropPerIP),
		RelaySessionList:   snapshotRelaySessions(),
		Goroutines:         runtime.NumGoroutine(),
		UptimeSeconds:      int64(time.Since(startedAt).Seconds()),
		UPnP:               upnpSnapshot(),
		V6Enabled:          v6c.Enabled,
		V6Address:          v6addr,
		V6Endpoint:         v6ep,
		V6Candidates:       v6Candidates(),
		EndpointV4:         endpointV4,
		EndpointV6:         endpointV6,
		V4Punch:            snapshotV4Punch(),
		LastPublish:        lastPub,
		LastPublishedValue: lastPubValue,
		LastPublishError:   pub.LastError,
		PublishRetries:     pub.Retries,
		PublishRetrying:    pub.LastError != "",
		DNSEnabled:         dcfg.Enabled,
		DNSProvider:        dcfg.Provider,
		DNSRecord:          dcfg.Record,
		DNSValue:           dnsVal,
		LastDNSOK:          dnsOK,
		LastDNSErr:         dnsErr,
	})
}

func publishTestHandler(w http.ResponseWriter, r *http.Request) {
	if r.Method != "POST" {
		http.Error(w, "POST only", 405)
		return
	}
	var req struct {
		Value string `json:"value"`
	}
	_ = json.NewDecoder(r.Body).Decode(&req)
	loadFileConfigEx(true, false) // 只刷新配置，不触发后台发布覆盖本次测试值
	d := currentConfig().DNS
	if !d.Enabled || d.Provider == "" || d.Record == "" {
		writeJSONHTTP(w, 400, map[string]interface{}{"ok": false, "error": "DNS 公告板未启用或未配置 provider/record"})
		return
	}
	value := req.Value
	if value == "" {
		value = publishedV4()
		if value == "" {
			value = publishedV6()
		}
	}
	if value == "" {
		writeJSONHTTP(w, 400, map[string]interface{}{"ok": false, "error": "还没有可用端点"})
		return
	}
	ts := time.Now()
	rendered := recordValueWithEndpoint(d, value, ts)
	ctx, cancel := context.WithTimeout(context.Background(), dnsPublishTimeout)
	err := publishDNSValue(ctx, d, rendered)
	cancel()
	if err != nil {
		lastDNSErr.Store(err.Error())
		writeJSONHTTP(w, 500, map[string]interface{}{"ok": false, "error": err.Error()})
		return
	}
	lastDNSErr.Store("")
	lastDNSOK.Store(time.Now().Format(time.RFC3339))
	writeJSONHTTP(w, 200, map[string]interface{}{"ok": true, "provider": d.Provider, "record": d.Record, "value": rendered})
}

func writeJSONHTTP(w http.ResponseWriter, code int, v interface{}) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(v)
}

// ---------- /readyz 功能健康 ----------
//
// 契约（spec 第 2 节）：
//
//	failed   ：UDP socket 不可用 / required 且启动 5 分钟仍无端点 / 曾经成功过但 lastStunOk > -stun-failed-after（默认 10min）
//	degraded ：端点未发现（未达 failed）、STUN 超过 2 个 keepalive 无响应（快速重试中）、发布失败重试中、HTTP 自检未就绪
//	ok       ：其余
//
// required 默认 = DNS 公告板 enabled，或 -require-endpoint 显式开启。
type socketCheck struct {
	OK     bool   `json:"ok"`
	Detail string `json:"detail,omitempty"`
}

type stunReadyCheck struct {
	OK               bool   `json:"ok"`
	LastOkAgoSeconds int64  `json:"lastOkAgoSeconds"`
	Detail           string `json:"detail,omitempty"`
}

type endpointReadyCheck struct {
	OK         bool   `json:"ok"`
	AgeSeconds int64  `json:"ageSeconds"`
	Required   bool   `json:"required"`
	Address    string `json:"address,omitempty"`
	V4         string `json:"v4,omitempty"`
	V6         string `json:"v6,omitempty"`
	Detail     string `json:"detail,omitempty"`
}

type publishReadyCheck struct {
	OK               bool   `json:"ok"`
	LastOkAgoSeconds int64  `json:"lastOkAgoSeconds"`
	LastError        string `json:"lastError"`
	Retrying         bool   `json:"retrying"`
}

type httpReadyCheck struct {
	OK     bool   `json:"ok"`
	Detail string `json:"detail,omitempty"`
}

type readyzChecks struct {
	Socket   socketCheck        `json:"socket"`
	Stun     stunReadyCheck     `json:"stun"`
	Endpoint endpointReadyCheck `json:"endpoint"`
	Publish  publishReadyCheck  `json:"publish"`
	HTTP     httpReadyCheck     `json:"http"`
}

type readyzResp struct {
	Status      string       `json:"status"`
	Component   string       `json:"component"`
	Version     string       `json:"version"`
	Checks      readyzChecks `json:"checks"`
	Listen      string       `json:"listen"`
	Endpoint    string       `json:"endpoint"`
	EndpointV4  string       `json:"endpointV4,omitempty"`
	EndpointV6  string       `json:"endpointV6,omitempty"`
	LastStunOk  string       `json:"lastStunOk"`
	LastPublish string       `json:"lastPublish"`
}

// endpointRequired 判定端点是否是「必须的」：DNS 公告板启用或显式 -require-endpoint。
func endpointRequired() bool {
	if *requireEndpoint {
		return true
	}
	d := currentConfig().DNS
	return d.Enabled && strings.TrimSpace(d.Provider) != "" && strings.TrimSpace(d.Record) != ""
}

func readyzHandler(w http.ResponseWriter, r *http.Request) {
	now := time.Now()
	uptime := now.Sub(startedAt)
	ep := getEndpoint()
	lsk := lastStunOKTime()
	everStunOK := !lsk.IsZero()
	required := endpointRequired()
	pub := publishSnapshot()
	socketOKNow := socketOK.Load()

	var checks readyzChecks
	checks.Socket.OK = socketOKNow
	if !socketOKNow {
		checks.Socket.Detail = "UDP socket 不可用"
	}
	checks.Stun.OK = everStunOK && now.Sub(lsk) <= 2*(*keepalive)
	if everStunOK {
		checks.Stun.LastOkAgoSeconds = int64(now.Sub(lsk).Seconds())
		if !checks.Stun.OK {
			checks.Stun.Detail = fmt.Sprintf("STUN 已 %ds 无响应（快重试中）", int64(now.Sub(lsk).Seconds()))
		}
	}
	checks.Endpoint.Required = required
	endpointV4, endpointV6 := publishedV4(), publishedV6()
	hasEndpoint := endpointV4 != "" || endpointV6 != ""
	checks.Endpoint.OK = hasEndpoint
	checks.Endpoint.V4 = endpointV4
	checks.Endpoint.V6 = endpointV6
	checks.Endpoint.Address = endpointV4
	if checks.Endpoint.Address == "" {
		checks.Endpoint.Address = endpointV6
	}
	if ep != nil {
		checks.Endpoint.AgeSeconds = int64(now.Sub(ep.UpdatedAt).Seconds())
	}
	if endpointV4 == "" {
		if endpointV6 != "" {
			if v4 := snapshotV4Punch(); v4.Symmetric {
				checks.Endpoint.Detail = "IPv4 是对称 NAT（运营商 CGNAT 常见），打洞端点对外不可达所以不发布；IPv4 客户端需要公网映射/中转，IPv6 直连可用"
			} else {
				checks.Endpoint.Detail = "IPv4 打洞端点未确认（回包不足/暂时丢失），当前仅有 IPv6 直连端点"
			}
		} else {
			checks.Endpoint.Detail = "还没有可用端点"
		}
	}
	httpOK := (*httpAddr == "" || statusHTTPOK.Load()) && (*publicHTTP == "" || publicHTTPOK.Load())
	checks.HTTP.OK = httpOK
	if !httpOK {
		checks.HTTP.Detail = "状态/自检 HTTP 监听失败（5s 重试中）"
	}
	checks.Publish.OK = pub.LastError == ""
	checks.Publish.Retrying = pub.LastError != ""
	checks.Publish.LastError = pub.LastError
	if !pub.LastPublish.IsZero() {
		checks.Publish.LastOkAgoSeconds = int64(now.Sub(pub.LastPublish).Seconds())
	}

	failed := make([]string, 0, 3)
	if !socketOKNow {
		failed = append(failed, "UDP socket 不可用")
	}
	if required && uptime > 5*time.Minute && !hasEndpoint {
		failed = append(failed, "要求公网端点但启动 5 分钟仍未发现")
	}
	if everStunOK && now.Sub(lsk) > *stunFailedAfter {
		failed = append(failed, fmt.Sprintf("STUN 已超过 %s 无响应", stunFailedAfter.String()))
	}

	status := "ok"
	switch {
	case len(failed) > 0:
		status = "failed"
	case !hasEndpoint || pub.LastError != "" || !httpOK || (everStunOK && !checks.Stun.OK):
		status = "degraded"
	}

	resp := readyzResp{
		Status:      status,
		Component:   "stun",
		Version:     Version,
		Checks:      checks,
		Listen:      actualListenAddr,
		Endpoint:    checks.Endpoint.Address,
		EndpointV4:  endpointV4,
		EndpointV6:  endpointV6,
		LastStunOk:  formatTimeOrEmpty(lsk),
		LastPublish: formatTimeOrEmpty(pub.LastPublish),
	}
	code := http.StatusOK
	if status == "failed" {
		code = http.StatusServiceUnavailable
	}
	writeJSONHTTP(w, code, resp)
}

func formatTimeOrEmpty(t time.Time) string {
	if t.IsZero() {
		return ""
	}
	return t.Format(time.RFC3339)
}

// reconcileHandler 立即触发一次发布对账（成功/失败都返回 ok=true，状态看 /status）。
func reconcileHandler(w http.ResponseWriter, r *http.Request) {
	if r.Method != "POST" {
		http.Error(w, "POST only", 405)
		return
	}
	loadFileConfig(false)
	requestPublish("手动对账")
	ep := getEndpoint()
	pub := publishSnapshot()
	resp := map[string]interface{}{
		"ok":               true,
		"triggered":        true,
		"lastPublish":      formatTimeOrEmpty(pub.LastPublish),
		"lastPublishError": pub.LastError,
	}
	if ep != nil {
		resp["endpoint"] = ep.Address
	}
	writeJSONHTTP(w, http.StatusOK, resp)
}

// serveHTTPWithRetry 监听 HTTP；bind 失败不退出进程，每 5s 重试，
// 持续失败只影响 readyz.checks.http（供 healthd 观察）。
func serveHTTPWithRetry(name, addr string, handler http.Handler, ok *atomic.Bool) {
	for {
		ln, err := net.Listen("tcp", addr)
		if err != nil {
			ok.Store(false)
			log.Printf("%s HTTP 监听 %s 失败：%v，5 秒后重试", name, addr, err)
			time.Sleep(5 * time.Second)
			continue
		}
		srv := &http.Server{Handler: handler, ReadHeaderTimeout: 10 * time.Second}
		ok.Store(true)
		log.Printf("%s HTTP 已监听 %s", name, addr)
		err = srv.Serve(ln)
		ok.Store(false)
		log.Printf("%s HTTP 服务退出：%v，5 秒后重试", name, err)
		time.Sleep(5 * time.Second)
	}
}

func startHTTP() {
	if *httpAddr == "" {
		return
	}
	mux := http.NewServeMux()
	mux.HandleFunc("/status", statusHandler)
	mux.HandleFunc("/healthz", func(w http.ResponseWriter, r *http.Request) { _, _ = w.Write([]byte("ok")) })
	mux.HandleFunc("/readyz", readyzHandler)
	mux.HandleFunc("/publish-test", publishTestHandler)
	mux.HandleFunc("/reconcile", reconcileHandler)
	go serveHTTPWithRetry("状态", *httpAddr, mux, &statusHTTPOK)
}

// ---------- main ----------

// 运行时健康标记（/readyz 用）：
//   - socketOK       UDP socket 是否可用（监听成功且读循环正常）
//   - statusHTTPOK   /status /readyz /healthz 服务是否在监听（bind 失败会 5s 重试）
//   - publicHTTPOK   打洞自检页服务是否在监听
var (
	socketOK     atomic.Bool
	statusHTTPOK atomic.Bool
	publicHTTPOK atomic.Bool
)

// configWatchLoop 每 3s 检查配置与发布端点变化：配置变更热加载；
// v4/v6 槽内容变化（含 v4/v6 抖动、v6 直连地址变化、端点超过有效期）时触发一次发布。
func configWatchLoop() {
	t := time.NewTicker(3 * time.Second)
	defer t.Stop()
	lastKey := ""
	for range t.C {
		loadFileConfig(false)
		key := publishedKey()
		if key != lastKey {
			lastKey = key
			requestPublish("端点变化")
		}
	}
}

// heartbeatLoop 每分钟打一条状态日志，方便线上 grep 自愈过程。
func heartbeatLoop() {
	t := time.NewTicker(60 * time.Second)
	defer t.Stop()
	for range t.C {
		v4, v6 := publishedV4(), publishedV6()
		pub := publishSnapshot()
		lsk := lastStunOKTime()
		stunAgo := int64(-1)
		if !lsk.IsZero() {
			stunAgo = int64(time.Since(lsk).Seconds())
		}
		log.Printf("心跳：v4=%q v6=%q stunOk=%d 最后STUN=%ds前 relayPkts=%d sessions=%d publishErr=%q",
			v4, v6, atomic.LoadInt64(&stunOK), stunAgo,
			atomic.LoadInt64(&relayPkts), relaySessionCount(), pub.LastError)
	}
}

func main() {
	flag.Parse()
	log.SetFlags(log.LstdFlags | log.Lmicroseconds)

	// 新的默认数据目录 /data/stun 可能还不存在，启动时先建好（发布时也会再确保一次）。
	for _, p := range []string{*stateFile, *configFile} {
		if p != "" {
			_ = os.MkdirAll(dirOf(p), 0o755)
		}
	}

	// STUN 服务器解析器：直连公共 DNS；启动解析失败只记录错误，不退出进程。
	serverRes.setDNSServers(parseDNSServers(*dnsServers))
	serverRes.setSpecs(defaultServerSpecs())

	target, err := net.ResolveUDPAddr("udp", *targetAddr)
	if err != nil {
		log.Fatalf("解析隧道目标地址失败：%v", err)
	}

	// 端口决策：-listen 优先；否则 settings.json 的 stunPort；都没有则 :0 随机端口。
	listenSpec := resolveListenAddr()
	laddr, err := net.ResolveUDPAddr("udp", listenSpec)
	if err != nil {
		log.Fatalf("解析监听地址失败：%v", err)
	}
	conn, err := net.ListenUDP("udp", laddr)
	if err != nil {
		log.Fatalf("监听 UDP 失败：%v", err)
	}
	socketOK.Store(true)
	// 记录实际绑定地址（:0 时端口由内核分配），供状态接口和 UPnP 使用。
	actualListenAddr = conn.LocalAddr().String()
	actualListenPort = 0
	if ua, ok := conn.LocalAddr().(*net.UDPAddr); ok {
		actualListenAddr = ua.String()
		actualListenPort = ua.Port
	}
	// UDP 读写缓冲调大，降低突发流量丢包（失败忽略，不影响功能）。
	_ = conn.SetReadBuffer(1 << 20)
	_ = conn.SetWriteBuffer(1 << 20)
	log.Printf("gateway-stun %s 监听 %s（请求 %q，settings-file=%s），中继 -> %s，keepalive=%s，http=%s",
		Version, actualListenAddr, listenSpec, *settingsFile, target, *keepalive, *httpAddr)

	if *once {
		deadline := time.Now().Add(10 * time.Second)
		for len(currentServers()) == 0 && time.Now().Before(deadline) {
			_ = serverRes.resolve()
			if len(currentServers()) == 0 {
				time.Sleep(time.Second)
			}
		}
		if len(currentServers()) == 0 {
			log.Fatalf("STUN 服务器地址解析失败")
		}
		tx := newTransactionID()
		req := buildBindingRequest(tx)
		for _, srv := range currentServers() {
			_, _ = conn.WriteToUDP(req, srv)
		}
		buf := make([]byte, 4096)
		deadline = time.Now().Add(6 * time.Second)
		for time.Now().Before(deadline) {
			_ = conn.SetReadDeadline(deadline)
			n, _, rerr := conn.ReadFromUDP(buf)
			if rerr != nil {
				break
			}
			if isSTUN(buf[:n]) && stunTxID(buf[:n]) == hex.EncodeToString(tx) {
				if ip, port, ok := parseMapped(buf[:n]); ok {
					fmt.Printf("mapped=%s\n", net.JoinHostPort(ip.String(), strconv.Itoa(port)))
					return
				}
			}
		}
		log.Fatalf("没有收到 STUN 响应")
	}

	go serverRes.run()
	loadFileConfig(true)
	go publishCoordinator()

	go relayLoop(conn)
	go stunLoop(conn)
	go configWatchLoop()
	startHTTP()
	startPublicHTTP()
	if *upnpEnabled {
		go upnpLoop()
	}
	go heartbeatLoop()

	// SIGTERM/SIGINT：删除本进程建立的 UPnP 映射后再退出，避免路由器上留孤儿端口。
	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, os.Interrupt, syscall.Signal(15))
	sig := <-sigCh
	log.Printf("收到退出信号 %v，清理 UPnP 映射后退出", sig)
	upnpShutdown()
	os.Exit(0)
}

// ---------- 打洞端口自检（/punch 页面 + /api/punch） ----------
//
// 用途：从公网/外部网络验证「STUN 打洞得到的公网端口」是否真的映射到本机中继，
// 并由中继转发到 隧道端口。页面显示：
//   - 当前 STUN 映射端点、映射变化次数、STUN 健康
//   - 本机监听端口、转发目标、目标 WG 端口是否在监听
//   - 最近收到的外部 UDP 包（来源 / 大小 / 类型：WG 握手 / WG 数据 / 探测 token / 其它）
//   - 一键复制的“外部探测命令”：收到带 token 的包即证明端口映射正确

type probeRecord struct {
	Time      time.Time `json:"time"`
	Src       string    `json:"src"`
	Size      int       `json:"size"`
	Kind      string    `json:"kind"`
	Token     string    `json:"token,omitempty"`
	Forwarded bool      `json:"forwarded"`
	Target    string    `json:"target,omitempty"`
}

var (
	probeMu     sync.Mutex
	probeRing   []probeRecord
	probeTokens int64
)

func classifyProbe(from *net.UDPAddr, pkt []byte) probeRecord {
	rec := probeRecord{Time: time.Now(), Src: from.String(), Size: len(pkt)}
	if idx := bytes.Index(pkt, []byte("homing-probe:")); idx >= 0 {
		tok := strings.TrimSpace(string(pkt[idx+len("homing-probe:"):]))
		if len(tok) > 40 {
			tok = tok[:40]
		}
		rec.Kind = "token"
		rec.Token = tok
		return rec
	}
	// 隧道 报文类型：1=握手发起(148B) 2=握手响应(92B) 3=cookie(64B) 4=数据(>=32B)
	if len(pkt) >= 16 {
		switch pkt[0] {
		case 1:
			if len(pkt) == 148 {
				rec.Kind = "wg-handshake"
				return rec
			}
		case 2:
			if len(pkt) == 92 {
				rec.Kind = "wg-handshake-reply"
				return rec
			}
		case 3:
			if len(pkt) == 64 {
				rec.Kind = "wg-cookie"
				return rec
			}
		case 4:
			if len(pkt) >= 32 {
				rec.Kind = "wg-data"
				return rec
			}
		}
	}
	rec.Kind = "other"
	return rec
}

func recordProbe(rec probeRecord) {
	probeMu.Lock()
	defer probeMu.Unlock()
	if rec.Kind == "token" && rec.Token != "" {
		atomic.AddInt64(&probeTokens, 1)
	}
	probeRing = append(probeRing, rec)
	if len(probeRing) > 50 {
		probeRing = probeRing[len(probeRing)-50:]
	}
}

func recentProbes() []probeRecord {
	probeMu.Lock()
	defer probeMu.Unlock()
	out := make([]probeRecord, len(probeRing))
	copy(out, probeRing)
	return out
}

// udpPortListening 判断本机某 UDP 端口是否已有 socket 绑定（确认 WG 端口真的在监听）。
func udpPortListening(port int) bool {
	want := fmt.Sprintf(":%04X", port)
	for _, f := range []string{"/proc/net/udp", "/proc/net/udp6"} {
		data, err := os.ReadFile(f)
		if err != nil {
			continue
		}
		for _, line := range strings.Split(string(data), "\n") {
			fields := strings.Fields(line)
			if len(fields) < 2 {
				continue
			}
			local := fields[1]
			if idx := strings.LastIndex(local, ":"); idx >= 0 && strings.EqualFold(local[idx:], want) {
				return true
			}
		}
	}
	return false
}

type punchStatus struct {
	// Endpoint/EndpointUpdated 是「IPv4 打洞端点」（本页自检的就是这条链路）；
	// IPv6 直连不需要打洞，单独放在 EndpointV6 里仅作展示。
	Endpoint        string        `json:"endpoint"`
	EndpointUpdated string        `json:"endpointUpdated"`
	EndpointV4      string        `json:"endpointV4"`
	EndpointV6      string        `json:"endpointV6"`
	V4Punch         v4PunchStatus `json:"v4Punch"`
	StunOK          int64         `json:"stunOk"`
	MappingChanges  int           `json:"mappingChanges"`
	Listen          string        `json:"listen"`
	Target          string        `json:"target"`
	TargetPort      int           `json:"targetPort"`
	TargetListening bool          `json:"targetListening"`
	RelayPackets    int64         `json:"relayPackets"`
	RelaySessions   int           `json:"relaySessions"`
	TokenProbes     int64         `json:"tokenProbes"`
	Probes          []probeRecord `json:"probes"`
	UPnP            upnpState     `json:"upnp"`
	Now             string        `json:"now"`
}

func punchAPIHandler(w http.ResponseWriter, r *http.Request) {
	epMu.Lock()
	epV4 := lastEPV4
	changes := len(history)
	epMu.Unlock()
	sessMu.Lock()
	nSess := len(sessions)
	sessMu.Unlock()
	port := targetPort()
	st := punchStatus{
		Listen:          actualListenAddr,
		Target:          targetDisplay(),
		TargetPort:      port,
		TargetListening: udpPortListening(port),
		RelayPackets:    atomic.LoadInt64(&relayPkts),
		RelaySessions:   nSess,
		StunOK:          atomic.LoadInt64(&stunOK),
		MappingChanges:  changes,
		TokenProbes:     atomic.LoadInt64(&probeTokens),
		Probes:          recentProbes(),
		UPnP:            upnpSnapshot(),
		Now:             time.Now().Format("2006-01-02 15:04:05"),
	}
	v4 := publishedV4()
	v6 := publishedV6()
	st.EndpointV4, st.EndpointV6 = v4, v6
	st.Endpoint = v4
	st.V4Punch = snapshotV4Punch()
	if epV4 != nil && v4 != "" {
		st.EndpointUpdated = epV4.UpdatedAt.Format("2006-01-02 15:04:05")
	}
	writeJSONHTTP(w, 200, st)
}

func startPublicHTTP() {
	if *publicHTTP == "" {
		return
	}
	mux := http.NewServeMux()
	mux.HandleFunc("/punch", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		_, _ = w.Write([]byte(punchPageHTML))
	})
	mux.HandleFunc("/api/punch", punchAPIHandler)
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "/punch", http.StatusFound)
	})
	go serveHTTPWithRetry("打洞自检页", *publicHTTP, mux, &publicHTTPOK)
}

const punchPageHTML = `<!DOCTYPE html>
<html lang="zh-CN"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>打洞端口自检 · 归途 Homing</title>
<style>
:root{color-scheme:dark}
body{margin:0;font:14px/1.6 -apple-system,"Segoe UI",Roboto,"Noto Sans CJK SC",sans-serif;background:#0f1720;color:#e6edf3}
.wrap{max-width:1000px;margin:0 auto;padding:20px 16px 48px}
h1{font-size:20px;margin:0 0 4px}
h3{font-size:15px;margin:22px 0 8px}
.sub{color:#8b98a5;font-size:12px;margin-bottom:16px}
.verdict{border-radius:10px;padding:14px 16px;margin:0 0 16px;border:1px solid #2a3a4a;background:#161f2b}
.v-ok{background:#0f2d1c;border-color:#2ea04355}
.v-warn{background:#33260d;border-color:#d2992255}
.v-bad{background:#33161a;border-color:#f8514955}
.grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(220px,1fr));gap:12px}
.card{background:#161f2b;border:1px solid #232f3d;border-radius:10px;padding:12px 14px}
.card .k{color:#8b98a5;font-size:12px}
.card .v{font-size:16px;font-weight:600;word-break:break-all}
.ok{color:#3fb950}.bad{color:#f85149}.warn{color:#d29922}
table{width:100%;border-collapse:collapse;font-size:12.5px}
th,td{text-align:left;padding:6px 8px;border-bottom:1px solid #232f3d}
th{color:#8b98a5;font-weight:500}
code,pre{font-family:ui-monospace,Consolas,monospace}
pre{background:#0b1219;border:1px solid #232f3d;border-radius:8px;padding:12px;overflow:auto;font-size:12.5px;margin:6px 0}
.tag{display:inline-block;padding:1px 7px;border-radius:99px;font-size:11px;border:1px solid #2a3a4a}
.t-wg{background:#0f2d1c;border-color:#2ea04355;color:#3fb950}
.t-tok{background:#1b2a3a;border-color:#388bfd55;color:#58a6ff}
.t-other{background:#222a33;color:#8b98a5}
.muted{color:#8b98a5}
</style></head>
<body><div class="wrap">
<h1>打洞端口自检</h1>
<div class="sub">验证「STUN 打洞得到的公网端口 → 本机中继 → 隧道端口」这条链路是否真的通</div>
<div id="verdict" class="verdict">正在读取网关状态…</div>
<div class="grid">
  <div class="card"><div class="k">打洞端点（STUN 映射）</div><div class="v" id="ep">-</div><div class="k" id="epu"></div></div>
  <div class="card"><div class="k">本机中继监听</div><div class="v" id="listen">-</div><div class="k">转发目标 <span id="target">-</span></div></div>
  <div class="card"><div class="k">隧道端口</div><div class="v" id="wg">-</div><div class="k" id="wgk"></div></div>
  <div class="card"><div class="k">STUN 保活 / 映射变化</div><div class="v" id="stun">-</div><div class="k" id="stunk"></div></div>
  <div class="card"><div class="k">UPnP 自动映射</div><div class="v" id="upnp">-</div><div class="k" id="upnpk"></div></div>
  <div class="card"><div class="k">中继统计</div><div class="v" id="relay">-</div><div class="k" id="relayk"></div></div>
  <div class="card"><div class="k">服务器时间</div><div class="v" id="now">-</div><div class="k">每 2 秒自动刷新</div></div>
</div>

<h3>① 从「另一个网络」发一个探测包</h3>
<div class="muted">必须在别的网络执行（手机热点 / 另一条宽带 / 云主机）。同一条宽带访问自己的公网 IP 需要 NAT hairpin，测不出来。</div>
<div class="card" style="margin-top:8px">
  <div class="k">本次探测 token：<b id="tok" style="color:#58a6ff"></b></div>
  <div class="k" style="margin-top:8px">Linux / macOS / UOS：</div>
  <pre id="cmdlinux"></pre>
  <div class="k">Windows PowerShell：</div>
  <pre id="cmdwin"></pre>
  <div class="muted">发完等 2~3 秒：出现绿色结论就说明「公网端口 → 中继 → 隧道端口」这条路是通的。</div>
</div>

<h3>② 最近收到的外部 UDP 包</h3>
<table><thead><tr><th>时间</th><th>来源</th><th>类型</th><th>大小</th><th>转发到隧道</th></tr></thead>
<tbody id="rows"><tr><td colspan="5" class="muted">还没有收到任何外部 UDP 包</td></tr></tbody></table>

<div class="muted" style="margin-top:20px">
说明：<br>
· <b>隧道握手</b> = 148 字节、首字节 0x01，是隧道客户端握手包；收到它说明链路上已经有真实客户端在连。<br>
· <b>探测 token</b> = 你从外部网络用上面的命令发的包；收到即证明端口映射正确。<br>
· 一直收不到：公网端口到本机的入站 UDP 被 NAT/防火墙挡了（双重 NAT、CGNAT、运营商过滤都可能导致），需要改用 IPv6 直连或公网中转。
</div>
</div>
<script>
var TOKEN='p'+Math.random().toString(36).slice(2,10);
document.getElementById('tok').textContent=TOKEN;
function fmtAge(s){if(s<60)return s+' 秒前';if(s<3600)return Math.floor(s/60)+' 分钟前';if(s<86400)return Math.floor(s/3600)+' 小时前';return Math.floor(s/86400)+' 天前';}
function render(d){
  var ep=d.endpoint||'';
  var v4=d.v4Punch||{};
  document.getElementById('ep').textContent=ep||'未发现 IPv4 打洞端点';
  document.getElementById('epu').textContent=ep
    ? ('更新于 '+(d.endpointUpdated||'-')+(d.endpointV6?' · IPv6 直连 '+d.endpointV6:''))
    : ((v4.detail?v4.detail:'尚未发现')+(d.endpointV6?' · IPv6 直连 '+d.endpointV6:''));
  document.getElementById('listen').textContent=d.listen||'-';
  document.getElementById('target').textContent=d.target||'-';
  var wgEl=document.getElementById('wg');
  wgEl.textContent=d.targetPort?('UDP '+d.targetPort):'-';
  wgEl.className='v '+(d.targetListening?'ok':'bad');
  document.getElementById('wgk').textContent=d.targetListening?'端口在监听 ✓':'端口未监听 ✗（隧道核心没起来？）';
  document.getElementById('stun').textContent=d.stunOk+' 次';
  document.getElementById('stunk').textContent='映射变化 '+d.mappingChanges+' 次';
  var u=d.upnp||{};
  var upEl=document.getElementById('upnp');
  if(u.enabled&&u.externalPort){
    upEl.textContent=u.externalPort+'/UDP → '+u.internalIp+':'+u.internalPort;
    upEl.className='v ok';
    document.getElementById('upnpk').textContent='路由器 '+(u.igd||'-')+' | WAN IP '+(u.externalIp||'-');
  }else{
    upEl.textContent=u.enabled?'未建立':'未启用';
    upEl.className='v '+(u.enabled?'warn':'');
    document.getElementById('upnpk').textContent=u.lastErr||'启动参数加 -upnp 可自动映射';
  }
  document.getElementById('relay').textContent=d.relayPackets+' 包';
  document.getElementById('relayk').textContent='活跃会话 '+d.relaySessions;
  document.getElementById('now').textContent=d.now;
  if(!ep){
    document.getElementById('cmdlinux').textContent='需要先有 IPv4 打洞端点才能做外部探测（当前只有 IPv6 直连，IPv6 不需要打洞）';
    document.getElementById('cmdwin').textContent='';
  }else{
    var host=ep,port='-';
    if(ep.lastIndexOf(':')>0){port=ep.slice(ep.lastIndexOf(':')+1);host=ep.slice(0,ep.lastIndexOf(':'));}
    document.getElementById('cmdlinux').textContent="python3 -c 'import socket;s=socket.socket(socket.AF_INET,socket.SOCK_DGRAM);s.sendto(b\"homing-probe:"+TOKEN+"\",(\""+host+"\","+port+"));print(\"sent\")'";
    document.getElementById('cmdwin').textContent='$u=New-Object System.Net.Sockets.UdpClient; $b=[Text.Encoding]::ASCII.GetBytes("homing-probe:'+TOKEN+'"); $u.Send($b,$b.Length,"'+host+'",'+port+') | Out-Null; "sent"';
  }
  var probes=d.probes||[];
  var rows='',hasTok=false,hasWg=false,recent=0,nowMs=Date.now();
  for(var i=probes.length-1;i>=0;i--){
    var p=probes[i];
    var age=Math.max(0,Math.floor((nowMs-new Date(p.time).getTime())/1000));
    if(age<300)recent++;
    if(p.kind==='token'&&p.token===TOKEN)hasTok=true;
    if(p.kind.indexOf('wg-')===0&&age<300)hasWg=true;
    var cls=p.kind.indexOf('wg-')===0?'t-wg':(p.kind==='token'?'t-tok':'t-other');
    var mark=(p.kind==='token'&&p.token===TOKEN)?' ★本页 token':'';
    rows+='<tr><td class="muted">'+fmtAge(age)+'</td><td><code>'+p.src+'</code></td>'+
          '<td><span class="tag '+cls+'">'+p.kind+mark+'</span></td><td>'+p.size+' B</td>'+
          '<td>'+(p.forwarded?'<span class="ok">✓</span>':'<span class="bad">✗</span>')+'</td></tr>';
  }
  document.getElementById('rows').innerHTML=rows||'<tr><td colspan="5" class="muted">还没有收到任何外部 UDP 包</td></tr>';
  var v=document.getElementById('verdict');
  if(hasTok){v.className='verdict v-ok';v.innerHTML='<b>✅ 端口映射正确</b>：已收到你从外部网络发来的探测包（token 匹配），并转发到了隧道端口 '+d.targetPort+'。打洞链路是通的。';}
  else if(hasWg){v.className='verdict v-ok';v.innerHTML='<b>✅ 链路在工作</b>：最近 5 分钟收到过真实的隧道握手包（来自外部网络），端口映射正常。';}
  else if(recent>0){v.className='verdict v-warn';v.innerHTML='<b>⚠ 收到了 UDP 包，但不是隧道握手、也不含本页 token</b>：可能是别的客户端或扫描。用上面的命令再发一次。';}
  else{v.className='verdict v-bad';v.innerHTML='<b>❌ 最近 5 分钟没有收到任何外部 UDP 包</b>：公网端口到本机的入站 UDP 大概率被 NAT/防火墙挡了（双重 NAT、CGNAT、运营商过滤都可能）。建议改用 IPv6 直连或公网中转。';}
}
function tick(){
  fetch('/api/punch',{cache:'no-store'}).then(function(r){return r.json();}).then(render).catch(function(e){
    var v=document.getElementById('verdict');v.className='verdict v-bad';v.textContent='读取网关状态失败：'+e;
  });
}
tick();setInterval(tick,2000);
</script>
</body></html>`
