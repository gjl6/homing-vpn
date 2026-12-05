// Package profile 定义归途 Windows 客户端的连接配置（profile）。
//
// 配置来源有两种（与 Android / UOS 客户端保持一致）：
//   - 管理台下载的归途 JSON（"format": "homing-profile/1"）；
//   - 标准 WireGuard .conf（支持服务端附带的 "# homing:key=value" 元数据行）。
//
// 该包只做纯数据解析与规范化，不做任何网络 / 系统调用，便于单元测试。
package profile

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net"
	"strconv"
	"strings"
)

// Format 是归途原生配置的格式标识。
const Format = "homing-profile/1"

// DefaultSelfAPI 是隧道内自助接口的默认地址（服务端管理台）。
const DefaultSelfAPI = "http://10.8.0.1:51822"

// Peer 一个对端（网关服务端）。
type Peer struct {
	PublicKey           string   `json:"publicKey"`
	PresharedKey        string   `json:"presharedKey,omitempty"`
	AllowedIPs          []string `json:"allowedIps"`
	Endpoint            string   `json:"endpoint,omitempty"`
	PersistentKeepalive int      `json:"persistentKeepalive,omitempty"`
}

// Discovery 端点自动发现配置（DNS TXT 公告板）。
type Discovery struct {
	Enabled    bool   `json:"enabled"`
	Record     string `json:"record,omitempty"`    // 公告板 TXT 记录名，例如 vpn.example.com
	AutoFollow bool   `json:"autoFollow"`          // 发现到新端点后自动热切换
	Preferred  string `json:"preferred,omitempty"` // auto | v4 | v6 | v4,v6 | v6,v4 | v4-only | v6-only
	DNS        string `json:"dns,omitempty"`       // 可选：指定查询 TXT 用的 DNS（host 或 host:port）
	Interval   int    `json:"interval,omitempty"`  // 故障重查基准间隔秒，默认 30
}

// Probe 隧道内 UDP 探针参数（默认值与 Android 2.3.6 一致）。
type Probe struct {
	Enabled          bool   `json:"enabled"`
	Interval         int    `json:"interval,omitempty"`         // 活跃档间隔（秒）
	IdleInterval     int    `json:"idleInterval,omitempty"`     // 空闲档间隔（秒）
	IdleAfter        int    `json:"idleAfter,omitempty"`        // 多久没流量算空闲（秒）
	Failures         int    `json:"failures,omitempty"`         // 进入疑似故障的失败阈值（默认 1）
	TimeoutMs        int    `json:"timeoutMs,omitempty"`        // 单次回包超时
	RecoveryInterval int    `json:"recoveryInterval,omitempty"` // 疑似故障快探间隔（秒）
	SoftGrace        int    `json:"softGrace,omitempty"`        // 公告板没变时「只探不重建」宽限（秒）
	Host             string `json:"host,omitempty"`             // 回显地址，默认 10.8.0.1
	Port             int    `json:"port,omitempty"`             // 回显端口，默认 51824
}

// DefaultProbe 返回默认探针参数（与 Android 2.3.6 / UOS 2.1.1 相同）。
func DefaultProbe() Probe {
	return Probe{
		Enabled:          true,
		Interval:         10,
		IdleInterval:     30,
		IdleAfter:        5,
		Failures:         1,
		TimeoutMs:        1500,
		RecoveryInterval: 5,
		SoftGrace:        30,
		Host:             "10.8.0.1",
		Port:             51824,
	}
}

// NormalizeProbe 补齐/限制探针参数范围。
func NormalizeProbe(p *Probe) {
	if p.Host == "" {
		p.Host = "10.8.0.1"
	}
	if p.Port <= 0 || p.Port > 65535 {
		p.Port = 51824
	}
	if p.Interval < 3 || p.Interval > 120 {
		p.Interval = 10
	}
	if p.IdleInterval < 3 || p.IdleInterval > 300 {
		p.IdleInterval = max(30, p.Interval*2)
	}
	if p.IdleAfter < 2 || p.IdleAfter > 60 {
		p.IdleAfter = 5
	}
	if p.Failures < 1 || p.Failures > 10 {
		p.Failures = 1
	}
	if p.TimeoutMs < 300 || p.TimeoutMs > 5000 {
		p.TimeoutMs = 1500
	}
	if p.RecoveryInterval < 2 || p.RecoveryInterval > 30 {
		p.RecoveryInterval = 5
	}
	if p.SoftGrace < 10 || p.SoftGrace > 120 {
		p.SoftGrace = 30
	}
}

func max(a, b int) int {
	if a > b {
		return a
	}
	return b
}

// Profile 一份客户端连接配置。
type Profile struct {
	Format     string    `json:"format,omitempty"`
	Name       string    `json:"name"`
	PrivateKey string    `json:"privateKey"`
	Addresses  []string  `json:"addresses"` // 10.8.0.2/32, fdcc:...::2/128
	MTU        int       `json:"mtu"`
	DNS        []string  `json:"dns"`
	Peers      []Peer    `json:"peers"`
	Discovery  Discovery `json:"discovery"`
	Probe      Probe     `json:"probe"`
	// Endpoints 是备用端点列表：守护进程在「一直握手不上」时会依次尝试，
	// 这样同一份配置在「家里内网 / 外网」都能连上（内网走中继、外网走打洞）。
	Endpoints []string `json:"endpoints,omitempty"`
	// SelfAPI 是隧道内代理自助接口地址（服务端管理台），例如 http://10.8.0.1:51822。
	SelfAPI string `json:"selfApi,omitempty"`
	// Userspace 在 Linux 上表示强制用户态实现；Windows 无内核实现，恒为 true（保留字段兼容）。
	Userspace bool `json:"userspace,omitempty"`
}

// CandidateEndpoints 返回按优先级尝试的端点列表（去重，peer 主 Endpoint 在最前）。
func (p *Profile) CandidateEndpoints() []string {
	seen := make(map[string]bool, 4)
	out := make([]string, 0, 4)
	add := func(s string) {
		s = strings.TrimSpace(s)
		if s == "" || seen[s] {
			return
		}
		seen[s] = true
		out = append(out, s)
	}
	for _, peer := range p.Peers {
		add(peer.Endpoint)
	}
	for _, e := range p.Endpoints {
		add(e)
	}
	return out
}

// EffectiveSelfAPI 返回去掉末尾斜杠的自助接口地址（为空时用默认值）。
func (p *Profile) EffectiveSelfAPI() string {
	s := strings.TrimSpace(p.SelfAPI)
	if s == "" {
		s = DefaultSelfAPI
	}
	if !strings.Contains(s, "://") {
		s = "http://" + s
	}
	return strings.TrimRight(s, "/")
}

// Summary 返回一行配置摘要（界面/日志用）。
func (p *Profile) Summary() string {
	if p == nil {
		return ""
	}
	peer := "-"
	if len(p.Peers) > 0 && p.Peers[0].Endpoint != "" {
		peer = p.Peers[0].Endpoint
	}
	disc := ""
	if p.Discovery.Enabled && p.Discovery.Record != "" {
		disc = " 公告板=" + p.Discovery.Record
	}
	return fmt.Sprintf("配置「%s」 地址=%s 端点=%s%s", p.Name,
		strings.Join(p.Addresses, ","), peer, disc)
}

// HasAddressFamily 判断配置里是否有指定协议族的隧道地址。
func (p *Profile) HasAddressFamily(v6 bool) bool {
	for _, a := range p.Addresses {
		if isIPv6CIDR(a) == v6 {
			return true
		}
	}
	return false
}

func isIPv6CIDR(s string) bool {
	return strings.Contains(s, ":")
}

// Normalize 补齐默认值并做基本校验。
func (p *Profile) Normalize() error {
	if p.Format != "" && p.Format != Format {
		return fmt.Errorf("不认识的配置格式 %q（期望 %q）", p.Format, Format)
	}
	if p.MTU <= 0 {
		p.MTU = 1420
	}
	if p.MTU < 576 || p.MTU > 1500 {
		p.MTU = 1420
	}
	if strings.TrimSpace(p.PrivateKey) == "" {
		return fmt.Errorf("配置缺少 privateKey（或 .conf 中的 PrivateKey）")
	}
	if err := validateKey(p.PrivateKey, "privateKey"); err != nil {
		return err
	}
	if len(p.Peers) == 0 {
		return fmt.Errorf("配置缺少 peers（或 .conf 中的 [Peer]）")
	}
	for i := range p.Peers {
		if strings.TrimSpace(p.Peers[i].PublicKey) == "" {
			return fmt.Errorf("配置缺少 peers[%d].publicKey", i)
		}
		if err := validateKey(p.Peers[i].PublicKey, fmt.Sprintf("peers[%d].publicKey", i)); err != nil {
			return err
		}
		if p.Peers[i].PresharedKey != "" {
			if err := validateKey(p.Peers[i].PresharedKey, fmt.Sprintf("peers[%d].presharedKey", i)); err != nil {
				return err
			}
		}
		if len(p.Peers[i].AllowedIPs) == 0 {
			p.Peers[i].AllowedIPs = []string{"0.0.0.0/0", "::/0"}
		}
		for _, cidr := range p.Peers[i].AllowedIPs {
			if _, _, err := net.ParseCIDR(cidr); err != nil {
				return fmt.Errorf("peers[%d].allowedIps 里的 %q 不是合法网段: %w", i, cidr, err)
			}
		}
		p.Peers[i].Endpoint = strings.TrimSpace(p.Peers[i].Endpoint)
	}
	for _, a := range p.Addresses {
		if !strings.Contains(a, "/") {
			// 容错：没写前缀长度的地址按单主机掩码处理
			continue
		}
		if _, _, err := net.ParseCIDR(a); err != nil {
			return fmt.Errorf("addresses 里的 %q 不是合法地址: %w", a, err)
		}
	}
	if p.Discovery.Interval <= 0 {
		p.Discovery.Interval = 30
	}
	if p.Discovery.Interval < 5 {
		p.Discovery.Interval = 5
	}
	if p.Discovery.Interval > 3600 {
		p.Discovery.Interval = 3600
	}
	pref := strings.ToLower(strings.TrimSpace(p.Discovery.Preferred))
	switch pref {
	case "auto", "v4", "v6", "v4,v6", "v6,v4", "v4-only", "v6-only":
		p.Discovery.Preferred = pref
	default:
		p.Discovery.Preferred = "auto"
	}
	// 有的时候服务端只下发 discovery.record，没显式 enabled：有记录名就认为启用。
	if strings.TrimSpace(p.Discovery.Record) != "" {
		p.Discovery.Record = strings.TrimSpace(p.Discovery.Record)
		if !p.Discovery.Enabled {
			// 与 Android 一致：record 存在即视为启用（autoFollow 保持默认 true）
			p.Discovery.Enabled = true
			p.Discovery.AutoFollow = true
		}
	} else {
		p.Discovery.Enabled = false
	}
	if p.Probe.Interval == 0 && p.Probe.IdleInterval == 0 && p.Probe.Port == 0 && p.Probe.Host == "" {
		p.Probe = DefaultProbe()
	}
	NormalizeProbe(&p.Probe)
	if strings.TrimSpace(p.Name) == "" {
		if len(p.Addresses) > 0 {
			p.Name = "配置 " + strings.SplitN(p.Addresses[0], "/", 2)[0]
		} else {
			p.Name = "默认配置"
		}
	}
	p.Name = strings.TrimSpace(p.Name)
	for i := range p.Endpoints {
		p.Endpoints[i] = strings.TrimSpace(p.Endpoints[i])
	}
	return nil
}

// validateKey 校验 WireGuard 密钥是否为 32 字节的 base64。
func validateKey(key, field string) error {
	raw, err := base64.StdEncoding.DecodeString(strings.TrimSpace(key))
	if err != nil || len(raw) != 32 {
		return fmt.Errorf("%s 不是合法的 WireGuard 密钥（应为 32 字节 base64）", field)
	}
	return nil
}

// IsJSON 判断文本是不是归途 JSON 配置。
func IsJSON(text string) bool {
	return strings.HasPrefix(strings.TrimSpace(text), "{")
}

// IsConf 判断文本是不是 WireGuard .conf。
func IsConf(text string) bool {
	lower := strings.ToLower(text)
	return strings.Contains(lower, "[interface]") && strings.Contains(lower, "[peer]")
}

// Parse 自动识别 JSON / .conf 并解析。
func Parse(data []byte) (*Profile, error) {
	trimmed := strings.TrimSpace(string(data))
	if trimmed == "" {
		return nil, fmt.Errorf("配置为空")
	}
	if IsJSON(trimmed) {
		return ParseJSON([]byte(trimmed))
	}
	if IsConf(trimmed) {
		return ParseConf(trimmed)
	}
	return nil, fmt.Errorf("无法识别的配置格式（既不是归途 JSON，也不是 WireGuard .conf）")
}

// ParseJSON 解析归途 profile JSON。
func ParseJSON(data []byte) (*Profile, error) {
	trimmed := strings.TrimSpace(string(data))
	if !strings.HasPrefix(trimmed, "{") {
		return nil, fmt.Errorf("配置不是 JSON 对象")
	}
	p := Profile{Probe: DefaultProbe(), Format: Format}
	if err := json.Unmarshal([]byte(trimmed), &p); err != nil {
		return nil, fmt.Errorf("配置 JSON 解析失败: %w", err)
	}
	if err := p.Normalize(); err != nil {
		return nil, err
	}
	return &p, nil
}

// ParseConf 把标准 .conf 解析成 profile。
// 支持 Interface 段的 PrivateKey / Address / DNS / MTU / ListenPort，
// Peer 段的 PublicKey / PresharedKey / AllowedIPs / Endpoint / PersistentKeepalive，
// 以及服务端附加的 "# homing:key=value" 元数据行（公告板 / 候选端点 / 探针）。
func ParseConf(text string) (*Profile, error) {
	if !IsConf(text) {
		return nil, fmt.Errorf(".conf 缺少 [Interface] 或 [Peer] 段")
	}
	p := &Profile{Name: "导入的配置", Probe: DefaultProbe(), Format: Format}
	section := ""
	peer := -1
	for _, rawLine := range strings.Split(text, "\n") {
		line := strings.TrimSpace(strings.TrimSuffix(rawLine, "\r"))
		if line == "" {
			continue
		}
		if strings.HasPrefix(line, "#") {
			parseMetaLine(p, line)
			continue
		}
		if strings.HasPrefix(line, "[") {
			switch strings.ToLower(strings.Trim(line, "[] ")) {
			case "interface":
				section = "interface"
			case "peer":
				section = "peer"
				p.Peers = append(p.Peers, Peer{})
				peer = len(p.Peers) - 1
			default:
				section = ""
			}
			continue
		}
		k, v, ok := strings.Cut(line, "=")
		if !ok {
			continue
		}
		key := strings.ToLower(strings.TrimSpace(k))
		val := strings.TrimSpace(v)
		switch section {
		case "interface":
			switch key {
			case "privatekey":
				p.PrivateKey = val
			case "address":
				p.Addresses = append(p.Addresses, splitList(val)...)
			case "dns":
				p.DNS = append(p.DNS, splitList(val)...)
			case "mtu":
				if n, err := strconv.Atoi(val); err == nil {
					p.MTU = n
				}
			}
		case "peer":
			if peer < 0 {
				continue
			}
			switch key {
			case "publickey":
				p.Peers[peer].PublicKey = val
			case "presharedkey":
				p.Peers[peer].PresharedKey = val
			case "allowedips":
				p.Peers[peer].AllowedIPs = append(p.Peers[peer].AllowedIPs, splitList(val)...)
			case "endpoint":
				p.Peers[peer].Endpoint = val
			case "persistentkeepalive":
				if n, err := strconv.Atoi(val); err == nil {
					p.Peers[peer].PersistentKeepalive = n
				}
			}
		}
	}
	if err := p.Normalize(); err != nil {
		return nil, err
	}
	return p, nil
}

func splitList(v string) []string {
	parts := strings.Split(v, ",")
	out := make([]string, 0, len(parts))
	for _, part := range parts {
		if s := strings.TrimSpace(part); s != "" {
			out = append(out, s)
		}
	}
	return out
}

// parseMetaLine 解析服务端下发的 "# homing:key=value" 元数据行。例如：
//
//	# homing:discovery.record=vpn.example.com
//	# homing:endpoints=203.0.113.10:9612,192.168.1.10:51830
//	# homing:probe.interval=10
func parseMetaLine(p *Profile, line string) {
	meta := strings.TrimSpace(strings.TrimPrefix(line, "#"))
	if !strings.HasPrefix(meta, "homing:") {
		return
	}
	key, value, ok := strings.Cut(strings.TrimPrefix(meta, "homing:"), "=")
	if !ok {
		return
	}
	key = strings.TrimSpace(key)
	value = strings.TrimSpace(value)
	setInt := func(dst *int) {
		if n, err := strconv.Atoi(value); err == nil {
			*dst = n
		}
	}
	setBool := func(dst *bool) {
		*dst = value == "true" || value == "1"
	}
	switch key {
	case "discovery.record":
		if value != "" {
			p.Discovery.Record = value
			p.Discovery.Enabled = true
			p.Discovery.AutoFollow = true
		}
	case "discovery.enabled":
		setBool(&p.Discovery.Enabled)
	case "discovery.autofollow", "discovery.autoFollow":
		setBool(&p.Discovery.AutoFollow)
	case "discovery.preferred":
		p.Discovery.Preferred = value
	case "discovery.interval":
		setInt(&p.Discovery.Interval)
	case "discovery.dns":
		p.Discovery.DNS = value
	case "selfapi":
		p.SelfAPI = value
	case "endpoints":
		for _, e := range strings.Split(value, ",") {
			if s := strings.TrimSpace(e); s != "" {
				p.Endpoints = append(p.Endpoints, s)
			}
		}
	case "userspace":
		setBool(&p.Userspace)
	case "probe.enabled":
		setBool(&p.Probe.Enabled)
	case "probe.interval":
		setInt(&p.Probe.Interval)
	case "probe.idleinterval":
		setInt(&p.Probe.IdleInterval)
	case "probe.idleafter":
		setInt(&p.Probe.IdleAfter)
	case "probe.failures":
		setInt(&p.Probe.Failures)
	case "probe.timeoutms":
		setInt(&p.Probe.TimeoutMs)
	case "probe.recoveryinterval":
		setInt(&p.Probe.RecoveryInterval)
	case "probe.softgrace":
		setInt(&p.Probe.SoftGrace)
	case "probe.host":
		if value != "" {
			p.Probe.Host = value
		}
	case "probe.port":
		setInt(&p.Probe.Port)
	}
}
