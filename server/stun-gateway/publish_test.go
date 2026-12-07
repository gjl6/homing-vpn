package main

// 发布协调器单测：指数退避状态机、v4/v6 分槽渲染、发布时刻时间戳、原子写文件。

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestPublishBackoffSequence(t *testing.T) {
	want := []time.Duration{
		2 * time.Second,
		4 * time.Second,
		8 * time.Second,
		16 * time.Second,
		32 * time.Second,
		64 * time.Second,
		128 * time.Second,
		256 * time.Second,
		300 * time.Second, // 封顶 5min
		300 * time.Second,
	}
	var b publishBackoffState
	for i, w := range want {
		if got := b.failed(); got != w {
			t.Fatalf("第 %d 次失败退避 = %v，期望 %v", i+1, got, w)
		}
	}
	// 成功后清零，下次失败重新从 2s 开始
	b.reset()
	if got := b.failed(); got != publishMinBackoff {
		t.Fatalf("reset 后首次退避 = %v，期望 %v", got, publishMinBackoff)
	}
}

func TestPublishBackoffMaxNeverExceeded(t *testing.T) {
	var b publishBackoffState
	for i := 0; i < 100; i++ {
		if d := b.failed(); d > publishMaxBackoff || d < publishMinBackoff {
			t.Fatalf("第 %d 次退避 %v 超出 [%v,%v]", i+1, d, publishMinBackoff, publishMaxBackoff)
		}
	}
}

// resetEndpointState 清空全局端点状态，避免测试之间互相影响。
func resetEndpointState() {
	epMu.Lock()
	currentEP = nil
	lastEPV4 = nil
	lastEPV6 = nil
	verifiedEPV4 = nil
	v4Symmetric = false
	v4ServersSeen = 0
	v4MappingsSeen = 0
	lastV4AuditLog = ""
	history = nil
	epMu.Unlock()
	lastRequestedKey.Store("")
}

// TestAuditV4RoundQuorum 验证 IPv4 端点发布的可信度规则：
//   - ≥2 台服务器看到同一映射 → 确认并发布；
//   - 多台服务器映射互不相同（对称 NAT）→ 不发布，且标记 symmetric；
//   - 只配置了 1 台 v4 服务器时无法多数验证，单回包即采纳。
func TestAuditV4RoundQuorum(t *testing.T) {
	resetEndpointState()
	// 两台服务器一致：确认并发布
	e := &endpointElection{responses: map[string]string{
		"111.206.174.2:3478": "203.0.113.9:40000",
		"111.206.174.3:3478": "203.0.113.9:40000",
	}}
	e.auditV4RoundLocked(e.responses, 5)
	if got := publishedV4(); got != "203.0.113.9:40000" {
		t.Fatalf("多服务器一致时应确认 v4 端点，got %q", got)
	}
	if snapshotV4Punch().Symmetric {
		t.Fatalf("多服务器一致时不应判为对称 NAT")
	}

	// 三台服务器映射各不相同：对称 NAT，不发布新的 v4 端点
	resetEndpointState()
	e = &endpointElection{responses: map[string]string{
		"111.206.174.2:3478":   "203.0.113.9:40000",
		"111.206.174.3:3478":   "203.0.113.9:40001",
		"74.125.250.129:19302": "203.0.113.9:40002",
	}}
	e.auditV4RoundLocked(e.responses, 5)
	if got := publishedV4(); got != "" {
		t.Fatalf("对称 NAT 时不应发布 v4 端点，got %q", got)
	}
	if !snapshotV4Punch().Symmetric {
		t.Fatalf("三台服务器映射各不相同应判为对称 NAT")
	}

	// 只配置一台 v4 服务器：单回包即采纳（无法多数验证）
	resetEndpointState()
	e = &endpointElection{responses: map[string]string{
		"111.206.174.2:3478": "203.0.113.9:40000",
	}}
	e.auditV4RoundLocked(e.responses, 1)
	if got := publishedV4(); got != "203.0.113.9:40000" {
		t.Fatalf("单服务器配置应采纳单回包，got %q", got)
	}
	// 多服务器配置但只回了一台：不确认（无法判断是对称 NAT 还是丢包）
	resetEndpointState()
	e.auditV4RoundLocked(e.responses, 5)
	if got := publishedV4(); got != "" {
		t.Fatalf("多服务器配置只有单回包时不应确认，got %q", got)
	}
	resetEndpointState()
}

func TestRenderRecordFamilySlots(t *testing.T) {
	ts := time.Unix(1700000000, 0)
	d := dnsConfig{ValueTpl: "v1;v4={{v4endpoint}};v6={{v6endpoint}};ts={{ts}}"}

	// 只有 IPv4 打洞端点：v4 槽有值，v6 槽为空
	got := renderRecord(d, "203.0.113.9:40000", "", ts)
	if got != "v1;v4=203.0.113.9:40000;v6=;ts=1700000000" {
		t.Fatalf("只有 v4 时记录异常：%q", got)
	}

	// 只有 IPv6 直连端点：v4 必须留空，绝不能被 v6 顶替
	got = renderRecord(d, "", "[2409:8a55::1000]:51820", ts)
	if got != "v1;v4=;v6=[2409:8a55::1000]:51820;ts=1700000000" {
		t.Fatalf("只有 v6 时 v4 槽被污染：%q", got)
	}
	if strings.Contains(got, "v4=[2409") {
		t.Fatalf("IPv6 地址出现在 v4 槽：%q", got)
	}

	// 旧模板变量 {{endpoint}} 语义等同 v4；{{anyendpoint}} 取 v4 优先、其次 v6
	old := dnsConfig{ValueTpl: "v1;v4={{endpoint}};any={{anyendpoint}};ts={{ts}}"}
	if got := renderRecord(old, "", "1.2.3.4:5678", ts); got != "v1;v4=;any=1.2.3.4:5678;ts=1700000000" {
		t.Fatalf("anyendpoint 回退异常：%q", got)
	}
	if got := renderRecord(old, "5.6.7.8:9", "[2409::1]:51820", ts); !strings.Contains(got, "v4=5.6.7.8:9") ||
		!strings.Contains(got, "any=5.6.7.8:9") {
		t.Fatalf("anyendpoint 未优先 v4：%q", got)
	}
}

// TestRecordValueUsesPublishedEndpoints 验证 recordValue 按「已确认并仍在有效期内的
// v4/v6 端点」渲染；超过有效期（v4 回包丢失）后 v4 槽必须留空。
func TestRecordValueUsesPublishedEndpoints(t *testing.T) {
	resetEndpointState()
	ts := time.Unix(1700000000, 0)

	epMu.Lock()
	verifiedEPV4 = &Endpoint{IP: "203.0.113.9", Port: 40000, Address: "203.0.113.9:40000", Source: "stun", UpdatedAt: time.Now()}
	lastEPV6 = &Endpoint{IP: "2409:8a55::1000", Port: 58139, Address: "[2409:8a55::1000]:58139", Source: "stun", UpdatedAt: time.Now()}
	epMu.Unlock()

	got := recordValue(dnsConfig{}, ts)
	if !strings.Contains(got, "v4=203.0.113.9:40000") {
		t.Fatalf("v4 槽缺少 IPv4 打洞端点：%q", got)
	}
	if !strings.Contains(got, "v6=[2409:8a55::1000]:58139") {
		t.Fatalf("v6 槽缺少 IPv6 端点：%q", got)
	}
	if strings.Contains(got, "v4=[2409") {
		t.Fatalf("IPv6 地址出现在 v4 槽：%q", got)
	}

	// 把 v4 端点时间改成「很久以前」：模拟 IPv4 回包长期丢失/过期，v4 槽应清空
	epMu.Lock()
	verifiedEPV4.UpdatedAt = time.Now().Add(-publishedEndpointTTL - time.Minute)
	epMu.Unlock()
	got = recordValue(dnsConfig{}, ts)
	if !strings.HasPrefix(got, "v1;v4=;") {
		t.Fatalf("过期 v4 端点仍被发布：%q", got)
	}
	if !strings.Contains(got, "v6=[2409:8a55::1000]:58139") {
		t.Fatalf("v4 过期不应影响 v6 槽：%q", got)
	}
	resetEndpointState()
}

// TestAdoptEndpointClassifiesByFamily 验证采纳端点时按协议族归档，v6 绝不写进 v4。
func TestAdoptEndpointClassifiesByFamily(t *testing.T) {
	resetEndpointState()
	adoptEndpoint(Endpoint{IP: "203.0.113.9", Port: 40000, Address: "203.0.113.9:40000", Source: "stun", UpdatedAt: time.Now()})
	adoptEndpoint(Endpoint{IP: "2409:8a55::1000", Port: 58139, Address: "[2409:8a55::1000]:58139", Source: "stun", UpdatedAt: time.Now()})

	epMu.Lock()
	if lastEPV4 == nil || lastEPV4.Address != "203.0.113.9:40000" {
		epMu.Unlock()
		t.Fatalf("lastEPV4 = %+v", lastEPV4)
	}
	if lastEPV6 == nil || lastEPV6.Address != "[2409:8a55::1000]:58139" {
		epMu.Unlock()
		t.Fatalf("lastEPV6 = %+v", lastEPV6)
	}
	epMu.Unlock()
	resetEndpointState()
}

func TestRenderTplUsesPublishTimestamp(t *testing.T) {
	resetEndpointState()
	ts := time.Unix(1700000123, 0)
	d := dnsConfig{Record: "vpn.example.com", Domain: "example.com"}
	got := renderTpl("{{value}}@{{ts}}", d, "1.2.3.4:5678", "v1;v4=1.2.3.4:5678", ts)
	if got != "v1;v4=1.2.3.4:5678@1700000123" {
		t.Fatalf("renderTpl = %q", got)
	}
}

func TestWriteFileAtomic(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "endpoint.json")

	if err := writeFileAtomic(path, []byte(`{"v4":"1.2.3.4:1"}`), 0o644); err != nil {
		t.Fatalf("首次原子写失败：%v", err)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("读取失败：%v", err)
	}
	if string(data) != `{"v4":"1.2.3.4:1"}` {
		t.Fatalf("内容不符：%q", data)
	}

	// 覆盖写：rename 后旧内容应被替换
	if err := writeFileAtomic(path, []byte(`{"v4":"5.6.7.8:2"}`), 0o644); err != nil {
		t.Fatalf("覆盖写失败：%v", err)
	}
	data, _ = os.ReadFile(path)
	if string(data) != `{"v4":"5.6.7.8:2"}` {
		t.Fatalf("覆盖后内容不符：%q", data)
	}

	// 不应残留临时文件
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatalf("列目录失败：%v", err)
	}
	for _, e := range entries {
		if e.Name() != "endpoint.json" {
			t.Fatalf("残留临时文件：%s", e.Name())
		}
	}

	// 目标目录不存在时应自动创建
	nested := filepath.Join(dir, "sub", "dir", "endpoint.json")
	if err := writeFileAtomic(nested, []byte("ok"), 0o644); err != nil {
		t.Fatalf("自动建目录写失败：%v", err)
	}
	if data, err := os.ReadFile(nested); err != nil || string(data) != "ok" {
		t.Fatalf("嵌套路径写入失败：%q %v", data, err)
	}
}

// TestElectionSeparatesFamilies 验证 v4/v6 分开投票：
// 5 台 v4 服务器映射互不相同（对称 NAT，选不出端点）时，唯一的 v6 回包仍应被采纳，
// 不会因为混合投票平票而丢掉端点。
func TestElectionSeparatesFamilies(t *testing.T) {
	resetEndpointState()
	now := time.Now()
	e := &endpointElection{responses: map[string]string{}}
	e.responses = map[string]string{
		"111.206.174.2:3478":               "203.0.113.9:4000",
		"111.206.174.3:3478":               "203.0.113.9:4001",
		"106.12.251.31:3478":               "203.0.113.9:4002",
		"106.12.251.52:3478":               "203.0.113.9:4003",
		"74.125.250.129:19302":             "203.0.113.9:4004",
		"[2001:4860:4864:5:8000::1]:19302": "[2001:db8::9]:51820",
	}
	adopted := e.finishRoundLocked(now)
	var got []string
	for _, ep := range adopted {
		got = append(got, ep.Address)
	}
	if len(got) != 1 || got[0] != "[2001:db8::9]:51820" {
		t.Fatalf("v4 平票时不应采纳 v4，但 v6 单回包应被采纳，实际 %v", got)
	}
	if v := publishedV4(); v != "" {
		t.Fatalf("对称 NAT 不应发布 v4 端点，实际 %q", v)
	}
	resetEndpointState()
}

// TestElectionAdoptsConeNatV4 验证锥形 NAT（多台服务器映射一致）时 v4 端点被确认并发布。
func TestElectionAdoptsConeNatV4(t *testing.T) {
	resetEndpointState()
	now := time.Now()
	e := &endpointElection{responses: map[string]string{}}
	e.responses = map[string]string{
		"111.206.174.2:3478": "203.0.113.9:4000",
		"111.206.174.3:3478": "203.0.113.9:4000",
		"106.12.251.31:3478": "203.0.113.9:4000",
	}
	adopted := e.finishRoundLocked(now)
	if len(adopted) != 1 || adopted[0].Address != "203.0.113.9:4000" {
		t.Fatalf("锥形 NAT 应采纳 v4 端点，实际 %+v", adopted)
	}
	if v := publishedV4(); v != "203.0.113.9:4000" {
		t.Fatalf("锥形 NAT 应发布 v4 端点，实际 %q", v)
	}
	if snapshotV4Punch().Symmetric {
		t.Fatalf("锥形 NAT 不应判为对称 NAT")
	}
	resetEndpointState()
}
