package main

import (
	"encoding/json"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestCanonicalAddr(t *testing.T) {
	cases := []struct {
		in       string
		wantCIDR string
		wantFam  int
		wantOK   bool
	}{
		{"10.8.0.1/24", "10.8.0.1/24", 4, true},
		{" 10.8.0.1/24 ", "10.8.0.1/24", 4, true},
		{"fdcc:ad94:bacf:61a4::cafe:1/112", "fdcc:ad94:bacf:61a4::cafe:1/112", 6, true},
		{"FDCC::1/128", "fdcc::1/128", 6, true},
		{"", "", 0, false},
		{"10.8.0.1", "", 0, false},
		{"not-an-ip/24", "", 0, false},
	}
	for _, c := range cases {
		cidr, fam, ok := canonicalAddr(c.in)
		if ok != c.wantOK || cidr != c.wantCIDR || fam != c.wantFam {
			t.Fatalf("canonicalAddr(%q) = (%q,%d,%v), want (%q,%d,%v)",
				c.in, cidr, fam, ok, c.wantCIDR, c.wantFam, c.wantOK)
		}
	}
}

const addrShowSample = `3: homing0: <POINTOPOINT,NOARP,UP,LOWER_UP> mtu 1420 qdisc noqueue state UNKNOWN group default qlen 1000
    link/none
    inet 10.8.0.1/24 scope global homing0
       valid_lft forever preferred_lft forever
    inet 10.9.0.1/24 scope global secondary homing0
    inet6 fdcc:ad94:bacf:61a4::cafe:1/112 scope global
       valid_lft forever preferred_lft forever
    inet6 fe80::1234:5678:9abc:def0/64 scope link
       valid_lft forever preferred_lft forever
`

func TestParseAddrShow(t *testing.T) {
	entries := parseAddrShow(addrShowSample)
	var got []string
	for _, e := range entries {
		got = append(got, e.CIDR)
	}
	want := []string{"10.8.0.1/24", "10.9.0.1/24", "fdcc:ad94:bacf:61a4::cafe:1/112"}
	if !sameStringSlice(got, want) {
		t.Fatalf("parseAddrShow = %v, want %v", got, want)
	}
	// link-local 与 scope link 地址不应被当成漂移。
	for _, e := range entries {
		if strings.Contains(e.CIDR, "fe80") {
			t.Fatalf("不应解析出 link-local 地址: %v", entries)
		}
	}
}

func TestDiffAddrSets(t *testing.T) {
	actual := []string{"10.8.0.1/24", "10.9.0.1/24"}
	desired := []string{"10.8.0.1/24", "10.8.0.2/24"}
	add, remove := diffAddrSets(actual, desired)
	if !sameStringSlice(add, []string{"10.8.0.2/24"}) {
		t.Fatalf("toAdd = %v", add)
	}
	if !sameStringSlice(remove, []string{"10.9.0.1/24"}) {
		t.Fatalf("toRemove = %v", remove)
	}

	add, remove = diffAddrSets(actual, actual)
	if len(add) != 0 || len(remove) != 0 {
		t.Fatalf("相同集合不应有差集: add=%v remove=%v", add, remove)
	}
}

func TestDesiredAddrs(t *testing.T) {
	snap := coreSnapshot{
		AddressV4: "10.8.0.1/24",
		AddressV6: "fdcc:ad94:bacf:61a4::cafe:1/112",
	}
	entries, problems := desiredAddrs(snap, true)
	if len(problems) != 0 || len(entries) != 2 {
		t.Fatalf("desiredAddrs = %v, problems=%v", entries, problems)
	}
	if entries[0].CIDR != "10.8.0.1/24" || entries[0].Family != 4 ||
		entries[1].CIDR != "fdcc:ad94:bacf:61a4::cafe:1/112" || entries[1].Family != 6 {
		t.Fatalf("desiredAddrs 内容 = %v", entries)
	}

	// 宿主机未启用 IPv6 时只期望 IPv4，避免 IPv4-only 部署被误判 failed。
	entries, problems = desiredAddrs(snap, false)
	if len(problems) != 0 || len(entries) != 1 || entries[0].Family != 4 {
		t.Fatalf("IPv4-only 期望地址 = %v, problems=%v", entries, problems)
	}

	// 地址没有前缀属于配置错误，应记录问题而不是当成“期望空集合”去删地址。
	entries, problems = desiredAddrs(coreSnapshot{AddressV4: "10.8.0.1"}, true)
	if len(entries) != 0 || len(problems) != 1 {
		t.Fatalf("非法 AddressV4 应产生问题: entries=%v problems=%v", entries, problems)
	}
}

func TestParseLinkInfo(t *testing.T) {
	upLine := `5: homing0: <POINTOPOINT,NOARP,UP,LOWER_UP> mtu 1420 qdisc noqueue state UNKNOWN group default qlen 1000`
	if up, mtu := parseLinkInfo(upLine); !up || mtu != 1420 {
		t.Fatalf("parseLinkInfo = (%v,%d), want (true,1420)", up, mtu)
	}
	downLine := `5: homing0: <POINTOPOINT,NOARP> mtu 1500 qdisc noop state DOWN group default qlen 1000`
	if up, mtu := parseLinkInfo(downLine); up || mtu != 1500 {
		t.Fatalf("parseLinkInfo = (%v,%d), want (false,1500)", up, mtu)
	}
	if up, mtu := parseLinkInfo(""); up || mtu != 0 {
		t.Fatalf("空输出应为 (false,0)，got (%v,%d)", up, mtu)
	}
}

func TestExpectedNATRules(t *testing.T) {
	rules := expectedNATRules("homing0", "eth0", 51820, "10.8.0.0/24", "fdcc:ad94:bacf:61a4::/112", true)
	if len(rules) != 7 {
		t.Fatalf("启用 IPv6 时应有 7 条规则，got %d", len(rules))
	}
	find := func(comment string) *natRule {
		for i := range rules {
			if strings.Contains(strings.Join(rules[i].Spec, " "), comment) {
				return &rules[i]
			}
		}
		return nil
	}
	nat := find("homing-core-nat")
	if nat == nil {
		t.Fatalf("缺少 homing-core-nat 规则")
	}
	spec := strings.Join(nat.Spec, " ")
	for _, want := range []string{"-s 10.8.0.0/24", "-o eth0", "-j MASQUERADE"} {
		if !strings.Contains(spec, want) {
			t.Fatalf("NAT 规则 %q 缺少 %q", spec, want)
		}
	}
	input := find("homing-core-in")
	if input == nil || !strings.Contains(strings.Join(input.Spec, " "), "--dport 51820") {
		t.Fatalf("INPUT 规则端口不正确: %+v", input)
	}
	if find("homing-core-nat6") == nil || find("homing-core-fwd6") == nil {
		t.Fatalf("缺少 IPv6 规则")
	}

	rules = expectedNATRules("homing0", "eth0", 51820, "10.8.0.0/24", "", false)
	if len(rules) != 4 {
		t.Fatalf("关闭 IPv6 时应有 4 条规则，got %d", len(rules))
	}
	for _, r := range rules {
		if r.Bin == "ip6tables" {
			t.Fatalf("关闭 IPv6 时不应包含 ip6tables 规则")
		}
	}
}

func TestNATRuleArgs(t *testing.T) {
	r := natRule{Bin: "iptables", Table: "nat", Chain: "POSTROUTING", Spec: []string{"-s", "10.8.0.0/24", "-j", "MASQUERADE"}}
	check := strings.Join(r.checkArgs(), " ")
	if check != "-w 5 -t nat -C POSTROUTING -s 10.8.0.0/24 -j MASQUERADE" {
		t.Fatalf("checkArgs = %q", check)
	}
	add := strings.Join(r.addArgs(), " ")
	if add != "-w 5 -t nat -A POSTROUTING -s 10.8.0.0/24 -j MASQUERADE" {
		t.Fatalf("addArgs = %q", add)
	}
	if !strings.Contains(r.key(), "iptables nat POSTROUTING") {
		t.Fatalf("规则 key 异常: %q", r.key())
	}
}

// resetReadyzState 为 readyz 单测准备一份“全部正常”的缓存状态，返回恢复函数。
func resetReadyzState(t *testing.T) func() {
	t.Helper()
	oldProbePort := *probePort
	*probePort = 51824
	now := time.Now()
	recState.mu.Lock()
	recState.lastAt = now
	recState.errorCount = 0
	recState.iface = checkState{OK: true}
	recState.wg = checkState{OK: true}
	recState.addrs = checkState{OK: true}
	recState.nat = checkState{OK: true}
	recState.forwarding = checkState{OK: true}
	recState.mu.Unlock()
	probeEcho.setBound("10.8.0.1:51824")
	return func() {
		*probePort = oldProbePort
		probeEcho.setUnbound("", "")
		recState.mu.Lock()
		recState.lastAt = time.Time{}
		recState.errorCount = 0
		recState.iface = checkState{}
		recState.wg = checkState{}
		recState.addrs = checkState{}
		recState.nat = checkState{}
		recState.forwarding = checkState{}
		recState.mu.Unlock()
	}
}

func TestReadyzContract(t *testing.T) {
	restore := resetReadyzState(t)
	defer restore()

	rr := httptest.NewRecorder()
	handleReadyz(rr, httptest.NewRequest("GET", "/readyz", nil))
	if rr.Code != 200 {
		t.Fatalf("全部正常时 HTTP = %d，want 200；body=%s", rr.Code, rr.Body.String())
	}
	var body map[string]interface{}
	if err := json.Unmarshal(rr.Body.Bytes(), &body); err != nil {
		t.Fatalf("readyz 不是合法 JSON: %v", err)
	}
	if body["component"] != "core" || body["version"] != "1.3.0" {
		t.Fatalf("component/version 字段错误: %v", body)
	}
	if body["status"] != "ok" {
		t.Fatalf("status = %v，want ok", body["status"])
	}
	if int(body["probePort"].(float64)) != 51824 {
		t.Fatalf("probePort = %v", body["probePort"])
	}
	if body["lastReconcile"] == "" {
		t.Fatalf("lastReconcile 不应为空")
	}
	if _, ok := body["reconcileErrors"]; !ok {
		t.Fatalf("缺少 reconcileErrors 字段")
	}
	checks := body["checks"].(map[string]interface{})
	for _, name := range []string{"iface", "wg", "addrs", "nat", "forwarding", "probe"} {
		item, ok := checks[name].(map[string]interface{})
		if !ok {
			t.Fatalf("checks.%s 缺失或格式错误: %v", name, checks[name])
		}
		if item["ok"] != true {
			t.Fatalf("checks.%s.ok = %v，want true", name, item["ok"])
		}
	}
	// 契约要求 iface 始终带 detail 字段（空字符串表示正常）。
	if _, ok := checks["iface"].(map[string]interface{})["detail"]; !ok {
		t.Fatalf("checks.iface 缺少 detail 字段")
	}

	// 任一 critical 失败 → 503 + status=failed + detail 透出。
	recState.setNAT(false, "缺少 NAT 规则")
	rr2 := httptest.NewRecorder()
	handleReadyz(rr2, httptest.NewRequest("GET", "/readyz", nil))
	if rr2.Code != 503 {
		t.Fatalf("NAT 异常时 HTTP = %d，want 503", rr2.Code)
	}
	var body2 map[string]interface{}
	if err := json.Unmarshal(rr2.Body.Bytes(), &body2); err != nil {
		t.Fatalf("readyz 不是合法 JSON: %v", err)
	}
	if body2["status"] != "failed" {
		t.Fatalf("status = %v，want failed", body2["status"])
	}
	natCheck := body2["checks"].(map[string]interface{})["nat"].(map[string]interface{})
	if natCheck["detail"] != "缺少 NAT 规则" {
		t.Fatalf("nat.detail = %v", natCheck["detail"])
	}
	recState.setNAT(true, "")
}

func TestStatusContract(t *testing.T) {
	restore := resetReadyzState(t)
	defer restore()

	rr := httptest.NewRecorder()
	handleStatus(rr, httptest.NewRequest("GET", "/api/status", nil))
	if rr.Code != 200 {
		t.Fatalf("HTTP = %d，want 200", rr.Code)
	}
	var body map[string]interface{}
	if err := json.Unmarshal(rr.Body.Bytes(), &body); err != nil {
		t.Fatalf("/api/status 不是合法 JSON: %v", err)
	}
	// 原有字段必须保留，1.3.0 新增字段也必须存在（只加字段）。
	for _, key := range []string{
		"iface", "listenPort", "clients", "peersWithStats", "uptimeSeconds",
		"version", "ready", "status", "lastReconcile", "reconcileErrors",
		"statsUpdatedAt", "statsError",
	} {
		if _, ok := body[key]; !ok {
			t.Fatalf("/api/status 缺少字段 %q: %s", key, rr.Body.String())
		}
	}
	probe, ok := body["probe"].(map[string]interface{})
	if !ok {
		t.Fatalf("probe 字段格式错误: %v", body["probe"])
	}
	for _, key := range []string{"port", "bound", "addr", "packets", "lastReply", "rebuilds"} {
		if _, ok := probe[key]; !ok {
			t.Fatalf("probe 缺少字段 %q", key)
		}
	}
	if body["version"] != "1.3.0" {
		t.Fatalf("version = %v", body["version"])
	}
}

func TestProbeCheck(t *testing.T) {
	oldProbePort := *probePort
	defer func() { *probePort = oldProbePort }()

	*probePort = 0
	if ok, detail := probeCheck(); !ok || detail != "" {
		t.Fatalf("关闭探针时应视为 ok: ok=%v detail=%q", ok, detail)
	}
	*probePort = 51824
	probeEcho.setUnbound("", "")
	if ok, detail := probeCheck(); ok || detail == "" {
		t.Fatalf("未绑定时应 not ok 且带 detail: ok=%v detail=%q", ok, detail)
	}
	probeEcho.setBound("10.8.0.1:51824")
	if ok, _ := probeCheck(); !ok {
		t.Fatalf("已绑定时应 ok")
	}
	probeEcho.setUnbound("", "")
}
