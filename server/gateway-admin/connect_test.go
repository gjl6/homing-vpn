package main

// 端点候选排序单测：公网端点按优先级排序，局域网端点只作兜底；
// 「仅 v4 / 仅 v6」时不能把另一协议端点混进候选（1.3.2 修复 v6 冒充 v4 / 局域网被当成默认端点）。

import (
	"reflect"
	"testing"
	"time"
)

func TestOrderEndpointsFamilies(t *testing.T) {
	eps := []string{"203.0.113.10:51820", "[2001:db8::1]:51820"}

	if got := orderEndpoints(eps, "auto"); !reflect.DeepEqual(got, eps) {
		t.Fatalf("auto 排序 = %v", got)
	}
	if got := orderEndpoints(eps, "v6,v4"); !reflect.DeepEqual(got, []string{"[2001:db8::1]:51820", "203.0.113.10:51820"}) {
		t.Fatalf("v6,v4 排序 = %v", got)
	}
	if got := orderEndpoints(eps, "v4-only"); !reflect.DeepEqual(got, []string{"203.0.113.10:51820"}) {
		t.Fatalf("v4-only 过滤 = %v", got)
	}
	if got := orderEndpoints(eps, "v6-only"); !reflect.DeepEqual(got, []string{"[2001:db8::1]:51820"}) {
		t.Fatalf("v6-only 过滤 = %v", got)
	}
	// 只有 v6 端点时选 v4-only：不能退回 v6（否则 v6 会冒充 v4 写进配置）。
	if got := orderEndpoints([]string{"[2001:db8::1]:51820"}, "v4-only"); len(got) != 0 {
		t.Fatalf("v4-only 在只有 v6 端点时应为空，实际 %v", got)
	}
}

func TestLANEndpointsForPriority(t *testing.T) {
	lan := []string{"192.168.9.10:58139", "192.168.9.10:51820"}
	if got := lanEndpointsForPriority(lan, "auto"); !reflect.DeepEqual(got, lan) {
		t.Fatalf("auto 应保留局域网兜底：%v", got)
	}
	if got := lanEndpointsForPriority(lan, "v6-only"); len(got) != 0 {
		t.Fatalf("v6-only 应过滤掉 IPv4 局域网地址：%v", got)
	}
	if got := lanEndpointsForPriority(lan, "v4-only"); len(got) != 2 {
		t.Fatalf("v4-only 应保留局域网 v4 兜底：%v", got)
	}
}

// TestStunPunchedEndpointsFamilyClassification 验证新 STUN 状态按协议族取端点，
// 旧状态回退时也不让 IPv6 地址进入 v4 结果。
func TestStunPunchedEndpointsFamilyClassification(t *testing.T) {
	now := time.Now()
	fresh := now.Add(-10 * time.Second).Format(time.RFC3339)

	st := map[string]interface{}{
		"lastStunOk": fresh,
		"endpointV4": "203.0.113.10:7387",
		"endpointV6": "[2001:db8::1]:51820",
		"current":    map[string]interface{}{"address": "[2001:db8::1]:58139"},
		"v6Endpoint": "[2001:db8::1]:51820",
	}
	got := stunPunchedEndpoints(st, now)
	want := []string{"203.0.113.10:7387", "[2001:db8::1]:51820"}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("新状态取端点 = %v，期望 %v", got, want)
	}

	// 旧状态：current 是 IPv6，只能进 v6，v4 不能出现 IPv6。
	old := map[string]interface{}{
		"lastStunOk": fresh,
		"current":    map[string]interface{}{"address": "[2001:db8::1]:58139"},
	}
	got = stunPunchedEndpoints(old, now)
	if len(got) != 1 || got[0] != "[2001:db8::1]:58139" {
		t.Fatalf("旧状态归类 = %v", got)
	}
}
