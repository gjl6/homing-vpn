package main

// 端点稳定化投票单测：单服务器立即采纳、多服务器需连续 2 轮一致、平票不采纳。

import (
	"testing"
)

func TestMajorityMapping(t *testing.T) {
	cases := []struct {
		name string
		in   map[string]string
		want string
	}{
		{"三个服务器两票一致", map[string]string{"a": "1.1.1.1:1000", "b": "1.1.1.1:1000", "c": "2.2.2.2:2000"}, "1.1.1.1:1000"},
		{"两个服务器一致", map[string]string{"a": "1.1.1.1:1000", "b": "1.1.1.1:1000"}, "1.1.1.1:1000"},
		{"两个服务器不一致（平票）", map[string]string{"a": "1.1.1.1:1000", "b": "2.2.2.2:2000"}, ""},
		{"单个服务器", map[string]string{"a": "1.1.1.1:1000"}, "1.1.1.1:1000"},
		{"空结果", map[string]string{}, ""},
	}
	for _, c := range cases {
		if got := majorityMapping(c.in); got != c.want {
			t.Errorf("%s: majorityMapping = %q，期望 %q", c.name, got, c.want)
		}
	}
}

func TestMappingVoteSingleServerAdoptsImmediately(t *testing.T) {
	var v mappingVote
	candidate, stable := v.observe(map[string]string{"srv": "1.2.3.4:5000"})
	if !stable || candidate != "1.2.3.4:5000" {
		t.Fatalf("单服务器应本轮即采纳，得到 candidate=%q stable=%v", candidate, stable)
	}
}

func TestMappingVoteNeedsTwoConsistentRounds(t *testing.T) {
	var v mappingVote
	rounds := []map[string]string{
		{"a": "1.1.1.1:1000", "b": "1.1.1.1:1000"},
		{"a": "1.1.1.1:1000", "b": "1.1.1.1:1000"},
		{"a": "1.1.1.1:1000", "b": "1.1.1.1:1000"},
	}
	if candidate, stable := v.observe(rounds[0]); stable || candidate != "1.1.1.1:1000" {
		t.Fatalf("第 1 轮不应采纳，得到 candidate=%q stable=%v", candidate, stable)
	}
	if candidate, stable := v.observe(rounds[1]); !stable || candidate != "1.1.1.1:1000" {
		t.Fatalf("第 2 轮一致后应采纳，得到 candidate=%q stable=%v", candidate, stable)
	}
	if _, stable := v.observe(rounds[2]); !stable {
		t.Fatal("持续一致应保持采纳")
	}
}

func TestMappingVoteRejectsFlapping(t *testing.T) {
	var v mappingVote
	// 两个服务器交替给出不同结果：平票 → 无候选，永远不采纳
	for i := 0; i < 6; i++ {
		round := map[string]string{"a": "1.1.1.1:1000", "b": "2.2.2.2:2000"}
		candidate, stable := v.observe(round)
		if stable || candidate != "" {
			t.Fatalf("第 %d 轮平票不应采纳，得到 candidate=%q stable=%v", i+1, candidate, stable)
		}
	}
}

func TestMappingVoteChangeRequiresTwoRounds(t *testing.T) {
	var v mappingVote
	// 先稳定到 A
	_, _ = v.observe(map[string]string{"a": "1.1.1.1:1000", "b": "1.1.1.1:1000"})
	if _, stable := v.observe(map[string]string{"a": "1.1.1.1:1000", "b": "1.1.1.1:1000"}); !stable {
		t.Fatal("A 应已采纳")
	}
	// 端点变到 B：第 1 轮不采纳，第 2 轮才采纳
	if candidate, stable := v.observe(map[string]string{"a": "3.3.3.3:3000", "b": "3.3.3.3:3000"}); stable || candidate != "3.3.3.3:3000" {
		t.Fatalf("B 第 1 轮不应采纳，得到 candidate=%q stable=%v", candidate, stable)
	}
	if candidate, stable := v.observe(map[string]string{"a": "3.3.3.3:3000", "b": "3.3.3.3:3000"}); !stable || candidate != "3.3.3.3:3000" {
		t.Fatalf("B 第 2 轮应采纳，得到 candidate=%q stable=%v", candidate, stable)
	}
}

func TestMappingVoteResetOnZeroResponse(t *testing.T) {
	var v mappingVote
	_, _ = v.observe(map[string]string{"a": "1.1.1.1:1000", "b": "1.1.1.1:1000"})
	if candidate, stable := v.observe(nil); stable || candidate != "" {
		t.Fatalf("零响应轮应清空候选，得到 candidate=%q stable=%v", candidate, stable)
	}
	// 零响应后再出现一轮不足以采纳，需要重新连续 2 轮
	if _, stable := v.observe(map[string]string{"a": "1.1.1.1:1000", "b": "1.1.1.1:1000"}); stable {
		t.Fatal("零响应清零后单轮不应采纳")
	}
	if _, stable := v.observe(map[string]string{"a": "1.1.1.1:1000", "b": "1.1.1.1:1000"}); !stable {
		t.Fatal("连续 2 轮后应采纳")
	}
}

func TestEndpointFromMapping(t *testing.T) {
	cases := []struct {
		in       string
		wantAddr string
		wantPort int
		ok       bool
	}{
		{"203.0.113.9:40000", "203.0.113.9:40000", 40000, true},
		{"[2001:db8::5]:51820", "[2001:db8::5]:51820", 51820, true},
		{"1.2.3.4:0", "", 0, false},
		{"1.2.3.4:70000", "", 0, false},
		{"没有端口", "", 0, false},
		{":1234", "", 0, false},
		{"0.0.0.0:1234", "", 0, false},
	}
	for _, c := range cases {
		ep, ok := endpointFromMapping(c.in)
		if ok != c.ok {
			t.Errorf("endpointFromMapping(%q) ok = %v，期望 %v", c.in, ok, c.ok)
			continue
		}
		if !ok {
			continue
		}
		if ep.Address != c.wantAddr || ep.Port != c.wantPort {
			t.Errorf("endpointFromMapping(%q) = %+v，期望地址 %q 端口 %d", c.in, ep, c.wantAddr, c.wantPort)
		}
		if ep.UpdatedAt.IsZero() || ep.Source != "stun" {
			t.Errorf("endpointFromMapping(%q) 缺少时间/source：%+v", c.in, ep)
		}
	}
}
