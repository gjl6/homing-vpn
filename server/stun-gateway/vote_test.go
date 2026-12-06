package main

// 端点稳定化投票单测：单服务器/全体一致首轮采纳；有绝对多数但非全体一致需连续 2 轮；平票不采纳。

import (
	"testing"
	"time"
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
	// 3 个服务器：2 票一致 + 1 票不一致，有绝对多数但不是全体一致 → 需要连续 2 轮
	rounds := []map[string]string{
		{"a": "1.1.1.1:1000", "b": "1.1.1.1:1000", "c": "2.2.2.2:2000"},
		{"a": "1.1.1.1:1000", "b": "1.1.1.1:1000", "c": "2.2.2.2:2000"},
		{"a": "1.1.1.1:1000", "b": "1.1.1.1:1000", "c": "2.2.2.2:2000"},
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

func TestMappingVoteUnanimousAdoptsImmediately(t *testing.T) {
	var v mappingVote
	// 所有服务器一致（典型家庭 NAT）：首轮就应立即采纳，避免重启后多等 15s。
	candidate, stable := v.observe(map[string]string{
		"a": "1.1.1.1:1000", "b": "1.1.1.1:1000", "c": "1.1.1.1:1000",
	})
	if !stable || candidate != "1.1.1.1:1000" {
		t.Fatalf("全体一致应首轮采纳，得到 candidate=%q stable=%v", candidate, stable)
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

func TestMappingVoteChangeAdoptsImmediatelyWhenUnanimous(t *testing.T) {
	var v mappingVote
	// 先稳定到 A
	if _, stable := v.observe(map[string]string{"a": "1.1.1.1:1000", "b": "1.1.1.1:1000"}); !stable {
		t.Fatal("A 应已采纳")
	}
	// 端点变到 B 且所有服务器一致：应立即采纳（重启/换网后尽快恢复）
	if candidate, stable := v.observe(map[string]string{"a": "3.3.3.3:3000", "b": "3.3.3.3:3000"}); !stable || candidate != "3.3.3.3:3000" {
		t.Fatalf("全体一致的端点变化应首轮采纳，得到 candidate=%q stable=%v", candidate, stable)
	}
}

func TestMappingVoteResetOnZeroResponse(t *testing.T) {
	var v mappingVote
	_, _ = v.observe(map[string]string{"a": "1.1.1.1:1000", "b": "1.1.1.1:1000"})
	if candidate, stable := v.observe(nil); stable || candidate != "" {
		t.Fatalf("零响应轮应清空候选，得到 candidate=%q stable=%v", candidate, stable)
	}
	// 零响应后再出现全体一致的回包：应立刻恢复采纳（快速重试的目标）
	if candidate, stable := v.observe(map[string]string{"a": "1.1.1.1:1000", "b": "1.1.1.1:1000"}); !stable || candidate != "1.1.1.1:1000" {
		t.Fatalf("零响应清零后全体一致应首轮采纳，得到 candidate=%q stable=%v", candidate, stable)
	}
}

func TestEndpointElectionRoundExpiredAfter(t *testing.T) {
	e := &endpointElection{responses: map[string]string{}}
	// 没开轮之前不算过期
	if e.roundExpiredAfter(time.Second) {
		t.Fatal("未开始轮次不应判过期")
	}
	e.startRound()
	// 刚开轮、还没到等待时间：不算过期
	if e.roundExpiredAfter(5 * time.Second) {
		t.Fatal("等待时间内不应判过期")
	}
	// 模拟已经过了等待时间且没有任何回包
	e.mu.Lock()
	e.roundStart = time.Now().Add(-6 * time.Second)
	e.mu.Unlock()
	if !e.roundExpiredAfter(5 * time.Second) {
		t.Fatal("等待时间后零回包应判过期（用于 5s 快速重试）")
	}
	// 有回包就不算过期
	e.mu.Lock()
	e.responses["srv"] = "1.1.1.1:1000"
	e.mu.Unlock()
	if e.roundExpiredAfter(5 * time.Second) {
		t.Fatal("有回包时不应判过期")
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
