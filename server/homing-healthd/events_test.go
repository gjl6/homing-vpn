package main

import (
	"fmt"
	"testing"
)

// TestEventRingKeepsRecent 验证事件环只保留最近 200 条。
func TestEventRingKeepsRecent(t *testing.T) {
	r := newEventRing(eventsRetain)
	total := eventsRetain + 50
	for i := 0; i < total; i++ {
		r.add(Event{At: fmt.Sprintf("t-%03d", i), Component: "core", Action: "restart", OK: true})
	}
	if r.len() != eventsRetain {
		t.Fatalf("事件环长度应为 %d，实际 %d", eventsRetain, r.len())
	}
	list := r.list()
	if len(list) != eventsRetain {
		t.Fatalf("列出事件数应为 %d，实际 %d", eventsRetain, len(list))
	}
	if want := fmt.Sprintf("t-%03d", total-eventsRetain); list[0].At != want {
		t.Fatalf("最旧事件应为 %q，实际 %q", want, list[0].At)
	}
	if want := fmt.Sprintf("t-%03d", total-1); list[len(list)-1].At != want {
		t.Fatalf("最新事件应为 %q，实际 %q", want, list[len(list)-1].At)
	}
}

// TestEventRingSmallCapacity 验证较小容量的环形保留行为。
func TestEventRingSmallCapacity(t *testing.T) {
	r := newEventRing(3)
	for i := 0; i < 5; i++ {
		r.add(Event{At: fmt.Sprintf("%d", i)})
	}
	list := r.list()
	if len(list) != 3 || list[0].At != "2" || list[1].At != "3" || list[2].At != "4" {
		t.Fatalf("容量 3 应保留 2/3/4，实际 %+v", list)
	}
}

// TestEventRingListIsCopy 验证 list 返回副本，外部修改不影响内部状态。
func TestEventRingListIsCopy(t *testing.T) {
	r := newEventRing(3)
	r.add(Event{At: "a"})
	list := r.list()
	list[0].At = "被外部改坏"
	if got := r.list()[0].At; got != "a" {
		t.Fatalf("list 应返回副本，内部值被改成了 %q", got)
	}
}

// TestEventRingEmpty 验证空环返回非 nil 空切片（JSON 序列化为 []）。
func TestEventRingEmpty(t *testing.T) {
	r := newEventRing(0)
	if r.len() != 0 {
		t.Fatalf("空环长度应为 0，实际 %d", r.len())
	}
	if list := r.list(); list == nil {
		t.Fatal("空环应返回非 nil 切片，避免序列化成 null")
	}
}
