package main

import "sync"

// eventsRetain 是 events.json 保留的事件条数。
const eventsRetain = 200

// eventRing 是最近事件的定长缓冲：写满后丢弃最旧的，始终保留最近 max 条。
// 事件量很小（只在动作时追加），用 slice 平移足够简单可靠。
type eventRing struct {
	mu  sync.Mutex
	buf []Event
	max int
}

// newEventRing 创建事件环；max<=0 时使用默认保留条数。
func newEventRing(max int) *eventRing {
	if max <= 0 {
		max = eventsRetain
	}
	return &eventRing{max: max, buf: make([]Event, 0, max)}
}

// add 追加一条事件，并丢弃超出容量的最旧事件。
func (r *eventRing) add(ev Event) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.buf = append(r.buf, ev)
	if len(r.buf) > r.max {
		// 复制到新 slice，避免底层数组无限增长（事件很少，开销可忽略）。
		trimmed := make([]Event, r.max)
		copy(trimmed, r.buf[len(r.buf)-r.max:])
		r.buf = trimmed
	}
}

// list 返回按时间先后排列的事件副本（修改返回值不影响内部状态）。
func (r *eventRing) list() []Event {
	r.mu.Lock()
	defer r.mu.Unlock()
	out := make([]Event, len(r.buf))
	copy(out, r.buf)
	if out == nil {
		out = []Event{}
	}
	return out
}

// len 返回当前事件条数。
func (r *eventRing) len() int {
	r.mu.Lock()
	defer r.mu.Unlock()
	return len(r.buf)
}
