//go:build windows

package ui

import (
	"github.com/lxn/walk"
)

// profileRow 配置列表一行。
type profileRow struct {
	ID       string
	Name     string
	Endpoint string
	Note     string
	Status   string
}

// profileTableModel 实现 walk.TableModel（配置列表）。
type profileTableModel struct {
	walk.TableModelBase
	rows []profileRow
}

// RowCount 实现 walk.TableModel。
func (m *profileTableModel) RowCount() int { return len(m.rows) }

// Value 实现 walk.TableModel。
func (m *profileTableModel) Value(row, col int) interface{} {
	if row < 0 || row >= len(m.rows) {
		return ""
	}
	r := m.rows[row]
	switch col {
	case 0:
		return r.Name
	case 1:
		return r.Endpoint
	case 2:
		return r.Note
	case 3:
		return r.Status
	}
	return ""
}

// SetRows 更新列表内容；内容没变时不重置（避免每 2 秒闪烁/丢选中），返回是否有变化。
func (m *profileTableModel) SetRows(rows []profileRow) bool {
	if rowsEqual(m.rows, rows) {
		return false
	}
	m.rows = rows
	m.PublishRowsReset()
	return true
}

// Rows 返回当前行（副本）。
func (m *profileTableModel) Rows() []profileRow {
	return m.rows
}

func rowsEqual(a, b []profileRow) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}
