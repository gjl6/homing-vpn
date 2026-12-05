package main

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
)

// readEventsFile 读取已有的事件文件（供 healthd 重启后恢复事件历史）。
// 文件不存在、内容损坏都返回空列表 + nil（不影响启动）。
func readEventsFile(path string) []Event {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil
	}
	var f eventsFile
	if err := json.Unmarshal(b, &f); err != nil {
		return nil
	}
	return f.Events
}

// writeJSONAtomic 原子写 JSON 文件（同目录 .tmp + rename）：
// 保证 admin 等读者不会读到写了一半的文件。目录不存在时先创建。
func writeJSONAtomic(path string, v any) error {
	data, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return fmt.Errorf("序列化失败：%w", err)
	}
	data = append(data, '\n')

	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return fmt.Errorf("创建目录 %s 失败：%w", dir, err)
	}
	tmp, err := os.CreateTemp(dir, "."+filepath.Base(path)+".tmp-*")
	if err != nil {
		return fmt.Errorf("创建临时文件失败：%w", err)
	}
	tmpName := tmp.Name()
	cleanup := func() {
		tmp.Close()
		os.Remove(tmpName)
	}
	if _, err := tmp.Write(data); err != nil {
		cleanup()
		return fmt.Errorf("写入临时文件失败：%w", err)
	}
	if err := tmp.Sync(); err != nil {
		cleanup()
		return fmt.Errorf("同步临时文件失败：%w", err)
	}
	if err := tmp.Close(); err != nil {
		os.Remove(tmpName)
		return fmt.Errorf("关闭临时文件失败：%w", err)
	}
	if err := os.Chmod(tmpName, 0o644); err != nil {
		os.Remove(tmpName)
		return fmt.Errorf("设置文件权限失败：%w", err)
	}
	if err := os.Rename(tmpName, path); err != nil {
		os.Remove(tmpName)
		return fmt.Errorf("替换文件 %s 失败：%w", path, err)
	}
	return nil
}
