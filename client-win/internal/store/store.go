// Package store 负责客户端本地持久化（%ProgramData%\Homing\）：
//
//	profiles.json  多份配置（原始 JSON / .conf 文本 + activeId）
//	settings.json  设置（开机自启等）
//	state.json     隧道异常退出清理计划（由 tunnel 包写）
//	logs/          日志（按天滚动，界面/导出用）
//
// 客户端以管理员身份运行，ProgramData 目录管理员可写；首次运行自动创建。
package store

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"
)

const (
	profilesFileName = "profiles.json"
	settingsFileName = "settings.json"
	logsDirName      = "logs"
	// FilesVersion 是本地存储格式版本。
	FilesVersion = 1
)

// StoredProfile 一份本地保存的配置（原文保存，导入时已校验）。
type StoredProfile struct {
	ID         string `json:"id"`
	Name       string `json:"name"`
	Raw        string `json:"raw"`
	Format     string `json:"format,omitempty"` // json / conf
	ImportedAt int64  `json:"importedAt"`
}

// ProfilesFile 是 profiles.json 的结构。
type ProfilesFile struct {
	Version  int             `json:"version"`
	ActiveID string          `json:"activeId,omitempty"`
	Profiles []StoredProfile `json:"profiles"`
}

// Settings 是 settings.json 的结构。
type Settings struct {
	AutoStart bool `json:"autoStart"`
	// LastProfileID 上次连接的配置（自启时可自动连接）。
	LastProfileID string `json:"lastProfileId,omitempty"`
	// AutoConnectOnStartup 启动后自动连接上次的配置（默认关闭，避免用户无感连上）。
	AutoConnectOnStartup bool `json:"autoConnectOnStartup"`
	// Minimized 上次退出时窗口是否最小化到托盘。
	Minimized bool `json:"minimized,omitempty"`
}

// Store 本地存储目录。
type Store struct {
	dir string
}

// DefaultDir 返回默认数据目录 %ProgramData%\Homing。
func DefaultDir() string {
	base := os.Getenv("ProgramData")
	if strings.TrimSpace(base) == "" {
		base = `C:\ProgramData`
	}
	return filepath.Join(base, "Homing")
}

// New 创建（或打开）存储目录，首次运行会自动创建 profiles.json / settings.json / logs。
func New(dir string) (*Store, error) {
	if strings.TrimSpace(dir) == "" {
		dir = DefaultDir()
	}
	s := &Store{dir: dir}
	if err := os.MkdirAll(s.LogsDir(), 0o755); err != nil {
		return nil, fmt.Errorf("创建数据目录 %s 失败: %w", dir, err)
	}
	// 首次运行时写入默认文件，便于用户直接查看/备份。
	if _, err := os.Stat(s.profilesPath()); os.IsNotExist(err) {
		if err := s.SaveProfiles(&ProfilesFile{Version: FilesVersion}); err != nil {
			return nil, err
		}
	}
	if _, err := os.Stat(s.settingsPath()); os.IsNotExist(err) {
		if err := s.SaveSettings(&Settings{}); err != nil {
			return nil, err
		}
	}
	return s, nil
}

// Dir 返回数据目录。
func (s *Store) Dir() string { return s.dir }

// LogsDir 返回日志目录。
func (s *Store) LogsDir() string { return filepath.Join(s.dir, logsDirName) }

func (s *Store) profilesPath() string { return filepath.Join(s.dir, profilesFileName) }
func (s *Store) settingsPath() string { return filepath.Join(s.dir, settingsFileName) }

// LoadProfiles 读取 profiles.json（文件损坏时返回空列表与错误）。
func (s *Store) LoadProfiles() (*ProfilesFile, error) {
	pf := &ProfilesFile{Version: FilesVersion}
	data, err := os.ReadFile(s.profilesPath())
	if err != nil {
		if os.IsNotExist(err) {
			return pf, nil
		}
		return pf, err
	}
	if len(strings.TrimSpace(string(data))) == 0 {
		return pf, nil
	}
	if err := json.Unmarshal(data, pf); err != nil {
		return pf, fmt.Errorf("profiles.json 解析失败: %w", err)
	}
	if pf.Version == 0 {
		pf.Version = FilesVersion
	}
	return pf, nil
}

// SaveProfiles 原子写入 profiles.json。
func (s *Store) SaveProfiles(pf *ProfilesFile) error {
	if pf == nil {
		pf = &ProfilesFile{Version: FilesVersion}
	}
	pf.Version = FilesVersion
	return writeJSONAtomic(s.profilesPath(), pf, 0o644)
}

// LoadSettings 读取 settings.json。
func (s *Store) LoadSettings() (*Settings, error) {
	st := &Settings{}
	data, err := os.ReadFile(s.settingsPath())
	if err != nil {
		if os.IsNotExist(err) {
			return st, nil
		}
		return st, err
	}
	if len(strings.TrimSpace(string(data))) == 0 {
		return st, nil
	}
	if err := json.Unmarshal(data, st); err != nil {
		return st, fmt.Errorf("settings.json 解析失败: %w", err)
	}
	return st, nil
}

// SaveSettings 原子写入 settings.json。
func (s *Store) SaveSettings(st *Settings) error {
	if st == nil {
		st = &Settings{}
	}
	return writeJSONAtomic(s.settingsPath(), st, 0o644)
}

// NewID 生成一个配置 ID。
func NewID() string {
	var b [8]byte
	if _, err := rand.Read(b[:]); err != nil {
		return fmt.Sprintf("%d", time.Now().UnixNano())
	}
	return hex.EncodeToString(b[:])
}

// LogFileName 返回某天的日志文件名。
func (s *Store) LogFileName(t time.Time) string {
	return filepath.Join(s.LogsDir(), "homing-"+t.Format("20060102")+".log")
}

// AppendLog 追加一条日志（自动加时间戳与换行）。
func (s *Store) AppendLog(line string) error {
	line = strings.TrimRight(line, "\r\n")
	if line == "" {
		return nil
	}
	if err := os.MkdirAll(s.LogsDir(), 0o755); err != nil {
		return err
	}
	f, err := os.OpenFile(s.LogFileName(time.Now()), os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o644)
	if err != nil {
		return err
	}
	defer f.Close()
	_, err = fmt.Fprintf(f, "%s %s\n", time.Now().Format("2006-01-02 15:04:05"), line)
	return err
}

// RecentLog 返回最近 n 行日志（跨天时从最近的日志文件往前找）。
func (s *Store) RecentLog(n int) ([]string, error) {
	if n <= 0 {
		n = 200
	}
	files, err := s.logFiles()
	if err != nil {
		return nil, err
	}
	var lines []string
	for i := len(files) - 1; i >= 0 && len(lines) < n; i-- {
		data, err := os.ReadFile(files[i])
		if err != nil {
			continue
		}
		fileLines := strings.Split(strings.TrimRight(string(data), "\r\n"), "\n")
		// 从最新文件往前拼，最后再反转
		for j := len(fileLines) - 1; j >= 0 && len(lines) < n; j-- {
			if strings.TrimSpace(fileLines[j]) != "" {
				lines = append(lines, fileLines[j])
			}
		}
	}
	// reverse
	for i, j := 0, len(lines)-1; i < j; i, j = i+1, j-1 {
		lines[i], lines[j] = lines[j], lines[i]
	}
	return lines, nil
}

// ExportLog 把所有日志按时间顺序合并导出到 dst。
func (s *Store) ExportLog(dst string) error {
	files, err := s.logFiles()
	if err != nil {
		return err
	}
	var sb strings.Builder
	sb.WriteString("# 归途 Homing Windows 客户端日志导出 " + time.Now().Format("2006-01-02 15:04:05") + "\n\n")
	for _, f := range files {
		data, err := os.ReadFile(f)
		if err != nil {
			continue
		}
		sb.WriteString("===== " + filepath.Base(f) + " =====\n")
		sb.Write(data)
		if !strings.HasSuffix(string(data), "\n") {
			sb.WriteString("\n")
		}
	}
	if err := os.MkdirAll(filepath.Dir(dst), 0o755); err != nil {
		return err
	}
	return os.WriteFile(dst, []byte(sb.String()), 0o644)
}

// logFiles 返回按文件名（=日期）升序排列的日志文件。
func (s *Store) logFiles() ([]string, error) {
	entries, err := os.ReadDir(s.LogsDir())
	if err != nil {
		if os.IsNotExist(err) {
			return nil, nil
		}
		return nil, err
	}
	var files []string
	for _, e := range entries {
		if e.IsDir() || !strings.HasSuffix(e.Name(), ".log") {
			continue
		}
		files = append(files, filepath.Join(s.LogsDir(), e.Name()))
	}
	sort.Strings(files)
	return files, nil
}

// writeJSONAtomic 原子写 JSON 文件。
func writeJSONAtomic(path string, v interface{}, perm os.FileMode) error {
	data, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return err
	}
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, data, perm); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}
