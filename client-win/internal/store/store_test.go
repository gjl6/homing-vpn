package store

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func newTestStore(t *testing.T) *Store {
	t.Helper()
	s, err := New(t.TempDir())
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	return s
}

func TestNewCreatesFiles(t *testing.T) {
	s := newTestStore(t)
	for _, p := range []string{s.profilesPath(), s.settingsPath(), s.LogsDir()} {
		if _, err := os.Stat(p); err != nil {
			t.Errorf("missing %s: %v", p, err)
		}
	}
}

func TestProfilesRoundTrip(t *testing.T) {
	s := newTestStore(t)
	pf, err := s.LoadProfiles()
	if err != nil || len(pf.Profiles) != 0 {
		t.Fatalf("initial profiles = %+v, %v", pf, err)
	}
	pf.ActiveID = "abc"
	pf.Profiles = append(pf.Profiles, StoredProfile{
		ID: "abc", Name: "家里", Raw: `{"privateKey":"x"}`, Format: "json", ImportedAt: 1700000000,
	})
	if err := s.SaveProfiles(pf); err != nil {
		t.Fatalf("SaveProfiles: %v", err)
	}
	got, err := s.LoadProfiles()
	if err != nil {
		t.Fatalf("LoadProfiles: %v", err)
	}
	if got.ActiveID != "abc" || len(got.Profiles) != 1 || got.Profiles[0].Name != "家里" {
		t.Fatalf("profiles = %+v", got)
	}
}

func TestSettingsRoundTrip(t *testing.T) {
	s := newTestStore(t)
	st, err := s.LoadSettings()
	if err != nil || st.AutoStart {
		t.Fatalf("initial settings = %+v, %v", st, err)
	}
	st.AutoStart = true
	st.LastProfileID = "abc"
	if err := s.SaveSettings(st); err != nil {
		t.Fatalf("SaveSettings: %v", err)
	}
	got, err := s.LoadSettings()
	if err != nil || !got.AutoStart || got.LastProfileID != "abc" {
		t.Fatalf("settings = %+v, %v", got, err)
	}
}

func TestCorruptProfilesReturnsError(t *testing.T) {
	s := newTestStore(t)
	if err := os.WriteFile(s.profilesPath(), []byte("{not json"), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := s.LoadProfiles(); err == nil {
		t.Fatal("expected error for corrupt profiles.json")
	}
}

func TestLogAppendRecentExport(t *testing.T) {
	s := newTestStore(t)
	for _, line := range []string{"第一条", "第二条", "第三条"} {
		if err := s.AppendLog(line); err != nil {
			t.Fatalf("AppendLog: %v", err)
		}
	}
	lines, err := s.RecentLog(2)
	if err != nil {
		t.Fatalf("RecentLog: %v", err)
	}
	if len(lines) != 2 || !strings.HasSuffix(lines[1], "第三条") || !strings.HasSuffix(lines[0], "第二条") {
		t.Fatalf("recent lines = %v", lines)
	}
	// 时间戳前缀存在
	if !strings.Contains(lines[1], time.Now().Format("2006-01-02")) {
		t.Errorf("log line missing timestamp: %q", lines[1])
	}
	dst := filepath.Join(t.TempDir(), "export.log")
	if err := s.ExportLog(dst); err != nil {
		t.Fatalf("ExportLog: %v", err)
	}
	data, err := os.ReadFile(dst)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(data), "第一条") || !strings.Contains(string(data), "第三条") {
		t.Fatalf("export = %q", string(data))
	}
}

func TestRecentLogEmptyDir(t *testing.T) {
	s := newTestStore(t)
	lines, err := s.RecentLog(10)
	if err != nil || len(lines) != 0 {
		t.Fatalf("lines=%v err=%v", lines, err)
	}
}

func TestNewIDUnique(t *testing.T) {
	a, b := NewID(), NewID()
	if a == b || len(a) != 16 {
		t.Fatalf("ids = %q %q", a, b)
	}
}

func TestDefaultDir(t *testing.T) {
	t.Setenv("ProgramData", `D:\ProgramData`)
	if got := DefaultDir(); got != filepath.Join(`D:\ProgramData`, "Homing") {
		t.Errorf("DefaultDir = %q", got)
	}
}
