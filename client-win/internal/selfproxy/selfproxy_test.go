package selfproxy

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestFetchStatus(t *testing.T) {
	var gotMethod, gotPath string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotMethod, gotPath = r.Method, r.URL.Path
		_ = json.NewEncoder(w).Encode(map[string]interface{}{
			"allowed": true, "enabled": false, "globalEnabled": true,
			"selfService": true, "name": "家", "message": "ok",
		})
	}))
	defer srv.Close()
	c := New(srv.URL)
	st, err := c.Fetch(context.Background())
	if err != nil {
		t.Fatalf("Fetch: %v", err)
	}
	if gotMethod != http.MethodGet || gotPath != "/api/self/proxy" {
		t.Errorf("request = %s %s", gotMethod, gotPath)
	}
	if !st.Allowed || st.Enabled || !st.GlobalEnabled || !st.SelfService || st.Name != "家" {
		t.Errorf("status = %+v", st)
	}
	if st.Describe() != "已关闭" {
		t.Errorf("describe = %q", st.Describe())
	}
}

func TestSetEnabled(t *testing.T) {
	var body map[string]bool
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			t.Errorf("method = %s", r.Method)
		}
		if ct := r.Header.Get("Content-Type"); !strings.HasPrefix(ct, "application/json") {
			t.Errorf("content-type = %q", ct)
		}
		_ = json.NewDecoder(r.Body).Decode(&body)
		_ = json.NewEncoder(w).Encode(map[string]interface{}{"allowed": true, "enabled": true})
	}))
	defer srv.Close()
	st, err := New(srv.URL).SetEnabled(context.Background(), true)
	if err != nil {
		t.Fatalf("SetEnabled: %v", err)
	}
	if !body["enabled"] || !st.Enabled {
		t.Errorf("body=%v status=%+v", body, st)
	}
	if st.Describe() != "已开启" {
		t.Errorf("describe = %q", st.Describe())
	}
}

func TestForbiddenError(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusForbidden)
		_, _ = w.Write([]byte(`{"error":"服务端未开启代理自助"}`))
	}))
	defer srv.Close()
	_, err := New(srv.URL).Fetch(context.Background())
	if err == nil || !strings.Contains(err.Error(), "未开启代理自助") {
		t.Fatalf("err = %v", err)
	}
}

func TestServerErrorWithoutJSON(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusBadGateway)
		_, _ = w.Write([]byte("bad gateway"))
	}))
	defer srv.Close()
	_, err := New(srv.URL).Fetch(context.Background())
	if err == nil || !strings.Contains(err.Error(), "502") {
		t.Fatalf("err = %v", err)
	}
}

func TestNormalizeBase(t *testing.T) {
	for in, want := range map[string]string{
		"":                       "http://10.8.0.1:51822",
		"10.8.0.1:51822":         "http://10.8.0.1:51822",
		"http://10.8.0.1:51822/": "http://10.8.0.1:51822",
		" https://a/b/ ":         "https://a/b",
	} {
		if got := NormalizeBase(in); got != want {
			t.Errorf("NormalizeBase(%q)=%q want %q", in, got, want)
		}
	}
}

func TestUnauthorizedDescribe(t *testing.T) {
	st := Status{Allowed: false, Message: "需要管理员授权"}
	if !strings.Contains(st.Describe(), "需要管理员授权") {
		t.Errorf("describe = %q", st.Describe())
	}
}
