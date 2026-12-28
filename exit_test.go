package main

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"
)

func TestProxyLine(t *testing.T) {
	for _, s := range []string{"foo", "a:1::x", "x:0:user:pwd", "a:65536:x:y", "bad host:1:a:b", "host:123:pass:", "host:1:a:b\nmore"} {
		if _, _, _, _, e := parseProxyLine(s); e == nil {
			t.Errorf("accepted %s", s)
		}
	}
	for _, s := range []string{"[2001:db8::1]", "example.com", "192.0.2.3"} {
		h, p, u, pw, e := parseProxyLine(s + ":7085:user:a:b@c")
		if e != nil || h != strings.Trim(s, "[]") || p != 7085 || u != "user" || pw != "a:b@c" {
			t.Fatal(h, p, u, e)
		}
	}
}
func TestReadExit(t *testing.T) {
	for _, v := range []struct {
		status int
		body   string
		want   bool
	}{
		{200, `{"ip":"8.8.8.8","country_code":"US","country_name":"United States"}`, true},
		{200, `{"ip":"127.0.0.1"}`, false}, {200, "invalid", false}, {429, "{}", false},
	} {
		r, e := readExit(&http.Response{StatusCode: v.status, Body: io.NopCloser(strings.NewReader(v.body))})
		if v.want != (e == nil) || v.want && (r.CountryCode != "US" || r.Country != "United States" || r.ExitIP != "8.8.8.8") {
			t.Fatal(r, e)
		}
	}
}
func TestImportAndRestart(t *testing.T) {
	dir := t.TempDir()
	a := openApp(dir)
	defer func() { a.db.Close() }()
	a.sessions["s"] = time.Now().Add(time.Hour)
	req := func(body string, code int) Node {
		r := httptest.NewRequest("POST", "/api/importNode", strings.NewReader(body))
		r.Header.Set("Content-Type", "application/json")
		r.AddCookie(&http.Cookie{Name: "socksrouter_session", Value: "s"})
		w := httptest.NewRecorder()
		a.handler().ServeHTTP(w, r)
		if w.Code != code || strings.Contains(w.Body.String(), "secret") {
			t.Fatal(w.Code)
		}
		var n Node
		if code == 200 {
			must(json.Unmarshal(w.Body.Bytes(), &n))
		}
		return n
	}
	body := `{"Line":"127.0.0.1:1:tester:secret:1","Node":{"Protocol":"SOCKS5","UDP":true}}`
	n := req(body, 200)
	if n.Enabled || !n.UDP || n.ExitIP != "" || n.CheckError == "" || n.CheckedAt.IsZero() {
		t.Fatal(n)
	}
	req(body, 400)
	req(`{"Line":"bad"}`, 400)
	m := req(strings.Replace(body, "tester", "tester2", 1), 200)
	if m.Name == n.Name {
		t.Fatal("name collision")
	}
	a.db.Close()
	a = openApp(dir)
	pw, e := a.secret(n.ID)
	if len(a.Nodes) != 2 || pw != "secret:1" || e != nil || a.Nodes[n.ID].CheckError == "" {
		t.Fatal("restart")
	}
}
func TestLiveExit(t *testing.T) {
	if os.Getenv("TEST_EXIT") != "1" {
		t.Skip("set TEST_EXIT=1 to query IP2Location.io via SOCKS")
	}
	a := fixture(t)
	n := server(t, a)
	n.ID = 0
	result := probeExit(context.Background(), n, "pw", 10)
	if result.ExitIP == "" || result.CountryCode == "" || result.CheckError != "" {
		t.Fatal(result.CheckError)
	}
	waitLive(t, a, 0)
	a.Lock()
	defer a.Unlock()
	if a.Users[1].Used == 0 {
		t.Fatal("proxy bypassed")
	}
}
