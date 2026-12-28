package main

import (
	"bytes"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestProviders(t *testing.T) {
	dir := t.TempDir()
	a := openApp(dir)
	defer func() { a.db.Close() }()
	req := func(action, body string, status int) string {
		r := httptest.NewRequest("POST", "/api/"+action, strings.NewReader(body))
		r.Header.Set("Content-Type", "application/json")
		r.AddCookie(&http.Cookie{Name: "socksrouter_session", Value: "test"})
		w := httptest.NewRecorder()
		a.handler().ServeHTTP(w, r)
		if w.Code != status {
			t.Fatalf("%s: %d", action, w.Code)
		}
		return w.Body.String()
	}
	req("providerPassword", `{"ID":1}`, 401)
	a.sessions["test"] = time.Now().Add(time.Hour)
	for _, body := range []string{`{"Provider":{"Name":"test"}}`, `{"Provider":{"Website":"example.org"}}`, `{"Provider":{"Name":"test","Website":"javascript:alert(1)"}}`} {
		req("provider", body, 400)
	}
	req("provider", `{"Provider":{"Name":"test","Website":"example.org","Account":"customer","Note":"note"},"Password":"sample-secret"}`, 200)
	var cipher []byte
	must(a.db.QueryRow("SELECT password FROM providers WHERE id=1").Scan(&cipher))
	if len(cipher) == 0 || bytes.Contains(cipher, []byte("sample-secret")) {
		t.Fatal("unencrypted password")
	}
	state := req("state", "{}", 200)
	if strings.Contains(state, "sample-secret") || !strings.Contains(state, "https://example.org") {
		t.Fatal("unsafe or incorrect provider state")
	}
	req("importNode", `{"Line":"127.0.0.1:1:demo:demo","Node":{"Protocol":"SOCKS5","ProviderID":42}}`, 400)
	req("importNode", `{"Line":"127.0.0.1:1:demo:demo","Node":{"Protocol":"SOCKS5","ProviderID":1}}`, 200)
	req("deleteProvider", `{"ID":1}`, 400)
	req("provider", `{"Provider":{"ID":1,"Name":"edited","Website":"https://example.net"}}`, 200)
	a.db.Close()
	a = openApp(dir)
	a.sessions["test"] = time.Now().Add(time.Hour)
	if a.Nodes[1].ProviderID != 1 || req("providerPassword", `{"ID":1}`, 200) != `"sample-secret"` {
		t.Fatal("credential or link lost")
	}
	req("provider", `{"Provider":{"ID":1,"Name":"edited","Website":"https://example.net"},"Clear":true}`, 200)
	if req("providerPassword", `{"ID":1}`, 200) != `""` {
		t.Fatal("password not cleared")
	}
	req("node", `{"Node":{"ID":1,"Name":"unlinked","Protocol":"SOCKS5","Host":"127.0.0.1","Port":1,"Login":"demo","ProviderID":0}}`, 200)
	req("deleteProvider", `{"ID":1}`, 200)
	req("provider", `{"Provider":{"Name":"minimal","Website":"example.com"}}`, 200)
}
