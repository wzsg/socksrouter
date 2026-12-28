package main

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestBatchUsers(t *testing.T) {
	dir := t.TempDir()
	a := openApp(dir)
	defer func() { a.db.Close() }()
	request := func(s string, status int) []byte {
		r := httptest.NewRequest("POST", "/api/batchUsers", strings.NewReader(s))
		r.Header.Set("Content-Type", "application/json")
		r.AddCookie(&http.Cookie{Name: "socksrouter_session", Value: "admin"})
		w := httptest.NewRecorder()
		a.handler().ServeHTTP(w, r)
		if w.Code != status {
			t.Fatalf("%d expected %d", w.Code, status)
		}
		return w.Body.Bytes()
	}
	request(`{"Count":1}`, 401)
	a.sessions["admin"] = time.Now().Add(time.Hour)
	for _, b := range []string{`{"Count":0}`, `{"Count":501}`, `{"Count":2.5}`, `{"Count":3,"User":{"ID":1}}`, `{"Count":2,"User":{"Node":99}}`} {
		request(b, 400)
	}
	if len(a.Users) != 0 {
		t.Fatal("invalid input created users")
	}
	a.Next = 1
	a.Nodes[1] = Node{ID: 1, Name: "upstream", UDP: true}
	var result struct{ Users []generatedUser }
	must(json.Unmarshal(request(`{"Count":500,"User":{"Node":1,"Enabled":true,"Note":"batch","DisplayName":"  测试组  ","UDP":true,"Max":19,"Limit":1234,"Used":999,"Cycle":"month"}}`, 200), &result))
	if len(result.Users) != 500 {
		t.Fatal("wrong count")
	}
	a.db.Close()
	a = openApp(dir)
	seen := map[string]bool{}
	for i, item := range result.Users {
		u := a.Users[i+2]
		if seen[item.Name] || seen[item.Password] || len(item.Password) != 24 || item.Name == "" || item.Name != u.Name || a.Passwords[u.ID] != item.Password {
			t.Fatal("credential mismatch")
		}
		seen[item.Name] = true
		seen[item.Password] = true
		if u.Used != 0 || u.Node != 1 || u.Max != 19 || !u.UDP || u.Limit != 1234 || u.Note != "batch" || u.DisplayName != "测试组" || u.Period != period("month") {
			t.Fatal("bad template")
		}
	}
	a.sessions["admin"] = time.Now().Add(time.Hour)
	must(json.Unmarshal(request(`{"Count":1,"User":{"Enabled":true}}`, 200), &result))
	if a.Users[a.Next].DisplayName != "" || len(a.Users) != 501 || len(result.Users) != 1 || seen[result.Users[0].Name] {
		t.Fatal("extra batch")
	}
	must(a.db.Close())
	request(`{"Count":3}`, 400)
	if len(a.Users) != 501 || a.Next != 502 {
		t.Fatal("partial write after storage error")
	}
}
