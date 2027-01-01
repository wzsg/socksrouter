package main

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"
)

type mcpFixture struct {
	a *App
	h http.Handler
	t *testing.T
}

func newMCPFixture(t *testing.T, dir string) *mcpFixture {
	t.Helper()
	a := openApp(dir)
	t.Cleanup(func() { a.db.Close() })
	a.sessions["admin-session"] = time.Now().Add(time.Hour)
	return &mcpFixture{a, a.handler(), t}
}
func (f *mcpFixture) request(path string, body any, token string, admin bool, peer string, headers map[string]string) *httptest.ResponseRecorder {
	b, err := json.Marshal(body)
	if err != nil {
		f.t.Fatal(err)
	}
	r := httptest.NewRequest("POST", path, bytes.NewReader(b))
	r.RemoteAddr = peer
	r.Header.Set("Content-Type", "application/json")
	r.Header.Set("Accept", "application/json, text/event-stream")
	if admin {
		r.AddCookie(&http.Cookie{Name: "socksrouter_session", Value: "admin-session"})
	}
	if token != "" {
		r.Header.Set("Authorization", "Bearer "+token)
	}
	for k, v := range headers {
		r.Header.Set(k, v)
	}
	w := httptest.NewRecorder()
	f.h.ServeHTTP(w, r)
	return w
}
func (f *mcpFixture) admin(c keyCommand) []byte {
	f.t.Helper()
	w := f.request("/api/mcp", obj{"MCP": c}, "", true, "127.0.0.1:8000", nil)
	if w.Code != 200 {
		f.t.Fatal(w.Code, w.Body.String())
	}
	return w.Body.Bytes()
}
func (f *mcpFixture) issue(c keyCommand) (string, string) {
	var v map[string]string
	if json.Unmarshal(f.admin(c), &v) != nil || v["id"] == "" || v["token"] == "" {
		f.t.Fatal("missing token")
	}
	return v["id"], v["token"]
}
func (f *mcpFixture) create(scopes ...string) (string, string) {
	return f.issue(keyCommand{Action: "create", Policy: keyPolicy{Name: "test", RPM: 300, Scopes: scopes}})
}
func rpc(method string, args obj) obj {
	return obj{"jsonrpc": "2.0", "id": 1, "method": method, "params": args}
}
func (f *mcpFixture) post(key string, body obj) *httptest.ResponseRecorder {
	return f.request("/mcp", body, key, false, "127.0.0.1:8000", nil)
}
func (f *mcpFixture) call(key, op string, args obj, expectError bool) obj {
	f.t.Helper()
	r := f.post(key, rpc("tools/call", obj{"name": op, "arguments": args}))
	var v struct {
		Result struct {
			IsError           bool
			StructuredContent struct{ Data obj }
		}
		Error any
	}
	if r.Code != 200 || json.Unmarshal(r.Body.Bytes(), &v) != nil || v.Error != nil || v.Result.IsError != expectError || (!expectError && v.Result.StructuredContent.Data == nil) {
		f.t.Fatalf("%s %d %.300s", op, r.Code, r.Body.String())
	}
	return v.Result.StructuredContent.Data
}
func TestMCPAuth(t *testing.T) {
	dir := t.TempDir()
	f := newMCPFixture(t, dir)
	id, token := f.create("users:read")
	f.a.Passwords[1] = "sentinel-secret"
	f.a.Users[1] = User{ID: 1, Name: "user", Note: "sentinel-secret"}
	list := rpc("tools/list", obj{})
	w := f.post(token, list)
	if w.Code != 200 || !strings.Contains(w.Body.String(), "list_users") || strings.Contains(w.Body.String(), "create_user") {
		t.Fatal("tool scopes", w.Code, w.Body)
	}
	if f.post(token, rpc("tools/call", obj{"name": "disable_user", "arguments": obj{"id": 1}})).Code != 403 {
		t.Fatal("missing scope")
	}
	f.call(token, "list_users", obj{"raw": true}, true)
	row := f.call(token, "get_user", obj{"id": 1}, false)
	if strings.Contains(fmt.Sprint(row), "sentinel-secret") {
		t.Fatal("credential leak")
	}
	for _, auth := range []string{"", "unknown", token + "!"} {
		if f.post(auth, list).Code != 401 {
			t.Fatal("invalid key accepted")
		}
	}
	if f.request("/mcp", list, "", true, "127.0.0.1:1234", nil).Code != 401 || f.request("/api/mcp", obj{}, token, false, "127.0.0.1:1234", nil).Code != 401 {
		t.Fatal("credential boundary")
	}
	if f.request("/mcp", list, token, false, "127.0.0.1:1234", map[string]string{"Origin": "https://other.example"}).Code != 403 {
		t.Fatal("cross-origin request accepted")
	}
	for _, action := range []string{"list", "audit"} {
		if strings.Contains(string(f.admin(keyCommand{Action: action})), token) {
			t.Fatal("token exposed")
		}
	}
	f.a.db.Close()
	f = newMCPFixture(t, dir)
	if f.post(token, list).Code != 200 {
		t.Fatal("lost key at restart")
	}
	f.admin(keyCommand{Action: "disable", ID: id, Version: 1})
	if f.post(token, list).Code != 401 {
		t.Fatal("disabled key")
	}
	f.admin(keyCommand{Action: "enable", ID: id, Version: 2})
	_, rotated := f.issue(keyCommand{Action: "rotate", ID: id, Version: 3})
	if f.post(token, list).Code != 401 || f.post(rotated, list).Code != 200 {
		t.Fatal("rotation")
	}
	f.admin(keyCommand{Action: "revoke", ID: id, Version: 4})
	if f.post(rotated, list).Code != 401 {
		t.Fatal("revocation")
	}
}
func TestMCPTransport(t *testing.T) {
	f := newMCPFixture(t, t.TempDir())
	id, key := f.issue(keyCommand{Action: "create", Policy: keyPolicy{Name: "laptop", RPM: 1, IPs: []string{"192.0.2.0/24"}, Scopes: []string{"users:read"}}})
	t.Setenv("MCP_TRUSTED_PROXY", "172.20.0.4")
	list := rpc("tools/list", obj{})
	h := map[string]string{"X-Forwarded-For": "192.0.2.2, 198.51.100.1", "X-Forwarded-Proto": "https"}
	if f.request("/mcp", list, key, false, "172.20.0.5:234", h).Code != 403 {
		t.Fatal("spoofed proxy")
	}
	call := func() int { return f.request("/mcp", list, key, false, "172.20.0.4:234", h).Code }
	if call() != 403 {
		t.Fatal("bad client IP accepted")
	}
	h["X-Forwarded-For"] = "192.0.2.3"
	if call() != 200 || call() != 429 {
		t.Fatal("rate limiting")
	}
	_, e := f.a.db.Exec("UPDATE mcp_keys SET policy=json_set(policy,'$.Expires',1) WHERE id=?", id)
	if e != nil {
		t.Fatal(e)
	}
	if call() != 401 {
		t.Fatal("expired")
	}
}
func TestMCPChanges(t *testing.T) {
	f := newMCPFixture(t, t.TempDir())
	a := f.a
	id, key := f.issue(keyCommand{Action: "create", Policy: keyPolicy{Name: "assistant", RPM: 300, RequireApproval: true, Scopes: []string{"routes:write", "users:create", "users:write", "nodes:write"}}})
	_, other := f.create("routes:write")
	a.Nodes[1] = Node{ID: 1, Name: "first", Enabled: true}
	a.Nodes[2] = Node{ID: 2, Name: "second", Enabled: true}
	a.Users[3] = User{ID: 3, Node: 1, Enabled: true, Name: "sample", UDPFallback: true}
	a.Next = 3
	q := obj{"user_ids": []int{3}, "target_node_id": 2, "disconnect_existing": false}
	preview := func() string { return f.call(key, "switch_route", q, false)["plan_id"].(string) }
	commit := func(token, p string, bad bool) { f.call(token, "apply_change", obj{"plan_id": p}, bad) }
	plan := preview()
	commit(key, plan, true)
	f.admin(keyCommand{Action: "approve", ID: plan})
	commit(other, plan, true)
	if a.Users[3].Node != 1 {
		t.Fatal("premature commit")
	}
	commit(key, plan, false)
	commit(key, plan, true)
	if a.Users[3].Node != 2 || a.Users[3].UDPFallback {
		t.Fatal("not applied")
	}
	plan = preview()
	f.admin(keyCommand{Action: "approve", ID: plan})
	u := a.Users[3]
	u.Enabled = false
	a.Users[3] = u
	commit(key, plan, true)
	q["target_node_id"] = 0
	f.call(key, "switch_route", q, true)
	f.call(key, "create_node", obj{"name": "node", "protocol": "SOCKS5", "host": "127.0.0.1", "port": 1080}, true)
	action := f.call(key, "batch_create_users", obj{"count": 3, "node_id": 1}, false)["plan_id"].(string)
	f.admin(keyCommand{Action: "approve", ID: action})
	commit(key, action, false)
	if len(a.Users) != 4 || len(a.Passwords) != 3 {
		t.Fatal("batch")
	}
	plan = f.call(key, "disable_user", obj{"id": 4}, false)["plan_id"].(string)
	f.admin(keyCommand{Action: "approve", ID: plan})
	f.admin(keyCommand{Action: "edit", ID: id, Version: 1, Policy: keyPolicy{Name: "changed", RPM: 30, Scopes: []string{"users:write"}}})
	commit(key, plan, true)
	if !a.Users[4].Enabled {
		t.Fatal("stale plan")
	}
	entries := string(f.admin(keyCommand{Action: "audit"}))
	if !strings.Contains(entries, "apply.switch_route") || !strings.Contains(entries, "committed") || strings.Contains(entries, a.Passwords[4]) {
		t.Fatal("bad audit")
	}
}
func TestMCPConcurrentApply(t *testing.T) {
	f := newMCPFixture(t, t.TempDir())
	_, key := f.create("users:create", "routes:direct")
	plan := f.call(key, "create_user", obj{"node_id": 0}, false)["plan_id"]
	var wg sync.WaitGroup
	for range 6 {
		wg.Go(func() { f.post(key, rpc("tools/call", obj{"name": "apply_change", "arguments": obj{"plan_id": plan}})) })
	}
	wg.Wait()
	if len(f.a.Users) != 1 {
		t.Fatal("duplicate commit")
	}
}

type bearerTransport string

func (b bearerTransport) RoundTrip(r *http.Request) (*http.Response, error) {
	c := r.Clone(r.Context())
	c.Header.Set("Authorization", "Bearer "+string(b))
	return http.DefaultTransport.RoundTrip(c)
}
func TestMCPSDK(t *testing.T) {
	f := newMCPFixture(t, t.TempDir())
	_, key := f.create("system:read")
	server := httptest.NewServer(f.h)
	defer server.Close()
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	client := mcp.NewClient(&mcp.Implementation{Name: "test", Version: "1"}, nil)
	session, err := client.Connect(ctx, &mcp.StreamableClientTransport{Endpoint: server.URL + "/mcp", HTTPClient: &http.Client{Transport: bearerTransport(key)}, DisableStandaloneSSE: true}, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer session.Close()
	tools, err := session.ListTools(ctx, nil)
	if err != nil || len(tools.Tools) != 2 {
		t.Fatal(err)
	}
	result, err := session.CallTool(ctx, &mcp.CallToolParams{Name: "get_overview", Arguments: obj{}})
	if err != nil || result.IsError {
		t.Fatal(err)
	}
}

func TestMCPToolMatrix(t *testing.T) {
	dir := t.TempDir()
	f := newMCPFixture(t, dir)
	var scopes []string
	for scope := range scopeLabels {
		scopes = append(scopes, scope)
	}
	_, key := f.create(scopes...)
	a := f.a
	a.Users[1] = User{ID: 1, Name: "legacy", Enabled: true, Node: 2, Used: 1234}
	a.Nodes[2] = Node{ID: 2, Name: "initial", Enabled: true, Login: "private-login"}
	a.Passwords[1] = "private-password"
	a.Next = 2
	if err := a.save(); err != nil {
		t.Fatal(err)
	}
	for _, op := range []string{"list_users", "list_routes", "list_nodes", "list_groups", "list_sessions", "list_providers", "get_traffic", "get_logs", "get_overview", "whoami"} {
		f.call(key, op, obj{}, false)
	}
	f.call(key, "get_node_users", obj{"node_id": 2}, false)
	if strings.Contains(fmt.Sprint(f.call(key, "get_node", obj{"id": 2}, false)), "private-login") {
		t.Fatal("node credential returned")
	}
	f.call(key, "test_node", obj{"id": 999}, true)
	f.call(key, "disconnect_session", obj{"id": 999}, true)
	f.call(key, "create_user", obj{"node_id": 2, "name": "legacy"}, true)
	f.call(key, "batch_create_users", obj{"node_id": 2, "count": 101}, true)
	f.call(key, "list_users", obj{"page_size": 0}, true)
	f.call(key, "preview_route_change", obj{"user_ids": []int{1, 1}, "target_node_id": 0, "disconnect_existing": true}, true)
	apply := func(op string, q obj) {
		plan := f.call(key, op, q, false)
		f.call(key, "apply_change", obj{"plan_id": plan["plan_id"]}, false)
	}
	apply("create_node", obj{"name": "new", "host": "192.0.2.3", "protocol": "SOCKS5", "port": 1080})
	if a.Nodes[3].Enabled {
		t.Fatal("node enabled by default")
	}
	apply("update_node", obj{"id": 3, "enabled": true})
	apply("migrate_users", obj{"source_node_id": 2, "target_node_id": 3, "disconnect_existing": true})
	apply("update_user", obj{"id": 1, "display_name": "new", "limit_bytes": 5000})
	if a.Users[1].Used != 1234 || a.Users[1].Node != 3 || a.Passwords[1] != "private-password" {
		t.Fatal("patch lost data")
	}
	apply("reset_quota", obj{"id": 1})
	apply("disable_user", obj{"id": 1})
	if a.Users[1].Used != 0 || a.Users[1].Enabled {
		t.Fatal("reset/disable failed")
	}
	f.a.db.Close()
	f = newMCPFixture(t, dir)
	if f.a.Users[1].DisplayName != "new" || f.a.Users[1].Node != 3 || f.a.Passwords[1] != "private-password" {
		t.Fatal("persistent state mismatch")
	}
}
func TestMCPAuditRollback(t *testing.T) {
	f := newMCPFixture(t, t.TempDir())
	_, key := f.create("users:create", "routes:direct")
	plan := f.call(key, "create_user", obj{"node_id": 0}, false)
	_, e := f.a.db.Exec("CREATE TRIGGER no_commit BEFORE INSERT ON mcp_audit WHEN NEW.outcome='committed' BEGIN SELECT RAISE(ABORT,'test failure'); END")
	if e != nil {
		t.Fatal(e)
	}
	f.call(key, "apply_change", obj{"plan_id": plan["plan_id"]}, true)
	if len(f.a.Users) > 0 || len(f.a.Passwords) > 0 || f.a.Next != 0 {
		t.Fatal("unaudited change persisted")
	}
}
func TestMCPExistingVolume(t *testing.T) {
	dir := t.TempDir()
	a := openApp(dir)
	a.Users[1] = User{ID: 1, Name: "retained", Enabled: true, Used: 1024}
	a.Next = 1
	a.Passwords[1] = "previous"
	must(a.save())
	_, err := a.db.Exec("DROP TABLE mcp_keys; DROP TABLE mcp_audit")
	must(err)
	must(a.db.Close())
	f := newMCPFixture(t, dir)
	_, key := f.create("users:read")
	user := f.call(key, "get_user", obj{"id": 1}, false)
	if user["name"] != "retained" || user["used_bytes"] != float64(1024) || f.a.Passwords[1] != "previous" {
		t.Fatal("migration changed legacy records")
	}
}
