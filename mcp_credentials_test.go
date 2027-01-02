package main

import (
	"fmt"
	"strings"
	"testing"
)

func TestMCPUserCredentials(t *testing.T) {
	t.Setenv("PUBLIC_SOCKS_ENDPOINT", "example.test:1080")
	f := newMCPFixture(t, t.TempDir())
	_, key := f.issue(keyCommand{Action: "create", Policy: keyPolicy{Name: "reader", RPM: 60, RequireApproval: true, Scopes: []string{"users:read"}}})
	_, other := f.create("nodes:read")
	f.a.Users[7] = User{ID: 7, Name: "proxy-user", DisplayName: "label"}
	f.a.Users[8] = User{ID: 8, Name: "legacy"}
	const password = "sample-only!@#"
	f.a.Passwords[7] = password
	const op = "get_user_credentials"
	q := obj{"id": 7}
	if f.post(other, rpc("tools/call", obj{"name": op, "arguments": q})).Code != 403 {
		t.Fatal("wrong permission")
	}
	if strings.Contains(f.post(other, rpc("tools/list", obj{})).Body.String(), op) {
		t.Fatal("unexpected tool visibility")
	}
	for i := 0; i < 2; i++ {
		row := f.call(key, op, q, false)
		if row["id"] != float64(7) || row["username"] != "proxy-user" || row["password"] != password || row["endpoint"] != "example.test:1080" || len(row) != 4 {
			t.Fatal("invalid credential response")
		}
	}
	for _, bad := range []obj{{"id": 8}, {"id": 9}, {"id": 0}, {}, {"id": 7, "raw": true}} {
		f.call(key, op, bad, true)
	}
	if len(f.a.gateway.plans) > 0 {
		t.Fatal("read should not create plans")
	}
	audit := string(f.admin(keyCommand{Action: "audit"}))
	if !strings.Contains(audit, op) || strings.Contains(audit, password) {
		t.Fatal("incorrect audit")
	}
	if strings.Contains(fmt.Sprint(f.call(key, "get_user", q, false), f.call(key, "list_users", obj{}, false)), password) {
		t.Fatal("password in ordinary results")
	}
}
