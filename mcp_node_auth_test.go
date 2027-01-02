package main

import (
	"encoding/json"
	"strings"
	"testing"
)

func TestWebNodeAuthentication(t *testing.T) {
	f := newMCPFixture(t, t.TempDir())
	_, key := f.create("nodes:write", "nodes:read")
	args := obj{"name": "sample", "host": "192.0.2.8", "port": 1080, "protocol": "SOCKS5", "web_auth": true}
	plan := f.call(key, "create_node", args, false)
	if plan["requires_web_approval"] != true {
		t.Fatal("web approval must be mandatory")
	}
	id := plan["plan_id"].(string)
	commit := obj{"plan_id": id}
	f.call(key, "apply_change", commit, true)
	bad := keyCommand{Action: "approve", ID: id, NodeLogin: "dummy-account"}
	if f.request("/api/mcp", obj{"MCP": bad}, "", true, "127.0.0.1:8000", nil).Code == 200 {
		t.Fatal("missing password accepted")
	}
	bad.NodePassword = "dummy-passphrase"
	f.admin(bad)
	pending := f.admin(keyCommand{Action: "plans"})
	result := f.call(key, "apply_change", commit, false)
	f.call(key, "apply_change", commit, true)
	n := int(result["created_id"].(float64))
	pw, err := f.a.secret(n)
	if err != nil || pw != bad.NodePassword || f.a.Nodes[n].Login != bad.NodeLogin || f.a.Nodes[n].Enabled {
		t.Fatal("incorrect stored node")
	}
	row := f.call(key, "get_node", obj{"id": n}, false)
	if row["auth_configured"] != true {
		t.Fatal("missing auth state")
	}
	audit := f.admin(keyCommand{Action: "audit"})
	output, _ := json.Marshal([]any{plan, result, row, string(pending), string(audit)})
	if strings.Contains(string(output), bad.NodeLogin) || strings.Contains(string(output), bad.NodePassword) || strings.Contains(f.a.Secrets[n], bad.NodePassword) {
		t.Fatal("credential exposure")
	}
}
