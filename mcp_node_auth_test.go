package main

import (
	"encoding/json"
	"maps"
	"strings"
	"testing"
)

func TestDirectNodeAuthentication(t *testing.T) {
	for _, approval := range []bool{false, true} {
		f := newMCPFixture(t, t.TempDir())
		_, key := f.issue(keyCommand{Action: "create", Policy: keyPolicy{Name: "test", RPM: 300, Scopes: []string{"nodes:write", "nodes:read"}, RequireApproval: approval}})
		const user, pass = "dummy-account", "dummy-passphrase:!@ "
		args := obj{"name": "sample", "host": "192.0.2.8", "port": 1080, "protocol": "SOCKS5", "username": user, "password": pass}
		plan := f.call(key, "create_node", args, false)
		if plan["requires_web_approval"] != approval {
			t.Fatal("key approval policy not respected")
		}
		id := plan["plan_id"].(string)
		commit := obj{"plan_id": id}
		pending := f.admin(keyCommand{Action: "plans"})
		if approval {
			f.call(key, "apply_change", commit, true)
			f.admin(keyCommand{Action: "approve", ID: id})
		}
		result := f.call(key, "apply_change", commit, false)
		f.call(key, "apply_change", commit, true)
		n := int(result["created_id"].(float64))
		pw, err := f.a.secret(n)
		if err != nil || pw != pass || f.a.Nodes[n].Login != user || f.a.Nodes[n].Enabled {
			t.Fatal("incorrect stored node")
		}
		row := f.call(key, "get_node", obj{"id": n}, false)
		if row["auth_configured"] != true {
			t.Fatal("missing auth state")
		}
		audit := f.admin(keyCommand{Action: "audit"})
		output, _ := json.Marshal([]any{plan, result, row, string(pending), string(audit)})
		if strings.Contains(string(output), user) || strings.Contains(string(output), pass) || strings.Contains(f.a.Secrets[n], pass) {
			t.Fatal("credential exposure")
		}
	}
}

func TestInvalidNodeCredentials(t *testing.T) {
	f := newMCPFixture(t, t.TempDir())
	_, key := f.create("nodes:write")
	for _, extra := range []obj{{"username": "only-name"}, {"password": "only-pass"}, {"username": "bad:name", "password": "pw"}, {"username": "test", "password": strings.Repeat("密", 86)}, {"web_auth": true}} {
		args := obj{"name": "test", "host": "192.0.2.9", "port": 1080, "protocol": "HTTP"}
		maps.Copy(args, extra)
		f.call(key, "create_node", args, true)
	}
	if len(f.a.gateway.plans) != 0 {
		t.Fatal("invalid arguments created plan")
	}
}
