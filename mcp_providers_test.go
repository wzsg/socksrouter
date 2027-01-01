package main

import (
	"bytes"
	"fmt"
	"strings"
	"testing"
)

func (f *mcpFixture) applyPreview(key, op string, args obj) obj {
	f.t.Helper()
	plan := f.call(key, op, args, false)
	if plan["applied"] != false || plan["plan_id"] == nil {
		f.t.Fatal("expected an unapplied preview")
	}
	return f.call(key, "apply_change", obj{"plan_id": plan["plan_id"]}, false)
}

func TestMCPProviderLifecycle(t *testing.T) {
	dir := t.TempDir()
	f := newMCPFixture(t, dir)
	_, key := f.create("providers:read", "providers:write", "providers:delete", "nodes:write", "nodes:read")
	a := f.a
	a.Nodes[2] = Node{ID: 2, Name: "Seoul", Enabled: true, Login: "private-login", Host: "192.0.2.1", Port: 1080, Protocol: "SOCKS5"}
	a.Nodes[3] = Node{ID: 3, Name: "London", Enabled: false}
	a.Next = 3
	a.Users[1] = User{ID: 1, Node: 2, Enabled: true}
	a.live[11] = &Conn{ID: 11, NodeID: 2, UID: 1}
	must(a.save())
	f.call(key, "create_provider", obj{"name": "sample", "website": "example.org", "password": "secret"}, true)
	for _, site := range []string{"javascript:alert(1)", "https://user:pass@example.org", "https://example.org?token=secret", "example.org/#secret", "https://"} {
		f.call(key, "create_provider", obj{"name": "sample", "website": site}, true)
	}
	result := f.applyPreview(key, "create_provider", obj{"name": "Sample", "website": "example.org/path"})
	id := num(result, "created_id")
	if id == 0 {
		t.Fatal(result)
	}
	f.call(key, "create_provider", obj{"name": " sample ", "website": "other.org"}, true)
	f.call(key, "update_provider", obj{"id": id}, true)
	f.call(key, "get_provider", obj{"id": 999}, true)
	if got := f.call(key, "list_providers", obj{"query": "AMp"}, false); num(got, "total") != 1 {
		t.Fatal(got)
	}
	if got := f.call(key, "get_provider", obj{"id": id}, false); got["website"] != "https://example.org/path" {
		t.Fatal(got)
	}
	f.call(key, "set_node_provider", obj{"node_ids": []int{2, 2}, "provider_id": id}, true)
	f.call(key, "set_node_provider", obj{"node_ids": []int{3, 999}, "provider_id": id}, true)
	f.call(key, "set_node_provider", obj{"node_ids": []int{3}, "provider_id": 999}, true)
	f.call(key, "create_node", obj{"name": "bad", "host": "192.0.2.9", "port": 1080, "protocol": "SOCKS5", "provider_id": 999}, true)
	f.call(key, "update_node", obj{"id": 2, "provider_id": 999}, true)
	plan := f.call(key, "set_node_provider", obj{"node_ids": []int{2, 3}, "provider_id": id}, false)
	if a.Nodes[2].ProviderID != 0 || a.Nodes[3].ProviderID != 0 || num(plan["impact"].(map[string]any), "change_count") != 2 {
		t.Fatal("preview mutated nodes")
	}
	f.call(key, "apply_change", obj{"plan_id": plan["plan_id"]}, false)
	if !a.Nodes[2].Enabled || a.Nodes[3].Enabled || a.Nodes[2].Login != "private-login" || a.Users[1].Node != 2 || a.live[11].stopped {
		t.Fatal("unrelated state changed")
	}
	if got := f.call(key, "list_nodes", obj{"provider_id": id, "enabled": false}, false); num(got, "total") != 1 {
		t.Fatal(got)
	}
	if got := f.call(key, "get_provider", obj{"id": id}, false); num(got, "nodes") != 2 {
		t.Fatal(got)
	}
	f.applyPreview(key, "update_node", obj{"id": 2, "provider_id": 0})
	f.call(key, "delete_provider", obj{"id": id}, true) // Disabled node still linked.
	f.applyPreview(key, "create_node", obj{"name": "new", "host": "192.0.2.12", "port": 1234, "protocol": "SOCKS5", "provider_id": id})
	if a.Nodes[4].ProviderID != id || a.Nodes[4].Enabled {
		t.Fatal("node creation")
	}
	f.applyPreview(key, "update_provider", obj{"id": id, "name": "Renamed"})
	must(a.db.Close())
	f = newMCPFixture(t, dir)
	if got := f.call(key, "get_provider", obj{"id": id}, false); num(got, "nodes") != 2 || got["name"] != "Renamed" || got["website"] != "https://example.org/path" {
		t.Fatal(got)
	}
	f.applyPreview(key, "set_node_provider", obj{"node_ids": []int{3, 4}, "provider_id": 0})
	if got := f.call(key, "list_nodes", obj{"provider_id": 0}, false); num(got, "total") != 3 {
		t.Fatal(got)
	}
	f.applyPreview(key, "delete_provider", obj{"id": id})
	f.call(key, "get_provider", obj{"id": id}, true)
	if !bytes.Contains(f.admin(keyCommand{Action: "audit"}), []byte("apply.delete_provider")) {
		t.Fatal("missing audit")
	}
}

func TestMCPProviderPermissions(t *testing.T) {
	f := newMCPFixture(t, t.TempDir())
	_, read := f.create("providers:read")
	_, write := f.create("providers:write")
	_, node := f.create("nodes:write")
	_, del := f.create("providers:delete")
	f.a.Nodes[2] = Node{ID: 2, Name: "Seoul"}
	for _, pair := range [][2]string{{read, "create_provider"}, {read, "delete_provider"}, {node, "set_node_provider"}, {write, "set_node_provider"}, {write, "delete_provider"}, {del, "update_provider"}, {del, "get_provider"}} {
		token, op := pair[0], pair[1]
		if strings.Contains(f.post(token, rpc("tools/list", obj{})).Body.String(), `"name":"`+op+`"`) || f.post(token, rpc("tools/call", obj{"name": op, "arguments": obj{}})).Code != 403 {
			t.Fatal("incorrect visibility or gate", op)
		}
	}
	f.call(node, "update_node", obj{"id": 2, "provider_id": 0}, true)
	f.call(node, "create_node", obj{"name": "new", "host": "192.0.2.3", "port": 1080, "protocol": "SOCKS5", "provider_id": 0}, true)
	_, review := f.issue(keyCommand{Action: "create", Policy: keyPolicy{Name: "review", Scopes: []string{"providers:write"}, RequireApproval: true, RPM: 60}})
	plan := f.call(review, "create_provider", obj{"name": "Approval", "website": "example.org"}, false)
	submit := obj{"plan_id": plan["plan_id"]}
	f.call(review, "apply_change", submit, true)
	f.admin(keyCommand{Action: "approve", ID: plan["plan_id"].(string)})
	f.call(review, "apply_change", submit, false)
	f.call(review, "apply_change", submit, true)
}

func TestMCPProviderSecretsAndStalePlans(t *testing.T) {
	f := newMCPFixture(t, t.TempDir())
	_, key := f.create("providers:read", "providers:write", "providers:delete", "nodes:write")
	a := f.a
	provider := Provider{Name: "Existing", Website: "https://example.org/path?secret=private-query#fragment", Account: "private-account", Note: "private-note"}
	id, err := a.saveProvider(Input{Provider: provider, Password: "private-password"})
	must(err)
	provider.ID = id
	get := f.call(key, "get_provider", obj{"id": id}, false)
	if get["website"] != "https://example.org/path" || strings.Contains(fmt.Sprint(get), "private-") {
		t.Fatal("private data leaked")
	}
	update := f.call(key, "update_provider", obj{"id": id, "website": "https://new.example.org"}, false)
	if strings.Contains(fmt.Sprint(update), "private-") {
		t.Fatal("preview leaked private data")
	}
	f.call(key, "apply_change", obj{"plan_id": update["plan_id"]}, false)
	saved, err := a.providers()
	must(err)
	pw, err := a.providerPassword(id)
	must(err)
	if saved[id].Account != provider.Account || saved[id].Note != provider.Note || pw != "private-password" {
		t.Fatal("web-only fields lost")
	}
	del := f.call(key, "delete_provider", obj{"id": id}, false)
	_, err = a.saveProvider(Input{Provider: saved[id], Password: "private-new"})
	must(err)
	f.call(key, "apply_change", obj{"plan_id": del["plan_id"]}, true)
	a.Nodes[1] = Node{ID: 1, Name: "first"}
	a.Nodes[2] = Node{ID: 2, Name: "second"}
	bind := f.call(key, "set_node_provider", obj{"node_ids": []int{1, 2}, "provider_id": id}, false)
	f.applyPreview(key, "update_node", obj{"id": 1, "provider_id": id})
	f.call(key, "apply_change", obj{"plan_id": bind["plan_id"]}, true)
	if a.Nodes[2].ProviderID != 0 {
		t.Fatal("partial assignment")
	}
	edit := f.call(key, "update_provider", obj{"id": id, "name": "new"}, false)
	f.applyPreview(key, "update_provider", obj{"id": id, "website": "changed.example.org"})
	f.call(key, "apply_change", obj{"plan_id": edit["plan_id"]}, true)
	if bytes.Contains(f.admin(keyCommand{Action: "audit"}), []byte("private-")) {
		t.Fatal("leak in audit")
	}
}

func TestMCPProviderRollback(t *testing.T) {
	dir := t.TempDir()
	f := newMCPFixture(t, dir)
	_, key := f.create("providers:write", "providers:delete", "nodes:write")
	a := f.a
	a.Nodes[2] = Node{ID: 2, Name: "unchanged"}
	must(a.save())
	id, err := a.saveProvider(Input{Provider: Provider{Name: "original", Website: "example.org"}})
	must(err)
	_, err = a.db.Exec("CREATE TRIGGER stop_commit BEFORE INSERT ON mcp_audit WHEN NEW.outcome='committed' BEGIN SELECT RAISE(ABORT,'test failure'); END")
	must(err)
	for op, q := range map[string]obj{"create_provider": {"name": "fail", "website": "other.org"}, "update_provider": {"id": id, "name": "fail"}, "delete_provider": {"id": id}, "set_node_provider": {"node_ids": []int{2}, "provider_id": id}} {
		p := f.call(key, op, q, false)
		f.call(key, "apply_change", obj{"plan_id": p["plan_id"]}, true)
	}
	if a.Nodes[2].ProviderID != 0 {
		t.Fatal("in-memory change survived rollback")
	}
	must(a.db.Close())
	f = newMCPFixture(t, dir)
	rows, err := f.a.providers()
	must(err)
	if len(rows) != 1 || rows[id].Name != "original" || f.a.Nodes[2].ProviderID != 0 {
		t.Fatal("unaudited state persisted")
	}
}
