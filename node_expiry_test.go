package main

import (
	"encoding/json"
	"testing"
	"time"
)

func TestNodeExpiryBoundaries(t *testing.T) {
	midnight := time.Date(2028, 2, 28, 16, 0, 0, 0, time.UTC)
	before := expiryToday(midnight.Add(-time.Nanosecond))
	today := expiryToday(midnight)
	if before.Format(time.DateOnly) != "2028-02-28" || today.Format(time.DateOnly) != "2028-02-29" {
		t.Fatal("wrong Shanghai midnight")
	}
	for _, c := range []struct {
		date, status string
		days         int
	}{
		{"2028-02-28", "expired", -1}, {"2028-02-29", "today", 0}, {"2028-03-01", "soon", 1}, {"2028-03-07", "soon", 7}, {"2028-03-08", "active", 8},
	} {
		got := Node{Expires: c.date}.expiryOn(today)
		if got.ExpiryStatus != c.status || got.DaysRemaining == nil || *got.DaysRemaining != c.days {
			t.Fatalf("%s %+v", c.date, got)
		}
	}
	if v := (Node{}).expiryOn(today); v.ExpiryStatus != "unset" || v.DaysRemaining != nil {
		t.Fatal(v)
	}
	for _, invalid := range []string{"2027-02-29", "2027-1-27", "0000-01-01", "2027-12-32", "2027-01-01T12:00:00Z"} {
		if validateNodeDate(invalid) == nil {
			t.Fatal("accepted", invalid)
		}
	}
}

func TestNodeExpiryAdmin(t *testing.T) {
	dir := t.TempDir()
	f := newMCPFixture(t, dir)
	post := func(action string, body obj, code int) obj {
		t.Helper()
		w := f.request("/api/"+action, body, "", true, "127.0.0.1:8000", nil)
		if w.Code != code {
			t.Fatalf("%s: %d, %s", action, w.Code, w.Body.String())
		}
		var out obj
		if code == 200 && (action == "node" || action == "importNode" || action == "state") {
			must(json.Unmarshal(w.Body.Bytes(), &out))
		}
		return out
	}
	n := obj{"Name": "test", "Host": "127.0.0.1", "Port": 1, "Protocol": "SOCKS5", "Enabled": true, "Login": "user", "Expires": "2027-02-29"}
	post("node", obj{"Node": n}, 400)
	n["Expires"] = "2030-03-01"
	got := post("node", obj{"Node": n, "Password": "secret"}, 200)
	if got["Expires"] != "2030-03-01" || got["ID"] != float64(1) {
		t.Fatal("new date missing")
	}
	n["ID"] = 1
	n["Expires"] = "2001-01-01"
	post("node", obj{"Node": n}, 200)
	old := f.a.Nodes[1]
	f.a.live[5] = &Conn{ID: 5, NodeID: 1, UID: 7, Protocol: "TCP"}
	f.a.Users[7] = User{ID: 7, Enabled: true, Node: 1, Expires: "2031-01-01"}
	delete(n, "Expires")
	post("node", obj{"Node": n}, 200)
	if old != f.a.Nodes[1] || !old.Enabled || old.Expires != "2001-01-01" {
		t.Fatal("older UI lost date or disabled node")
	}
	state := post("state", obj{}, 200)
	row := state["nodes"].(map[string]any)["1"].(map[string]any)
	if row["ExpiryStatus"] != "expired" || row["DaysRemaining"].(float64) >= 0 {
		t.Fatal("missing expiration label")
	}
	post("test", obj{"ID": 1}, 200)
	if f.a.Nodes[1].Expires != old.Expires {
		t.Fatal("retest lost date")
	}
	n["Expires"] = ""
	post("node", obj{"Node": n}, 200)
	if f.a.Nodes[1].Expires != "" {
		t.Fatal("clear did not work")
	}
	imported := post("importNode", obj{"Node": obj{"Protocol": "SOCKS5", "Expires": "2028-02-29"}, "Line": "127.0.0.1:1:second:pass"}, 200)
	if imported["Expires"] != "2028-02-29" {
		t.Fatal("import lost date")
	}
	bulk := func(s string, code int) {
		post("bulkNodes", obj{"Bulk": obj{"IDs": []int{1, 2}, "Operation": "expiry", "Expires": s}}, code)
	}
	bulk("not-a-date", 400)
	if f.a.Nodes[1].Expires != "" || f.a.Nodes[2].Expires != "2028-02-29" {
		t.Fatal("partial mutation")
	}
	bulk("", 200)
	if f.a.Nodes[2].Expires != "" {
		t.Fatal("batch clear")
	}
	bulk("2002-03-04", 200)
	if f.a.live[5].stopped || !f.a.Nodes[1].Enabled || f.a.Nodes[2].Enabled || f.a.Users[7].Expires != "2031-01-01" || f.a.Users[7].Node != 1 {
		t.Fatal("expiry should be informational only")
	}
	must(f.a.db.Close())
	f = newMCPFixture(t, dir)
	pw, err := f.a.secret(1)
	must(err)
	if pw != "secret" || f.a.Nodes[1].Expires != "2002-03-04" || f.a.Nodes[2].Expires != "2002-03-04" {
		t.Fatal("persistence")
	}
}

func TestMCPNodeExpiry(t *testing.T) {
	f := newMCPFixture(t, t.TempDir())
	_, key := f.create("nodes:read", "nodes:write")
	f.applyPreview(key, "create_node", obj{"name": "up", "host": "192.0.2.10", "port": 1080, "protocol": "SOCKS5", "expires": "2019-01-01"})
	f.call(key, "update_node", obj{"id": 1, "expires": "2027-02-29"}, true)
	f.call(key, "list_nodes", obj{"expiry_status": "invalid"}, true)
	f.applyPreview(key, "update_node", obj{"id": 1, "enabled": true})
	got := f.call(key, "get_node", obj{"id": 1}, false)
	if got["expires"] != "2019-01-01" || got["expiry_status"] != "expired" || got["enabled"] != true || got["days_remaining"].(float64) >= 0 {
		t.Fatal(got)
	}
	for _, s := range []string{"expired", "unset"} {
		n := num(f.call(key, "list_nodes", obj{"expiry_status": s}, false), "total")
		if (s == "expired" && n != 1) || (s == "unset" && n != 0) {
			t.Fatal("incorrect filter", s, n)
		}
	}
	plan := f.call(key, "update_node", obj{"id": 1, "expires": "2028-02-29"}, false)
	impact := plan["impact"].(map[string]any)
	if impact["expiry_reminder_only"] != true || impact["previous_expires"] != "2019-01-01" || impact["disconnect_count"] != float64(0) || f.a.Nodes[1].Expires != "2019-01-01" {
		t.Fatal(impact)
	}
	f.applyPreview(key, "update_node", obj{"id": 1, "expires": ""})
	f.call(key, "apply_change", obj{"plan_id": plan["plan_id"]}, true)
	got = f.call(key, "get_node", obj{"id": 1}, false)
	if got["expires"] != "" || got["expiry_status"] != "unset" || got["days_remaining"] != nil || !f.a.Nodes[1].Enabled {
		t.Fatal(got)
	}
}
