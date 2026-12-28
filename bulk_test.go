package main

import (
	"encoding/json"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestBulkManagement(t *testing.T) {
	dir := t.TempDir()
	a := openApp(dir)
	defer func() { a.db.Close() }()
	a.Next = 5
	a.Nodes[1] = Node{ID: 1, Name: "first", Host: "2001:db8::8", Port: 1080, Protocol: "SOCKS5", Enabled: true, Login: "acct", UDP: true}
	a.Secrets[1] = enc.EncodeToString(a.box.Seal(nil, nil, []byte("pass:word"), []byte("1")))
	a.Nodes[2] = Node{ID: 2, Name: "second", Host: "example.com", Port: 80, Protocol: "HTTP", Enabled: true}
	a.Nodes[3] = Node{ID: 3, Name: "other", Protocol: "SOCKS5", Enabled: true}
	a.Users[4] = User{ID: 4, Name: "alice", Enabled: true, Node: 1, UDP: true, UDPFallback: true, Used: 123}
	a.Users[5] = User{ID: 5, Name: "bob", Enabled: true, Used: 44}
	a.Passwords[4] = "pass1"
	a.Passwords[5] = "pass2"
	call := func(action, body string, status int) string {
		t.Helper()
		r := httptest.NewRequest("POST", "/api/"+action, strings.NewReader(`{"Bulk":`+body+`}`))
		r.Header.Set("Content-Type", "application/json")
		r.AddCookie(&http.Cookie{Name: "socksrouter_session", Value: "test"})
		w := httptest.NewRecorder()
		a.handler().ServeHTTP(w, r)
		if w.Code != status {
			t.Fatalf("%s %s expected %d got %d", action, body, status, w.Code)
		}
		return w.Body.String()
	}
	const users = "bulkUsers"
	const nodes = "bulkNodes"
	const del = `{"IDs":[1,2],"Operation":"delete"}`
	call(nodes, del, 401)
	a.sessions["test"] = time.Now().Add(time.Hour)
	for _, s := range []string{del, `{"IDs":[1,2],"Operation":"udpOn"}`, `{"IDs":[1],"Operation":"migrate","Target":1}`, `{"IDs":[1],"Operation":"provider","Target":99}`, `{"IDs":[1],"Operation":"reset"}`} {
		call(nodes, s, 400)
	}
	for _, s := range []string{`{"IDs":[4,4],"Operation":"delete"}`, `{"IDs":[4,77],"Operation":"disable"}`, `{"IDs":[4],"Operation":"route"}`, `{"IDs":[4],"Operation":"expiry","Expires":"2027-02-29"}`, `{"IDs":[4],"Operation":"route","Target":99}`, `{"IDs":[],"Operation":"delete"}`} {
		call(users, s, 400)
	}
	if len(a.Nodes) != 3 || a.Nodes[2].UDP || !a.Users[4].Enabled || a.Users[4].Node != 1 {
		t.Fatal("partial change")
	}
	var lines []string
	must(json.Unmarshal([]byte(call(nodes, `{"IDs":[2,1],"Operation":"export"}`, 200)), &lines))
	if len(lines) != 2 || lines[0] != "example.com:80::" || lines[1] != "[2001:db8::8]:1080:acct:pass:word" {
		t.Fatal("incorrect export")
	}
	for _, line := range lines {
		if _, _, _, _, e := parseProxyLine(line); e != nil {
			t.Fatal(e)
		}
	}
	copied := call(users, `{"IDs":[5,4],"Operation":"copy"}`, 200)
	if !strings.Contains(copied, "pass2") || strings.Index(copied, "bob") >= strings.Index(copied, "alice") {
		t.Fatal("wrong copy order")
	}
	_, err := a.db.Exec("INSERT INTO providers(name,website) VALUES('supplier','https://example.com')")
	must(err)
	call(nodes, `{"IDs":[1,2],"Operation":"provider","Target":1}`, 200)
	if a.Nodes[1].ProviderID != 1 || a.Nodes[2].ProviderID != 1 {
		t.Fatal("provider")
	}
	client, peer := net.Pipe()
	defer peer.Close()
	a.live[1] = &Conn{ID: 1, UID: 4, NodeID: 1, client: client, Protocol: "TCP"}
	call(nodes, `{"IDs":[1,2],"Operation":"migrate","Target":3}`, 200)
	if !a.live[1].stopped || a.Users[4].Node != 3 || a.Users[4].UDPFallback || a.Users[5].Node != 0 {
		t.Fatal("migration")
	}
	delete(a.live, 1)
	call(nodes, del, 200)
	call(users, `{"IDs":[4,5],"Operation":"route","Target":0}`, 200)
	call(users, `{"IDs":[4,5],"Operation":"reset"}`, 200)
	call(users, `{"IDs":[4,5],"Operation":"expiry","Expires":"2030-01-02"}`, 200)
	call(users, `{"IDs":[4,5],"Operation":"disable"}`, 200)
	call(users, `{"IDs":[5],"Operation":"delete"}`, 200)
	a.db.Close()
	a = openApp(dir)
	if len(a.Secrets) != 0 || len(a.Nodes) != 1 || len(a.Users) != 1 || a.Passwords[5] != "" || a.Users[4].Used != 0 || a.Users[4].Enabled || a.Users[4].Expires != "2030-01-02" || a.Users[4].Node != 0 {
		t.Fatal("persistence")
	}
}

func TestBulkFailedSave(t *testing.T) {
	a := openApp(t.TempDir())
	a.Users[1] = User{ID: 1, Enabled: true}
	a.Passwords[1] = "original"
	client, peer := net.Pipe()
	defer client.Close()
	defer peer.Close()
	a.live[1] = &Conn{UID: 1, client: client}
	a.db.Close()
	if _, err := a.bulk(false, BulkRequest{Operation: "delete", IDs: []int{1}}); err == nil || !a.Users[1].Enabled || a.Passwords[1] != "original" || a.live[1].stopped || len(a.Events) != 0 {
		t.Fatal("failed operation changed state")
	}
}

func TestRouteDisconnectChoice(t *testing.T) {
	for _, op := range []string{"user", "route", "migrate"} {
		for _, disconnect := range []bool{false, true} {
			name := "keep"
			if disconnect {
				name = "disconnect"
			}
			t.Run(op+"/"+name, func(t *testing.T) {
				a := openApp(t.TempDir())
				defer a.db.Close()
				a.sessions["test"] = time.Now().Add(time.Hour)
				a.Nodes[1] = Node{ID: 1, Enabled: true, UDP: true}
				a.Nodes[2] = Node{ID: 2, Enabled: true, UDP: true}
				a.Users[3] = User{ID: 3, Name: "alice", Node: 1, Enabled: true, UDP: true}
				a.Users[4] = User{ID: 4, Name: "bob", Node: 2, Enabled: true, UDP: true}
				for i, proto := range []string{"TCP", "UDP", "TCP"} {
					client, peer := net.Pipe()
					defer client.Close()
					defer peer.Close()
					uid := 3
					if i == 2 {
						uid = 4
					}
					a.live[i+1] = &Conn{ID: i + 1, UID: uid, NodeID: a.Users[uid].Node, Protocol: proto, client: client}
				}
				target := 2
				action := "bulkUsers"
				input := Input{Bulk: BulkRequest{Operation: op, IDs: []int{3, 4}, Target: &target, Disconnect: &disconnect}}
				switch op {
				case "migrate":
					action = "bulkNodes"
					input.Bulk.IDs = []int{1}
				case "user":
					action = "user"
					input = Input{User: a.Users[3], Disconnect: disconnect}
					input.User.Node = target
				}
				body, err := json.Marshal(input)
				must(err)
				r := httptest.NewRequest("POST", "/api/"+action, strings.NewReader(string(body)))
				r.Header.Set("Content-Type", "application/json")
				r.AddCookie(&http.Cookie{Name: "socksrouter_session", Value: "test"})
				w := httptest.NewRecorder()
				a.handler().ServeHTTP(w, r)
				if w.Code != 200 || a.Users[3].Node != 2 || a.live[3].stopped {
					t.Fatal("unexpected routing or unchanged user disconnected", w.Code)
				}
				for _, id := range []int{1, 2} {
					c := a.live[id]
					if c.stopped != disconnect || c.NodeID != 1 {
						t.Fatalf("unexpected %s connection state", c.Protocol)
					}
				}
			})
		}
	}
}
