package main

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestUserGroups(t *testing.T) {
	dir := t.TempDir()
	a := openApp(dir)
	defer func() { a.db.Close() }()
	call := func(action, body string, status int) {
		t.Helper()
		r := httptest.NewRequest("POST", "/api/"+action, strings.NewReader(body))
		r.Header.Set("Content-Type", "application/json")
		r.AddCookie(&http.Cookie{Name: "socksrouter_session", Value: "test"})
		w := httptest.NewRecorder()
		a.handler().ServeHTTP(w, r)
		if w.Code != status {
			t.Fatalf("%s expected %d got %d: %s", action, status, w.Code, w.Body.String())
		}
	}
	call("group", `{"Name":"QA"}`, 401)
	a.sessions["test"] = time.Now().Add(time.Hour)
	call("group", `{"Name":"  QA "}`, 200)
	call("group", `{"Name":"qa"}`, 400)
	call("group", `{"Name":"未分组"}`, 400)
	call("group", `{"Name":" "}`, 400)
	call("group", `{"ID":99,"Name":"invalid"}`, 400)
	call("user", `{"User":{"Name":"alice","Enabled":true,"GroupID":1},"Password":"test"}`, 200)
	call("batchUsers", `{"Count":2,"User":{"Enabled":true,"GroupID":1}}`, 200)
	if a.Users[2].GroupID != 1 || a.Users[3].GroupID != 1 || a.Users[4].GroupID != 1 {
		t.Fatal("group missing at creation")
	}
	call("user", `{"User":{"ID":2,"Name":"alice","Enabled":true,"GroupID":0}}`, 200)
	call("bulkUsers", `{"Bulk":{"IDs":[3,4],"Operation":"group","Target":0}}`, 200)
	if a.Users[2].GroupID != 0 || a.Users[3].GroupID != 0 || a.Users[4].GroupID != 0 {
		t.Fatal("removing membership failed")
	}
	call("bulkUsers", `{"Bulk":{"IDs":[2,3],"Operation":"group","Target":1}}`, 200)
	call("bulkUsers", `{"Bulk":{"IDs":[2,3],"Operation":"group","Target":88}}`, 400)
	call("group", `{"ID":1,"Name":"研发"}`, 200)
	a.db.Close()
	a = openApp(dir)
	a.sessions["test"] = time.Now().Add(time.Hour)
	if a.Groups[1].Name != "研发" || a.Users[2].GroupID != 1 || a.Users[3].GroupID != 1 || a.Users[4].GroupID != 0 {
		t.Fatal("group persistence failed")
	}
	call("deleteGroup", `{"ID":1}`, 200)
	call("batchUsers", `{"Count":2,"User":{"GroupID":1}}`, 400)
	call("deleteGroup", `{"ID":1}`, 400)
	if len(a.Groups) != 0 || len(a.Users) != 3 || a.Users[2].GroupID != 0 || a.Users[3].GroupID != 0 || a.Passwords[2] != "test" || !a.Users[2].Enabled {
		t.Fatal("group deletion must preserve accounts")
	}
}
