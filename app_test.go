package main

import (
	"bufio"
	"bytes"
	"golang.org/x/net/proxy"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
	"time"
)

func TestSetup(t *testing.T) {
	dir := t.TempDir()
	a := openApp(dir)
	request := func(action, body string, c *http.Cookie) *httptest.ResponseRecorder {
		r := httptest.NewRequest("POST", "http://localhost/api/"+action, bytes.NewBufferString(body))
		r.Header.Set("Content-Type", "application/json")
		if c != nil {
			r.AddCookie(c)
		}
		w := httptest.NewRecorder()
		a.handler().ServeHTTP(w, r)
		return w
	}
	credentials := `{"Name":"owner","Password":"test-pass"}`
	result := make(chan int, 2)
	for range 2 {
		go func() { result <- request("setup", credentials, nil).Code }()
	}
	if <-result+<-result != 600 {
		t.Fatal("expected a single successful setup")
	}
	w := request("login", credentials, nil)
	if w.Code != 200 {
		t.Fatal(w.Body)
	}
	cookie := w.Result().Cookies()[0]
	if request("state", "{}", cookie).Code != 200 || request("state", "{}", nil).Code != 401 {
		t.Fatal("session check")
	}
	if request("password", `{"Old":"test-pass","Password":"new-pass"}`, cookie).Code != 200 || request("state", "{}", cookie).Code != 401 {
		t.Fatal("revocation")
	}
	a.db.Close()
	a = openApp(dir)
	defer a.db.Close()
	if request("setup", credentials, nil).Code != 400 || request("login", credentials, nil).Code == 200 {
		t.Fatal("restart")
	}
}
func listen(t *testing.T) net.Listener {
	l, e := net.Listen("tcp", "127.0.0.1:0")
	if e != nil {
		t.Fatal(e)
	}
	t.Cleanup(func() { l.Close() })
	return l
}
func TestRouting(t *testing.T) {
	a := openApp(t.TempDir())
	defer a.db.Close()
	proxyListener := listen(t)
	auth := hash("client-password")
	for i, protocol := range []string{"SOCKS5", "HTTP"} {
		id := i + 1
		l := listen(t)
		a.Lock()
		a.Users[id] = User{ID: id, Name: protocol, Enabled: true, Node: id}
		if id == 1 {
			a.Hashes[id] = auth
		} else {
			a.Passwords[id] = "client-password"
		}
		a.Nodes[id] = Node{ID: id, Name: protocol, Protocol: protocol, Host: "127.0.0.1", Port: l.Addr().(*net.TCPAddr).Port, Enabled: true}
		a.Unlock()
		go func() {
			c, e := l.Accept()
			if e != nil {
				return
			}
			defer c.Close()
			c.SetDeadline(time.Now().Add(3 * time.Second))
			if protocol == "SOCKS5" {
				b := make([]byte, 3)
				io.ReadFull(c, b)
				c.Write([]byte{5, 0})
				if h, code := requestAddress(c, new(byte)); code != 0 || h != "example.com:443" {
					return
				}
				c.Write([]byte{5, 0, 0, 1, 0, 0, 0, 0, 0, 0})
			} else {
				req, e := http.ReadRequest(bufio.NewReader(c))
				if e != nil || req.Method != "CONNECT" || req.Host != "example.com:443" {
					return
				}
				io.WriteString(c, "HTTP/1.1 200 OK\r\n\r\n")
			}
			b := make([]byte, 4)
			io.ReadFull(c, b)
			if string(b) == "ping" {
				io.WriteString(c, protocol)
			}
		}()
		serve := func() chan bool {
			done := make(chan bool)
			go func() {
				c, e := proxyListener.Accept()
				if e == nil {
					a.serve(c)
				}
				close(done)
			}()
			return done
		}
		done := serve()
		d, e := proxy.SOCKS5("tcp", proxyListener.Addr().String(), &proxy.Auth{User: protocol, Password: "client-password"}, proxy.Direct)
		must(e)
		c, e := d.Dial("tcp", "example.com:443")
		if e != nil {
			t.Fatal(e)
		}
		c.SetDeadline(time.Now().Add(3 * time.Second))
		io.WriteString(c, "ping")
		b := make([]byte, len(protocol))
		io.ReadFull(c, b)
		c.Close()
		<-done
		if string(b) != protocol {
			t.Fatal("wrong exit", string(b))
		}
		if a.Users[id].Used != int64(4+len(protocol)) {
			t.Fatal("wrong byte count")
		}
		l.Close()
		done = serve()
		if c, e = d.Dial("tcp", "example.com:443"); e == nil {
			c.Close()
			t.Fatal("unexpected fallback")
		}
		<-done
	}
	rows, e := a.history(0, time.Now().Unix()/3600+1)
	if e != nil || len(rows) != 2 {
		t.Fatal("history", rows, e)
	}
	for _, b := range rows {
		if b.Node != b.User || b.Up != 4 || b.Down != int64(len(b.User)) {
			t.Fatal(b)
		}
	}
}
func TestPrivateTargets(t *testing.T) {
	for i, s := range []string{"127.0.0.1", "10.0.0.1", "169.254.169.254", "::1", "::ffff:192.168.0.1"} {
		if _, e := dial(Node{}, "", net.JoinHostPort(s, strconv.Itoa(i+1)), 1); e == nil || e.Error() != "目标地址受限" {
			t.Fatal(s, e)
		}
	}
}

func TestCredentialCopy(t *testing.T) {
	dir := t.TempDir()
	a := openApp(dir)
	defer func() { a.db.Close() }()
	request := func(action, body string, want int) string {
		r := httptest.NewRequest("POST", "http://localhost/api/"+action, bytes.NewBufferString(body))
		r.Header.Set("Content-Type", "application/json")
		r.AddCookie(&http.Cookie{Name: "socksrouter_session", Value: "test"})
		w := httptest.NewRecorder()
		a.handler().ServeHTTP(w, r)
		if w.Code != want {
			t.Fatalf("%s: %d", action, w.Code)
		}
		return w.Body.String()
	}
	const id = `{"ID":1}`
	request("credentials", id, 401)
	a.sessions["test"] = time.Now().Add(time.Hour)
	request("user", `{"User":{"Name":"alice","Enabled":true},"Password":"pass@1:"}`, 200)
	if strings.Contains(request("state", "{}", 200), "pass@1:") {
		t.Fatal("state leaked password")
	}
	var b []byte
	must(a.db.QueryRow("SELECT body FROM config").Scan(&b))
	if !bytes.Contains(b, []byte("pass@1:")) || a.Hashes[1] != "" {
		t.Fatal("expected plaintext only")
	}
	a.db.Close()
	a = openApp(dir)
	a.sessions["test"] = time.Now().Add(time.Hour)
	request("user", `{"User":{"ID":1,"Name":"alice2","Enabled":true}}`, 200)
	got := request("credentials", id, 200)
	if !strings.Contains(got, "pass@1:") || !strings.Contains(got, "alice2") {
		t.Fatal("incorrect after restart and rename")
	}
	delete(a.Passwords, 1)
	request("credentials", id, 400)
	request("user", `{"User":{"ID":1,"Name":"alice2"},"Password":"changed"}`, 200)
	if !strings.Contains(request("credentials", id, 200), "changed") {
		t.Fatal("stale password")
	}
	request("deleteUser", id, 200)
	request("credentials", id, 400)
	if len(a.Passwords) != 0 {
		t.Fatal("leftover credential")
	}
}
