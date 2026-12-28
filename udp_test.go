package main

import (
	"bytes"
	"encoding/binary"
	"io"
	"net"
	"net/netip"
	"os"
	"testing"
	"time"
)

func TestPacket(t *testing.T) {
	for _, ip := range []string{"8.8.8.8", "2001:4860:4860::8888"} {
		b := append(header(netip.MustParseAddr(ip), 53), 1, 2)
		addr, p, e := unpack(b)
		if e != nil || addr.host != ip || addr.port != 53 || len(p) != 2 {
			t.Fatal(addr, e)
		}
		for i := 0; i < len(b)-2; i++ {
			if _, _, e := unpack(b[:i]); e == nil {
				t.Fatal("truncated packet accepted")
			}
		}
		b[2] = 1
		if _, _, e := unpack(b); e == nil {
			t.Fatal("fragment accepted")
		}
	}
	h := append([]byte("\r\n\r\n\x00\r\nQUIT\n"), 33, 17, 0, 12, 203, 0, 113, 2, 10, 0, 0, 2, 1, 2, 3, 4)
	if ip, e := proxySource(bytes.NewReader(h)); e != nil || ip.String() != "203.0.113.2" {
		t.Fatal(ip, e)
	}
	h[12] = 32
	if _, e := proxySource(bytes.NewReader(h)); e == nil {
		t.Fatal("invalid PROXY command")
	}
}

func fixture(t *testing.T) *App {
	t.Helper()
	a := openApp(t.TempDir())
	t.Cleanup(func() { a.db.Close() })
	a.pool = udpPool{First: 21100, Last: 21130, Public: "127.0.0.1", Bind: "127.0.0.1"}
	a.Settings.UDP = true
	a.Settings.MaxUDP = 20
	a.Users[1] = User{ID: 1, Name: "client", Enabled: true, UDP: true}
	a.Passwords[1] = "pw"
	return a
}
func server(t *testing.T, a *App) Node {
	t.Helper()
	l := listen(t)
	done := make(chan struct{})
	go func() {
		defer close(done)
		for {
			c, e := l.Accept()
			if e != nil {
				return
			}
			go a.serve(c)
		}
	}()
	t.Cleanup(func() {
		l.Close()
		<-done
		a.Lock()
		a.kick(0, 0)
		a.Unlock()
		waitLive(t, a, 0)
	})
	return Node{ID: 9, Host: "127.0.0.1", Port: l.Addr().(*net.TCPAddr).Port, Login: "client", Protocol: "SOCKS5", Enabled: true, UDP: true, Name: "upstream"}
}
func waitLive(t *testing.T, a *App, n int) {
	t.Helper()
	for range 200 {
		a.Lock()
		count := len(a.live)
		a.Unlock()
		if count == n {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatal("unexpected live session count")
}
func connectUDP(t *testing.T, n Node) (net.Conn, *net.UDPConn) {
	t.Helper()
	c, u, e := upstreamUDP(n, "pw", 3*time.Second)
	if e != nil {
		t.Fatal(e)
	}
	t.Cleanup(func() { u.Close(); c.Close() })
	return c, u
}
func TestUDPPolicy(t *testing.T) {
	a := fixture(t)
	n := server(t, a)
	deny := func() {
		t.Helper()
		c, u, e := upstreamUDP(n, "pw", time.Second)
		if e == nil {
			c.Close()
			u.Close()
			t.Fatal("unexpected association")
		}
	}
	edit := func(f func(*User)) { a.Lock(); defer a.Unlock(); u := a.Users[1]; f(&u); a.Users[1] = u }
	edit(func(u *User) { u.UDP = false })
	deny()
	edit(func(u *User) { u.UDP = true; u.Node = 2 })
	a.Lock()
	a.Nodes[2] = Node{ID: 2, Enabled: true, Protocol: "HTTP"}
	a.Unlock()
	deny()
	a.Lock()
	a.Nodes[2] = Node{ID: 2, Enabled: true, UDP: true, Protocol: "SOCKS5", Host: "127.0.0.1", Port: 1}
	a.Unlock()
	deny()
	waitLive(t, a, 0)
	edit(func(u *User) { u.Node = 0; u.MaxUDP = 1 })
	c, u := connectUDP(t, n)
	deny()
	b := append(header(netip.MustParseAddr("127.0.0.1"), 53), 1)
	u.Write(b)
	b[2] = 1
	u.Write(b)
	time.Sleep(80 * time.Millisecond)
	a.Lock()
	for _, v := range a.live {
		if v.Dropped != 2 || v.Up != 0 {
			t.Errorf("invalid datagrams: %d drops, %d bytes", v.Dropped, v.Up)
		}
	}
	a.kick(1, 0)
	a.Unlock()
	c.SetDeadline(time.Now().Add(time.Second))
	if _, e := c.Read(b); e != io.EOF {
		t.Fatal(e)
	}
	waitLive(t, a, 0)
}

func TestUDPTwoUsers(t *testing.T) {
	a := fixture(t)
	// Independent authenticated SOCKS endpoint returning the same UDP envelope.
	l := listen(t)
	sock, e := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	must(e)
	defer sock.Close()
	go func() {
		b := make([]byte, 2048)
		for {
			size, src, e := sock.ReadFromUDP(b)
			if e != nil {
				return
			}
			sock.WriteToUDP(b[:size], src)
		}
	}()
	go func() {
		for {
			c, e := l.Accept()
			if e != nil {
				return
			}
			go func() {
				defer c.Close()
				c.SetDeadline(time.Now().Add(8 * time.Second))
				b := make([]byte, 10)
				io.ReadFull(c, b[:3])
				c.Write([]byte{5, 2})
				io.ReadFull(c, b[:1])
				if field(c) != "remote" || field(c) != "secret" {
					return
				}
				c.Write([]byte{1, 0})
				if _, e := io.ReadFull(c, b); e != nil || b[1] != 3 {
					return
				}
				b[1] = 0
				binary.BigEndian.PutUint16(b[8:], uint16(sock.LocalAddr().(*net.UDPAddr).Port))
				c.Write(b)
				c.Read(b)
			}()
		}
	}()
	a.Nodes[2] = Node{ID: 2, Host: "127.0.0.1", Port: l.Addr().(*net.TCPAddr).Port, Name: "remote", Login: "remote", Enabled: true, UDP: true, Protocol: "SOCKS5"}
	a.Secrets[2] = enc.EncodeToString(a.box.Seal(nil, nil, []byte("secret"), []byte("2")))
	a.Users[1] = User{ID: 1, Name: "client", Node: 2, Enabled: true, UDP: true}
	a.Users[3] = User{ID: 3, Name: "other", Node: 2, Enabled: true, UDP: true, Limit: 8}
	a.Passwords[3] = "pw"
	n := server(t, a)
	c1, u1 := connectUDP(t, n)
	n.Login = "other"
	_, u2 := connectUDP(t, n)
	if u1.RemoteAddr().String() == u2.RemoteAddr().String() {
		t.Fatal("shared UDP port")
	}
	a.Lock()
	a.pool.First = u1.RemoteAddr().(*net.UDPAddr).Port
	a.pool.Last = a.pool.First
	a.Unlock()
	if _, _, e := upstreamUDP(n, "pw", time.Second); e == nil {
		t.Fatal("port pool exhausted")
	}
	packet := append(header(netip.MustParseAddr("1.1.1.1"), 53), "test"...)
	for _, s := range []*net.UDPConn{u1, u2} {
		s.SetDeadline(time.Now().Add(time.Second))
		s.Write(packet)
		b := make([]byte, 100)
		size, e := s.Read(b)
		if e != nil || !bytes.Equal(b[:size], packet) {
			t.Fatal(e)
		}
	}
	waitLive(t, a, 1)
	other, e := net.DialUDP("udp4", nil, u1.RemoteAddr().(*net.UDPAddr))
	must(e)
	defer other.Close()
	other.SetDeadline(time.Now().Add(100 * time.Millisecond))
	other.Write(packet)
	if _, e := other.Read(make([]byte, 64)); e == nil {
		t.Fatal("foreign port accepted")
	}
	c1.Close()
	waitLive(t, a, 0)
	a.Lock()
	defer a.Unlock()
	if a.Users[1].Used != 8 || a.Users[3].Used != 8 {
		t.Fatal("quota")
	}
	a.account(&Conn{Protocol: "TCP", User: "client", Exit: "remote"}, true, 7)
	rows, e := a.history(0, time.Now().Unix()/3600+1)
	if e != nil || len(rows) != 3 || a.today("UDP") != (Count{8, 8}) || a.today("TCP").Up != 7 {
		t.Fatal(rows, e)
	}
}

// Optional integration test using the public DNS probe configured in the UI.
func TestUDPDNS(t *testing.T) {
	if os.Getenv("TEST_DNS") != "1" {
		t.Skip("set TEST_DNS=1 to use external DNS")
	}
	direct := fixture(t)
	upstream := server(t, direct)
	if e := testUDP(upstream, "pw", 5); e != nil {
		t.Fatal("direct", e)
	}
	a := fixture(t)
	u := a.Users[1]
	u.Node = 9
	a.Users[1] = u
	a.Nodes[9] = upstream
	a.Secrets[9] = enc.EncodeToString(a.box.Seal(nil, nil, []byte("pw"), []byte("9")))
	if e := testUDP(server(t, a), "pw", 5); e != nil {
		t.Fatal("chained", e)
	}
}

func TestFallbackRequiresBothPermissions(t *testing.T) {
	a := fixture(t)
	n := server(t, a)
	a.Lock()
	a.Nodes[2] = Node{ID: 2, Enabled: true, UDP: true, Protocol: "SOCKS5", Host: "127.0.0.1", Port: 1}
	u := a.Users[1]
	u.Node = 2
	a.Users[1] = u
	a.Settings.AllowUDPFallback = true
	a.Unlock()
	if _, _, err := upstreamUDP(n, "pw", time.Second); err == nil {
		t.Fatal("unexpected direct exit")
	}
	waitLive(t, a, 0)
	a.Lock()
	u.UDPFallback = true
	a.Users[1] = u
	a.Unlock()
	c, _ := connectUDP(t, n)
	a.Lock()
	for _, v := range a.live {
		if !v.Fallback || v.NodeID != 0 {
			t.Error("missing fallback attribution")
		}
	}
	a.Unlock()
	c.Close()
}
