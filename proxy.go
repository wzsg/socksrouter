package main

import (
	"bufio"
	"context"
	"crypto/subtle"
	"encoding/binary"
	"errors"
	"fmt"
	"golang.org/x/net/proxy"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"time"
)

func usable(u User) bool {
	return u.Enabled && (u.Expires == "" || u.Expires >= time.Now().Format(time.DateOnly)) && (u.Limit == 0 || u.Used < u.Limit)
}
func (a *App) kick(uid, id int) {
	for _, c := range a.live {
		if (uid == 0 || uid == c.UID) && (id == 0 || id == c.ID) {
			c.client.Close()
			if c.remote != nil {
				c.remote.Close()
			}
		}
	}
}
func field(c net.Conn) string {
	var n [1]byte
	if _, e := io.ReadFull(c, n[:]); e != nil {
		return ""
	}
	b := make([]byte, n[0])
	if _, e := io.ReadFull(c, b); e != nil {
		return ""
	}
	return string(b)
}

// Old accounts keep working until the administrator supplies a password again.
func (a *App) storedCredential(id int) string {
	if p := a.Passwords[id]; p != "" {
		return "P" + p
	}
	return "H" + a.Hashes[id]
}
func (a *App) authenticate(c net.Conn, ip string) (int, string) {
	var h [2]byte
	if _, e := io.ReadFull(c, h[:]); e != nil || h[0] != 5 {
		return 0, ""
	}
	methods := make([]byte, h[1])
	if _, e := io.ReadFull(c, methods); e != nil {
		return 0, ""
	}
	if !strings.ContainsRune(string(methods), 2) {
		c.Write([]byte{5, 255})
		return 0, ""
	}
	c.Write([]byte{5, 2})
	if _, e := io.ReadFull(c, h[:1]); e != nil || h[0] != 1 {
		return 0, ""
	}
	name, p := field(c), field(c)
	a.Lock()
	key := "proxy" + ip
	var id int
	if a.attempts[key] < 15 && p != "" {
		for _, u := range a.Users {
			if u.Name == name && usable(u) {
				id = u.ID
				break
			}
		}
	}
	credential := a.storedCredential(id)
	a.Unlock()
	ok := id != 0 && subtle.ConstantTimeCompare([]byte(p), []byte(credential[1:])) == 1
	if id != 0 && credential[0] == 'H' {
		ok = check(p, credential[1:])
	}
	a.Lock()
	if !ok {
		a.attempts[key]++
		a.event("认证", "代理认证失败 · "+ip)
	} else {
		delete(a.attempts, key)
	}
	a.Unlock()
	if !ok {
		c.Write([]byte{1, 1})
		return 0, ""
	}
	c.Write([]byte{1, 0})
	return id, credential
}
func address(c net.Conn) (string, byte) {
	var h [4]byte
	if _, e := io.ReadFull(c, h[:]); e != nil || h[0] != 5 || h[2] != 0 {
		return "", 1
	}
	if h[1] != 1 {
		return "", 7
	}
	var host string
	switch h[3] {
	case 1, 4:
		b := make(net.IP, map[byte]int{1: 4, 4: 16}[h[3]])
		if _, e := io.ReadFull(c, b); e != nil {
			return "", 1
		}
		host = b.String()
	case 3:
		host = field(c)
	default:
		return "", 8
	}
	if !validHost(host) {
		return "", 2
	}
	if _, e := io.ReadFull(c, h[:2]); e != nil {
		return "", 1
	}
	port := binary.BigEndian.Uint16(h[:2])
	if port == 0 {
		return "", 2
	}
	return net.JoinHostPort(host, strconv.Itoa(int(port))), 0
}
func validHost(s string) bool {
	if net.ParseIP(s) != nil {
		return true
	}
	if len(s) == 0 || len(s) > 253 {
		return false
	}
	for _, r := range s {
		if !(r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || strings.ContainsRune(".-_", r)) {
			return false
		}
	}
	return true
}
func public(ip netip.Addr) bool {
	ip = ip.Unmap()
	if !ip.IsGlobalUnicast() || ip.IsPrivate() || ip.IsLoopback() || ip.IsLinkLocalUnicast() {
		return false
	}
	for _, s := range []string{"100.64.0.0/10", "0.0.0.0/8", "198.18.0.0/15", "64:ff9b::/96", "2002::/16", "168.63.129.16/32"} {
		if netip.MustParsePrefix(s).Contains(ip) {
			return false
		}
	}
	addrs, _ := net.InterfaceAddrs()
	for _, v := range addrs {
		if p, e := netip.ParsePrefix(v.String()); e == nil && p.Addr().Unmap() == ip {
			return false
		}
	}
	return true
}

type tunnel struct {
	net.Conn
	r *bufio.Reader
}

func (t *tunnel) Read(p []byte) (int, error) { return t.r.Read(p) }
func (t *tunnel) CloseWrite() error          { return t.Conn.(*net.TCPConn).CloseWrite() }
func dial(n Node, password, target string, timeout int) (net.Conn, error) {
	ctx, cancel := context.WithTimeout(context.Background(), time.Duration(timeout)*time.Second)
	defer cancel()
	h, p, e := net.SplitHostPort(target)
	if e != nil {
		return nil, e
	}
	denied := errors.New("目标地址受限")
	if ip, e := netip.ParseAddr(h); e == nil && !public(ip) || strings.EqualFold(strings.TrimSuffix(h, "."), "localhost") {
		return nil, denied
	}
	d := &net.Dialer{}
	if n.ID == 0 {
		ips, e := net.DefaultResolver.LookupNetIP(ctx, "ip", h)
		if e != nil {
			return nil, e
		}
		for _, ip := range ips {
			if !public(ip) {
				continue
			}
			c, err := d.DialContext(ctx, "tcp", net.JoinHostPort(ip.String(), p))
			if err == nil {
				return c, nil
			}
			e = err
		}
		if e != nil {
			return nil, e
		}
		return nil, denied
	}
	if !n.Enabled {
		return nil, errors.New("节点已禁用")
	}
	addr := net.JoinHostPort(n.Host, strconv.Itoa(n.Port))
	if n.Protocol == "SOCKS5" {
		var auth *proxy.Auth
		if n.Login != "" {
			auth = &proxy.Auth{User: n.Login, Password: password}
		}
		up, e := proxy.SOCKS5("tcp", addr, auth, d)
		if e != nil {
			return nil, e
		}
		return up.(proxy.ContextDialer).DialContext(ctx, "tcp", target)
	}
	c, e := d.DialContext(ctx, "tcp", addr)
	if e != nil {
		return nil, e
	}
	deadline, _ := ctx.Deadline()
	c.SetDeadline(deadline)
	req := &http.Request{Method: "CONNECT", Host: target, URL: &url.URL{Opaque: target}, Header: http.Header{}}
	if n.Login != "" {
		req.Header.Set("Proxy-Authorization", "Basic "+base64Basic(n.Login, password))
	}
	if e = req.Write(c); e != nil {
		c.Close()
		return nil, e
	}
	r := bufio.NewReader(c)
	resp, e := http.ReadResponse(r, req)
	if e != nil {
		c.Close()
		return nil, e
	}
	if resp.StatusCode != 200 {
		c.Close()
		return nil, fmt.Errorf("HTTP %d", resp.StatusCode)
	}
	c.SetDeadline(time.Time{})
	return &tunnel{c, r}, nil
}
func base64Basic(login, p string) string {
	return enc.WithPadding('=').EncodeToString([]byte(login + ":" + p))
}
func (a *App) serve(c net.Conn) {
	defer c.Close()
	c.SetDeadline(time.Now().Add(15 * time.Second))
	ip, _, _ := net.SplitHostPort(c.RemoteAddr().String())
	uid, credential := a.authenticate(c, ip)
	if uid == 0 {
		return
	}
	reply := func(code byte) { c.Write([]byte{5, code, 0, 1, 0, 0, 0, 0, 0, 0}) }
	target, code := address(c)
	if code != 0 {
		reply(code)
		return
	}
	a.Lock()
	u := a.Users[uid]
	n := a.Nodes[u.Node]
	pw, e := a.secret(u.Node)
	s := a.Settings
	total := 0
	for _, v := range a.live {
		if v.UID == uid {
			total++
		}
	}
	if !usable(u) || credential != a.storedCredential(uid) || e != nil || u.Node != 0 && n.ID == 0 || u.Max > 0 && total >= u.Max || len(a.live) >= s.Max {
		a.Unlock()
		reply(2)
		return
	}
	a.seq++
	name := n.Name
	if u.Node == 0 {
		name = "本机直连"
	}
	v := &Conn{ID: a.seq, UID: uid, NodeID: u.Node, User: u.Name, Exit: name, Source: ip, Target: target, Start: time.Now(), client: c}
	a.live[v.ID] = v
	a.Unlock()
	defer func() {
		a.Lock()
		delete(a.live, v.ID)
		if s.LogTargets {
			a.event("连接", u.Name+" → "+target+" · "+name)
		}
		a.Unlock()
	}()
	remote, e := dial(n, pw, target, s.Timeout)
	if e != nil {
		reply(5)
		a.Lock()
		a.event("代理", u.Name+" · "+name+" 连接失败")
		a.Unlock()
		return
	}
	defer remote.Close()
	a.Lock()
	v.remote = remote
	a.Unlock()
	reply(0)
	idle := time.Duration(s.Idle) * time.Second
	touch := func() { t := time.Now().Add(idle); c.SetDeadline(t); remote.SetDeadline(t) }
	touch()
	done := make(chan bool, 2)
	copyData := func(dst, src net.Conn, up bool) {
		buf := make([]byte, 32768)
		for {
			size, err := src.Read(buf)
			if size > 0 {
				touch()
				a.Lock()
				user := a.Users[uid]
				if !usable(user) {
					a.Unlock()
					break
				}
				if user.Limit > 0 {
					size = min(size, int(user.Limit-user.Used))
				}
				user.Used += int64(size)
				a.Users[uid] = user
				a.Unlock()
				wrote, we := dst.Write(buf[:size])
				a.Lock()
				user, exists := a.Users[uid]
				if exists && user.Used >= int64(size-wrote) {
					user.Used -= int64(size - wrote)
					a.Users[uid] = user
				}
				k := Key{time.Now().Unix() / 3600, u.Name, name}
				b := a.pending[k]
				if up {
					b.Up += int64(wrote)
					v.Up += int64(wrote)
					a.total.Up += int64(wrote)
				} else {
					b.Down += int64(wrote)
					v.Down += int64(wrote)
					a.total.Down += int64(wrote)
				}
				a.pending[k] = b
				if !usable(user) {
					a.kick(uid, 0)
				}
				a.Unlock()
				if we != nil {
					break
				}
			}
			if err == io.EOF {
				if h, ok := dst.(interface{ CloseWrite() error }); ok {
					h.CloseWrite()
					done <- true
					return
				}
			}
			if err != nil {
				break
			}
		}
		done <- false
	}
	go copyData(remote, c, true)
	go copyData(c, remote, false)
	if !<-done {
		c.Close()
		remote.Close()
	}
	<-done
}
