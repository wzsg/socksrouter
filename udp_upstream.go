package main

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"strconv"
	"time"

	"golang.org/x/net/dns/dnsmessage"
)

// The TCP connection owns the lifetime of the upstream UDP association.
func upstreamUDP(n Node, pw string, timeout time.Duration) (net.Conn, *net.UDPConn, error) {
	if !n.Enabled || !n.UDP || n.Protocol != "SOCKS5" {
		return nil, nil, errors.New("节点未启用 SOCKS5 UDP")
	}
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	deadline, _ := ctx.Deadline()
	d := net.Dialer{}
	c, e := d.DialContext(ctx, "tcp", net.JoinHostPort(n.Host, strconv.Itoa(n.Port)))
	if e != nil {
		return nil, nil, errors.New("无法连接上游 TCP")
	}
	success := false
	defer func() {
		if !success {
			c.Close()
		}
	}()
	c.SetDeadline(deadline)
	method := byte(0)
	if n.Login != "" {
		method = 2
	}
	var h [3]byte
	exchange := func(req, expected []byte) bool {
		if _, err := c.Write(req); err != nil {
			return false
		}
		_, err := io.ReadFull(c, h[:len(expected)])
		return err == nil && string(h[:len(expected)]) == string(expected)
	}
	if !exchange([]byte{5, 1, method}, []byte{5, method}) {
		return nil, nil, errors.New("上游不接受当前认证方式")
	}
	if method == 2 {
		b := append([]byte{1, byte(len(n.Login))}, n.Login...)
		b = append(b, byte(len(pw)))
		b = append(b, pw...)
		if !exchange(b, []byte{1, 0}) {
			return nil, nil, errors.New("上游用户名或密码错误")
		}
	}
	if _, e = c.Write([]byte{5, 3, 0, 1, 0, 0, 0, 0, 0, 0}); e != nil {
		return nil, nil, e
	}
	if _, e = io.ReadFull(c, h[:]); e != nil || h[0] != 5 || h[2] != 0 {
		return nil, nil, errors.New("上游 UDP 握手超时或无响应")
	}
	if h[1] != 0 {
		return nil, nil, fmt.Errorf("上游拒绝 UDP ASSOCIATE（%d）", h[1])
	}
	relay, e := readEndpoint(c)
	if e != nil {
		return nil, nil, errors.New("上游中继地址无效")
	}
	peer := c.RemoteAddr().(*net.TCPAddr).AddrPort().Addr().Unmap()
	ip, _ := netip.ParseAddr(relay.host)
	switch n.RelayMode {
	case "peer":
		relay.host = peer.String()
	case "manual":
		relay.host = n.RelayHost
	default:
		if ip.IsUnspecified() {
			relay.host = peer.String()
		}
	}
	addresses, e := net.DefaultResolver.LookupNetIP(ctx, "ip", relay.host)
	if e != nil || len(addresses) == 0 {
		return nil, nil, errors.New("无法解析 UDP 中继地址")
	}
	ip = addresses[0].Unmap()
	if ip != peer && !public(ip) {
		return nil, nil, errors.New("拒绝上游返回的非公开中继地址")
	}
	sock, e := net.DialUDP("udp", nil, net.UDPAddrFromAddrPort(netip.AddrPortFrom(ip, relay.port)))
	if e != nil {
		return nil, nil, e
	}
	c.SetDeadline(time.Time{})
	success = true
	return c, sock, nil
}

func testUDP(n Node, pw string, seconds int) error {
	deadline := time.Now().Add(time.Duration(seconds) * time.Second)
	c, u, e := upstreamUDP(n, pw, time.Until(deadline))
	if e != nil {
		return e
	}
	defer c.Close()
	defer u.Close()
	u.SetDeadline(deadline)
	id := binary.BigEndian.Uint16(random(2))
	question := dnsmessage.Question{Name: dnsmessage.MustNewName("example.com."), Type: dnsmessage.TypeA, Class: dnsmessage.ClassINET}
	msg := dnsmessage.Message{Header: dnsmessage.Header{ID: id, RecursionDesired: true}, Questions: []dnsmessage.Question{question}}
	b, e := msg.Pack()
	if e != nil {
		return e
	}
	if _, e = u.Write(append(header(netip.MustParseAddr("1.1.1.1"), 53), b...)); e != nil {
		return e
	}
	data := make([]byte, 4096)
	size, e := u.Read(data)
	if e != nil {
		return errors.New("UDP 检测未收到响应，请检查中继及 1.1.1.1:53 可达性")
	}
	src, payload, e := unpack(data[:size])
	var answer dnsmessage.Message
	if e != nil || src != (endpoint{"1.1.1.1", 53}) || answer.Unpack(payload) != nil || answer.ID != id || !answer.Response || answer.RCode != dnsmessage.RCodeSuccess || len(answer.Questions) != 1 || answer.Questions[0] != question || len(answer.Answers) == 0 {
		return errors.New("UDP 检测的 DNS 响应无效")
	}
	return nil
}
