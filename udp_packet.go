package main

import (
	"bytes"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"net/netip"
	"strconv"
	"strings"
)

var invalidPacket = errors.New("无效的 SOCKS5 UDP 报文")

// Only invoked for a trusted TCP peer. Require PROXY v2, PROXY command and STREAM.
func proxySource(r io.Reader) (netip.Addr, error) {
	var h [16]byte
	if _, err := io.ReadFull(r, h[:]); err != nil || string(h[:12]) != "\r\n\r\n\x00\r\nQUIT\n" || h[12] != 0x21 {
		return netip.Addr{}, invalidPacket
	}
	size := int(binary.BigEndian.Uint16(h[14:]))
	n := map[byte]int{0x11: 4, 0x21: 16}[h[13]]
	if n == 0 || size < 2*n+4 || size > 4096 {
		return netip.Addr{}, invalidPacket
	}
	b := make([]byte, size)
	if _, e := io.ReadFull(r, b); e != nil {
		return netip.Addr{}, e
	}
	ip, _ := netip.AddrFromSlice(b[:n])
	return ip.Unmap(), nil
}

type endpoint struct {
	host string
	port uint16
}

func (t endpoint) String() string { return net.JoinHostPort(t.host, strconv.Itoa(int(t.port))) }

func readEndpoint(r io.Reader) (endpoint, error) {
	var h [2]byte
	if _, e := io.ReadFull(r, h[:1]); e != nil {
		return endpoint{}, e
	}
	typ := h[0]
	n := map[byte]int{1: 4, 4: 16}[typ]
	if typ == 3 {
		if _, e := io.ReadFull(r, h[:1]); e != nil {
			return endpoint{}, e
		}
		n = int(h[0])
	}
	if n == 0 {
		return endpoint{}, invalidPacket
	}
	b := make([]byte, n)
	if _, e := io.ReadFull(r, b); e != nil {
		return endpoint{}, e
	}
	host := string(b)
	if typ != 3 {
		host = net.IP(b).String()
	}
	if _, e := io.ReadFull(r, h[:]); e != nil {
		return endpoint{}, e
	}
	port := binary.BigEndian.Uint16(h[:])
	if !validHost(host) || port == 0 {
		return endpoint{}, invalidPacket
	}
	return endpoint{host, port}, nil
}
func unpack(b []byte) (endpoint, []byte, error) {
	if len(b) < 7 || len(b) > 65507 || b[0] != 0 || b[1] != 0 || b[2] != 0 {
		return endpoint{}, nil, invalidPacket
	}
	r := bytes.NewReader(b[3:])
	t, e := readEndpoint(r)
	return t, b[len(b)-r.Len():], e
}
func header(ip netip.Addr, port uint16) []byte {
	ip = ip.Unmap()
	typ := byte(1)
	if ip.Is6() {
		typ = 4
	}
	return binary.BigEndian.AppendUint16(append([]byte{0, 0, 0, typ}, ip.AsSlice()...), port)
}
func (t endpoint) allowed(own netip.Addr) bool {
	if ip, e := netip.ParseAddr(t.host); e == nil {
		return ip.Unmap() != own && public(ip)
	}
	return !strings.EqualFold(strings.TrimSuffix(t.host, "."), "localhost")
}
