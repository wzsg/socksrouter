package main

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"strconv"
	"strings"
	"sync"
	"time"
)

type udpPool struct {
	First, Last           int
	Public, Bind, Trusted string
}

func loadPool() udpPool {
	l, h, ok := strings.Cut(env("UDP_PORTS", "20000-20499"), "-")
	first, e := strconv.Atoi(l)
	must(e)
	last, e := strconv.Atoi(h)
	must(e)
	if !ok || first < 1024 || last > 65535 || first > last || last-first >= 10000 {
		panic("invalid UDP_PORTS")
	}
	p := udpPool{first, last, env("UDP_PUBLIC_IP", "127.0.0.1"), env("UDP_BIND_IP", "127.0.0.1"), env("TRUSTED_PROXY_IP", "")}
	for _, ip := range []string{p.Public, p.Bind, p.Trusted} {
		if ip != "" {
			netip.MustParseAddr(ip)
		}
	}
	if netip.MustParseAddr(p.Public).IsUnspecified() {
		panic("UDP_PUBLIC_IP must be reachable")
	}
	return p
}
func (p udpPool) capacity() int { return p.Last - p.First + 1 }
func (p udpPool) listen() (*net.UDPConn, error) {
	size := p.capacity()
	start := int(binary.BigEndian.Uint32(random(4))) % size
	for i := 0; i < size; i++ {
		s, e := net.ListenUDP("udp", &net.UDPAddr{IP: net.ParseIP(p.Bind), Port: p.First + (start+i)%size})
		if e == nil {
			return s, nil
		}
	}
	return nil, errors.New("UDP 端口池不可用")
}

type packetRate struct {
	second int64
	count  int
}

func udpLimit(u User, s Settings) int {
	if u.MaxUDP > 0 {
		return u.MaxUDP
	}
	return s.UserUDP
}
func (a *App) permitPacket(v *Conn) bool {
	a.Lock()
	defer a.Unlock()
	now := time.Now().Unix()
	rate := a.rates[v.UID]
	if rate.second != now {
		rate = packetRate{second: now}
	}
	if rate.count >= a.Settings.PPS || v.stopped {
		v.Dropped++
		return false
	}
	rate.count++
	a.rates[v.UID] = rate
	return true
}
func (a *App) drop(v *Conn) { a.Lock(); v.Dropped++; a.Unlock() }

// Reserve a complete payload before writing. Never truncate a UDP packet to fit a quota.
func (a *App) sendUDP(v *Conn, up bool, payload int, send func() error) bool {
	a.Lock()
	u := a.Users[v.UID]
	if v.stopped || !usable(u) || !u.UDP || !a.Settings.UDP || u.Limit > 0 && u.Limit-u.Used < int64(payload) {
		v.Dropped++
		a.Unlock()
		return false
	}
	u.Used += int64(payload)
	a.Users[v.UID] = u
	a.Unlock()
	e := send()
	a.Lock()
	defer a.Unlock()
	u, exists := a.Users[v.UID]
	if e != nil {
		if exists && u.Used >= int64(payload) {
			u.Used -= int64(payload)
			a.Users[v.UID] = u
		}
		v.Dropped++
		return false
	}
	a.account(v, up, payload)
	if up {
		v.PacketsUp++
	} else {
		v.PacketsDown++
	}
	v.LastActive = time.Now()
	v.client.SetReadDeadline(v.LastActive.Add(time.Duration(a.Settings.UDPIdle) * time.Second))
	if !usable(u) {
		a.kick(v.UID, 0)
	}
	return true
}

type destination struct {
	addr netip.AddrPort
	last time.Time
}
type udpRelay struct {
	sync.Mutex
	client  netip.AddrPort
	targets map[endpoint]destination
}

func (r *udpRelay) resolve(ctx context.Context, t endpoint, via bool, own netip.Addr) (netip.AddrPort, bool) {
	r.Lock()
	if d, ok := r.targets[t]; ok && time.Since(d.last) < time.Minute {
		r.Unlock()
		return d.addr, true
	}
	for k, d := range r.targets {
		if time.Since(d.last) > 5*time.Minute {
			delete(r.targets, k)
		}
	}
	_, existing := r.targets[t]
	full := !existing && len(r.targets) >= 128
	r.Unlock()
	if full || !t.allowed(own) {
		return netip.AddrPort{}, false
	}
	if via {
		return netip.AddrPort{}, true
	}
	ctx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	ips, e := net.DefaultResolver.LookupNetIP(ctx, "ip", t.host)
	if e == nil {
		for _, ip := range ips {
			ip = ip.Unmap()
			if ip != own && public(ip) {
				return netip.AddrPortFrom(ip, t.port), true
			}
		}
	}
	return netip.AddrPort{}, false
}
func (r *udpRelay) recipient(src netip.AddrPort, t endpoint, via bool) netip.AddrPort {
	r.Lock()
	defer r.Unlock()
	for dest, d := range r.targets {
		if time.Since(d.last) > 5*time.Minute {
			continue
		}
		if !via && d.addr == src {
			return r.client
		}
		if via && dest.port == t.port {
			// A connected upstream socket pins the sender. Remote DNS may return an IP in place of the requested domain.
			if _, err := netip.ParseAddr(dest.host); err != nil || dest == t {
				return r.client
			}
		}
	}
	return netip.AddrPort{}
}
func (a *App) associate(v *Conn, n Node, pw string, s Settings, reply func(byte)) {
	ip, e := netip.ParseAddr(v.Source)
	if e != nil {
		reply(2)
		return
	}
	ip = ip.Unmap()
	own := netip.MustParseAddr(a.pool.Public).Unmap()
	if ip.Is4() != own.Is4() {
		reply(8)
		return
	}
	_, portText, _ := net.SplitHostPort(v.Target)
	requested, _ := strconv.Atoi(portText)
	front, e := a.pool.listen()
	if e != nil {
		reply(1)
		return
	}
	defer front.Close()
	var ctrl net.Conn
	var out *net.UDPConn
	via := n.ID != 0
	if via {
		v.client.SetDeadline(time.Now().Add(time.Duration(s.Timeout+1) * time.Second))
		ctrl, out, e = upstreamUDP(n, pw, time.Duration(s.Timeout)*time.Second)
		// Never change an established route. Direct fallback requires two explicit permissions.
		if e != nil && s.AllowUDPFallback {
			a.Lock()
			user := a.Users[v.UID]
			if !v.stopped && a.Settings.AllowUDPFallback && user.UDPFallback && user.Node == n.ID {
				v.Fallback = true
				v.Exit = "本机直连"
				v.NodeID = 0
				via = false
				a.event("代理", v.User+" · "+n.Name+" UDP 握手失败，按授权改用本机直连")
			}
			a.Unlock()
			if !via {
				out, e = net.ListenUDP("udp", nil)
			}
		}
	} else {
		out, e = net.ListenUDP("udp", nil)
	}
	if e != nil {
		a.Lock()
		a.event("代理", v.User+" · "+v.Exit+" UDP "+e.Error())
		a.Unlock()
		reply(5)
		return
	}
	defer out.Close()
	if via {
		defer ctrl.Close()
	}
	port := front.LocalAddr().(*net.UDPAddr).Port
	a.Lock()
	if v.stopped {
		a.Unlock()
		return
	}
	v.RelayPort = port
	v.LastActive = time.Now()
	v.Target = "多目标"
	v.remote = out
	a.Unlock()
	h := header(own, uint16(port))
	h[0] = 5
	if _, e = v.client.Write(h); e != nil {
		return
	}
	v.client.SetDeadline(time.Now().Add(time.Duration(s.UDPIdle) * time.Second))
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	r := udpRelay{targets: make(map[endpoint]destination)}
	var wg sync.WaitGroup
	watch := func(c net.Conn) { var b [1]byte; c.Read(b[:]); cancel() }
	wg.Go(func() { watch(v.client) })
	if via {
		wg.Go(func() { watch(ctrl) })
	}
	wg.Go(func() {
		defer cancel()
		buf := make([]byte, 65536)
		for {
			size, from, err := front.ReadFromUDPAddrPort(buf)
			if err != nil {
				return
			}
			from = netip.AddrPortFrom(from.Addr().Unmap(), from.Port())
			if from.Addr() != ip || requested != 0 && int(from.Port()) != requested {
				a.drop(v)
				continue
			}
			if !a.permitPacket(v) {
				continue
			}
			t, data, err := unpack(buf[:size])
			if err != nil {
				a.drop(v)
				continue
			}
			dest, ok := r.resolve(ctx, t, via, own)
			if !ok || ctx.Err() != nil {
				a.drop(v)
				continue
			}
			if requested == 0 {
				requested = int(from.Port())
			}
			r.Lock()
			r.client = from
			_, known := r.targets[t]
			r.targets[t] = destination{dest, time.Now()}
			r.Unlock()
			a.Lock()
			v.ClientPort = requested
			if !known {
				v.Recent = append([]string{t.String()}, v.Recent[:min(9, len(v.Recent))]...)
			}
			a.Unlock()
			a.sendUDP(v, true, len(data), func() error {
				var err error
				if via {
					_, err = out.Write(buf[:size])
				} else {
					_, err = out.WriteToUDPAddrPort(data, dest)
				}
				return err
			})
		}
	})
	wg.Go(func() {
		defer cancel()
		buf := make([]byte, 65536)
		for {
			size, from, err := out.ReadFromUDPAddrPort(buf)
			if err != nil {
				return
			}
			if !a.permitPacket(v) {
				continue
			}
			from = netip.AddrPortFrom(from.Addr().Unmap(), from.Port())
			var t endpoint
			packet := buf[:size]
			data := packet
			if via {
				t, data, err = unpack(packet)
				if err != nil {
					a.drop(v)
					continue
				}
			} else {
				packet = append(header(from.Addr(), from.Port()), data...)
			}
			client := r.recipient(from, t, via)
			if !client.IsValid() || len(packet) > 65507 {
				a.drop(v)
				continue
			}
			a.sendUDP(v, false, len(data), func() error { _, err := front.WriteToUDPAddrPort(packet, client); return err })
		}
	})
	<-ctx.Done()
	a.Lock()
	v.stopped = true
	a.Unlock()
	front.Close()
	out.Close()
	v.client.Close()
	if via {
		ctrl.Close()
	}
	wg.Wait()
}

func (a *App) udpInfo() string {
	return fmt.Sprintf("%s · UDP %d–%d", a.pool.Public, a.pool.First, a.pool.Last)
}
