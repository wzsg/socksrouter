package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"strconv"
	"strings"
	"time"
)

type ExitCheck struct {
	ExitIP, CountryCode, Country, CheckError string
	CheckedAt                                time.Time
	LatencyMS                                int64
}

func parseProxyLine(line string) (string, int, string, string, error) {
	bad := errors.New("格式应为 主机:端口:用户名:密码")
	line = strings.TrimSpace(line)
	if strings.ContainsAny(line, "\r\n\x00") {
		return "", 0, "", "", bad
	}
	var host, tail string
	if strings.HasPrefix(line, "[") {
		host, tail, _ = strings.Cut(line[1:], "]:")
		if net.ParseIP(host) == nil {
			return "", 0, "", "", bad
		}
	} else {
		host, tail, _ = strings.Cut(line, ":")
	}
	parts := strings.SplitN(tail, ":", 3)
	if !validHost(host) || len(parts) != 3 || (parts[1] == "") != (parts[2] == "") || len(parts[1]) > 255 || len(parts[2]) > 255 {
		return "", 0, "", "", bad
	}
	port, e := strconv.ParseUint(parts[0], 10, 16)
	if e != nil || port == 0 {
		return "", 0, "", "", errors.New("端口应为 1–65535")
	}
	return host, int(port), parts[1], parts[2], nil
}

func readExit(resp *http.Response) (ExitCheck, error) {
	if resp.StatusCode == 429 {
		return ExitCheck{}, errors.New("IP2Location 免费查询额度已用尽")
	}
	if resp.StatusCode != 200 {
		return ExitCheck{}, fmt.Errorf("IP2Location 返回 HTTP %d", resp.StatusCode)
	}
	var body struct {
		IP   string `json:"ip"`
		Code string `json:"country_code"`
		Name string `json:"country_name"`
	}
	if json.NewDecoder(io.LimitReader(resp.Body, 32768)).Decode(&body) != nil {
		return ExitCheck{}, errors.New("IP2Location 响应格式错误")
	}
	ip, e := netip.ParseAddr(body.IP)
	if e != nil || !ip.IsGlobalUnicast() || ip.IsPrivate() {
		return ExitCheck{}, errors.New("IP2Location 未返回有效出口 IP")
	}
	result := ExitCheck{ExitIP: ip.Unmap().String()}
	if len(body.Code) == 2 && body.Code[0] >= 'A' && body.Code[0] <= 'Z' && body.Code[1] >= 'A' && body.Code[1] <= 'Z' && body.Name != "" && body.Name != "-" {
		result.CountryCode = body.Code
		result.Country = body.Name
	}
	return result, nil
}

// A dedicated transport prevents connection reuse across upstreams. Never retry directly.
func probeExit(ctx context.Context, n Node, pw string, timeout int) (result ExitCheck) {
	start := time.Now()
	defer func() { result.CheckedAt = time.Now().UTC(); result.LatencyMS = time.Since(start).Milliseconds() }()
	if n.ID == 0 {
		n.ID = -1
	} // dial reserves zero for a local exit
	n.Enabled = true
	ctx, cancel := context.WithTimeout(ctx, time.Duration(timeout)*time.Second)
	defer cancel()
	tr := &http.Transport{DisableKeepAlives: true, MaxResponseHeaderBytes: 32768, DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
		return dial(n, pw, addr, timeout)
	}}
	req, _ := http.NewRequestWithContext(ctx, http.MethodGet, "https://api.ip2location.io/", nil)
	resp, e := tr.RoundTrip(req)
	if e != nil {
		result.CheckError = "代理连接或 HTTPS 检测失败，请检查认证和网络"
		if ctx.Err() != nil {
			result.CheckError = "出口检测超时"
		}
		return
	}
	defer resp.Body.Close()
	result, e = readExit(resp)
	if e != nil {
		result.CheckError = e.Error()
	}
	return
}

func (a *App) importName(n Node) (string, error) {
	used := map[string]bool{}
	for _, old := range a.Nodes {
		if strings.EqualFold(old.Host, n.Host) && old.Protocol == n.Protocol && old.Port == n.Port && old.Login == n.Login {
			return "", errors.New("相同协议、地址和用户名的节点已存在")
		}
		used[old.Name] = true
	}
	base := net.JoinHostPort(n.Host, strconv.Itoa(n.Port))
	if len(base) > 90 {
		base = base[:80] + "…:" + strconv.Itoa(n.Port)
	}
	name := base
	for i := 2; used[name]; i++ {
		name = fmt.Sprintf("%s #%d", base, i)
	}
	return name, nil
}

// Called with app state locked. Release it during network I/O and revalidate before saving.
func (a *App) prepareNode(r *http.Request, action, token string, q *Input) error {
	n := q.Node
	importing := action == "importNode"
	retest := action == "test"
	if retest {
		q.Clear = false
		q.Password = ""
		n = a.Nodes[q.ID]
		if n.ID == 0 {
			return errors.New("节点不存在")
		}
	}
	if err := validateNodeDate(n.Expires); err != nil {
		return err
	}
	if importing {
		host, port, login, pw, e := parseProxyLine(q.Line)
		if e != nil {
			return e
		}
		n = Node{ProviderID: n.ProviderID, Expires: n.Expires, Host: host, Port: port, Login: login, Protocol: n.Protocol, Enabled: true, UDP: n.UDP}
		q.Clear = false
		q.Password = pw
		n.Name, e = a.importName(n)
		if e != nil {
			return e
		}
	}
	if !a.providerExists(n.ProviderID) {
		return errors.New("供应商不存在，请重新选择")
	}
	old := a.Nodes[n.ID]
	if !validName(n.Name) || n.Name == "本机直连" || !validHost(n.Host) || n.Port < 1 || n.Port > 65535 || n.Protocol != "HTTP" && n.Protocol != "SOCKS5" || len(n.Login) > 255 || len(q.Password) > 255 || n.ID != 0 && old.ID == 0 {
		return errors.New("请检查节点配置")
	}
	n.ExitCheck = old.ExitCheck
	pw := q.Password
	prior := a.Secrets[n.ID]
	if pw == "" {
		var e error
		pw, e = a.secret(n.ID)
		if e != nil {
			return errors.New("认证信息读取失败")
		}
	}
	if n.Login == "" || q.Clear {
		pw = ""
	}
	changed := n.ID == 0 || n.Host != old.Host || n.Port != old.Port || n.Protocol != old.Protocol || n.Login != old.Login || q.Password != "" || q.Clear
	if changed || retest {
		timeout := a.Settings.Timeout
		a.Unlock()
		info := probeExit(r.Context(), n, pw, timeout)
		a.Lock()
		if r.Context().Err() != nil || !time.Now().Before(a.sessions[token]) {
			return errors.New("请求已取消或会话已过期")
		}
		if n.ID != 0 && (a.Nodes[n.ID] != old || a.Secrets[n.ID] != prior) {
			return errors.New("节点已变更，请刷新后重试")
		}
		if importing {
			var e error
			n.Name, e = a.importName(n)
			if e != nil {
				return e
			}
		}
		if info.CheckError != "" {
			if changed {
				n.Enabled = false
			} else {
				info.ExitIP = old.ExitIP
				info.Country = old.Country
				info.CountryCode = old.CountryCode
			}
		}
		n.ExitCheck = info
	}

	q.Node = n
	return nil
}
