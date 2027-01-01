package main

import (
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"strconv"
	"strings"
	"time"
)

type Input struct {
	MCP                 keyCommand
	Bulk                BulkRequest
	Count               int
	Provider            Provider
	Line                string
	Name, Password, Old string
	User                User
	Node                Node
	ID                  int
	Disconnect, Clear   bool
	Settings            Settings
	From, To            int64
}

func (a *App) api(w http.ResponseWriter, r *http.Request) {
	if r.Method != "POST" || r.Header.Get("Content-Type") != "application/json" {
		http.Error(w, "请求无效", 400)
		return
	}
	var q Input
	// Older admin pages omit Expires. Only an explicit empty string clears it.
	payload := struct {
		*Input
		Node struct {
			*Node
			Expires *string
		}
	}{Input: &q}
	payload.Node.Node = &q.Node
	if json.NewDecoder(http.MaxBytesReader(w, r.Body, 16384)).Decode(&payload) != nil {
		http.Error(w, "参数无效", 400)
		return
	}
	fail := func(s string) { http.Error(w, s, 400) }
	var response []byte
	defer func() {
		if response != nil {
			w.Header().Set("Content-Type", "application/json")
			w.Write(response)
		}
	}()
	ok := func(v any) { response, _ = json.Marshal(v) }
	action := strings.TrimPrefix(r.URL.Path, "/api/")
	cookie, _ := r.Cookie("socksrouter_session")
	token := ""
	if cookie != nil {
		token = cookie.Value
	}
	ip, _, _ := net.SplitHostPort(r.RemoteAddr)
	a.Lock()
	defer a.Unlock()
	logged := time.Now().Before(a.sessions[token])
	if action == "status" {
		ok(map[string]any{"ready": a.Admin != "", "logged": logged})
		return
	}
	if action == "login" {
		if a.Admin == "" || a.attempts[ip] >= 8 || q.Name != a.Admin || !check(q.Password, a.Hash) {
			a.attempts[ip]++
			a.event("认证", "后台登录失败 · "+ip)
			fail("账号或密码错误，连续失败请稍后再试")
			return
		}
		delete(a.attempts, ip)
		token = enc.EncodeToString(random(32))
		a.sessions[token] = time.Now().Add(12 * time.Hour)
		http.SetCookie(w, &http.Cookie{Name: "socksrouter_session", Value: token, Path: "/", HttpOnly: true, Secure: r.TLS != nil || r.Header.Get("X-Forwarded-Proto") == "https", SameSite: http.SameSiteStrictMode})
		a.event("认证", "管理员登录 · "+ip)
		ok(true)
		return
	}
	if action != "setup" && !logged {
		http.Error(w, "请重新登录", 401)
		return
	}
	switch action {
	case "mcp":
		peer, secure := mcpPeer(r)
		if !secure {
			http.Error(w, "密钥管理需要 HTTPS 或本机访问", 403)
			return
		}
		out, e := a.keyAdmin(q.MCP, peer)
		if e != nil {
			fail(e.Error())
			return
		}
		ok(out)
		return
	case "bulkUsers", "bulkNodes":
		result, err := a.bulk(action == "bulkNodes", q.Bulk)
		if err != nil {
			fail(err.Error())
			return
		}
		ok(result)
		return
	case "logout":
		delete(a.sessions, token)
		ok(true)
		return
	case "provider":
		id, e := a.saveProvider(q)
		if e != nil {
			fail(e.Error())
			return
		}
		ok(id)
		return
	case "deleteProvider":
		if e := a.deleteProvider(q.ID); e != nil {
			fail(e.Error())
			return
		}
		ok(true)
		return
	case "providerPassword":
		password, e := a.providerPassword(q.ID)
		if e != nil {
			fail("供应商不存在或密码无法读取")
			return
		}
		a.event("操作", fmt.Sprintf("查看代理供应商密码 #%d", q.ID))
		ok(password)
		return
	case "state":
		providers, e := a.providers()
		if e != nil {
			fail("读取代理供应商失败")
			return
		}
		live := []Conn{}
		for _, v := range a.live {
			if v.remote != nil {
				live = append(live, *v)
			}
		}
		tcp, udp := a.today("TCP"), a.today("UDP")
		ok(map[string]any{"today": Count{tcp.Up + udp.Up, tcp.Down + udp.Down}, "todayTCP": tcp, "todayUDP": udp, "udpInfo": a.udpInfo(), "capacity": a.pool.capacity(), "total": a.total, "admin": a.Admin, "users": a.Users, "groups": a.Groups, "nodes": a.nodeViews(), "providers": providers, "settings": a.Settings, "live": live, "events": a.Events, "started": a.started})
		return
	case "credentials":
		u, found := a.Users[q.ID]
		if !found {
			fail("用户不存在")
			return
		}
		password := a.Passwords[u.ID]
		if password == "" {
			fail("旧账号没有可复制的密码。请编辑用户，重新输入原密码或设置新密码后保存。")
			return
		}
		a.event("操作", "读取代理连接信息 "+u.Name)
		ok(map[string]string{"name": u.Name, "password": password, "endpoint": env("PUBLIC_SOCKS_ENDPOINT", "")})
		return
	case "history":
		buckets, e := a.history(q.From, q.To)
		if e != nil {
			fail("统计读取失败")
			return
		}
		ok(buckets)
		return
	case "testUDP":
		n, found := a.Nodes[q.ID]
		pw, err := a.secret(q.ID)
		timeout := a.Settings.UDPTest
		if !found || err != nil {
			fail("节点不可用")
			return
		}
		a.Unlock()
		start := time.Now()
		err = testUDP(n, pw, timeout)
		a.Lock()
		if err != nil {
			fail(err.Error())
			return
		}
		ok(fmt.Sprintf("DNS 正常 · %d ms", time.Since(start).Milliseconds()))
		return
	case "kick":
		if q.ID <= 0 && q.User.ID <= 0 {
			fail("请选择连接")
			return
		}
		a.kick(q.User.ID, q.ID)
		a.event("操作", "断开连接")
		ok(true)
		return
	}
	nodeAction := action == "node" || action == "importNode" || action == "test"
	if nodeAction {
		if payload.Node.Expires != nil {
			q.Node.Expires = *payload.Node.Expires
		} else if action == "node" {
			q.Node.Expires = a.Nodes[q.Node.ID].Expires
		}
		if e := a.prepareNode(r, action, token, &q); e != nil {
			fail(e.Error())
			return
		}
	}
	before, _ := json.Marshal(a.Config)
	msg := ""
	disconnect := 0
	var created []generatedUser
	switch action {
	case "group", "deleteGroup":
		old, exists := a.Groups[q.ID]
		if !exists && (q.ID != 0 || action == "deleteGroup") {
			fail("分组不存在，请刷新后重试")
			return
		}
		if action == "deleteGroup" {
			for id, u := range a.Users {
				if u.GroupID == q.ID {
					u.GroupID = 0
					a.Users[id] = u
				}
			}
			delete(a.Groups, q.ID)
			msg = "删除用户分组 " + old.Name
			break
		}
		name := strings.TrimSpace(q.Name)
		if !validName(name) || name == "未分组" || name == "全部分组" {
			fail("请输入有效分组名称，最多 100 字节，不能使用未分组或全部分组")
			return
		}
		for id, g := range a.Groups {
			if id != q.ID && strings.EqualFold(g.Name, name) {
				fail("分组名称已存在")
				return
			}
		}
		if !exists {
			a.Next++
			q.ID = a.Next
		}
		a.Groups[q.ID] = UserGroup{ID: q.ID, Name: name}
		msg = "保存用户分组 " + name
	case "setup", "password":
		if action == "setup" && a.Admin != "" {
			fail("已经完成初始化")
			return
		}
		if action == "password" && !check(q.Old, a.Hash) {
			fail("当前密码错误")
			return
		}
		if len(q.Password) < 8 || len(q.Password) > 255 {
			fail("密码需为 8 至 255 字节")
			return
		}
		if action == "setup" {
			if !validName(q.Name) {
				fail("管理员账号无效")
				return
			}
			a.Admin = q.Name
			msg = "初始化管理员"
		} else {
			msg = "修改管理员密码"
		}
		a.Hash = hash(q.Password)
	case "settings":
		s := q.Settings
		if s.MaxUDP < 1 || s.MaxUDP > a.pool.capacity() || s.UserUDP < 1 || s.UserUDP > 10000 || s.UDPIdle < 5 || s.UDPIdle > 86400 || s.PPS < 1 || s.PPS > 1000000 || s.UDPTest < 1 || s.UDPTest > 60 {
			fail("请检查 UDP 设置和可用端口数")
			return
		}
		if s.Timeout < 1 || s.Timeout > 120 || s.Idle < 5 || s.Idle > 86400 || s.Max < 1 || s.Max > 10000 {
			fail("设置超出范围")
			return
		}
		if !s.AllowUDPFallback {
			for id, u := range a.Users {
				u.UDPFallback = false
				a.Users[id] = u
			}
		}
		a.Settings = s
		msg = "更新代理设置"
	case "user", "batchUsers":
		u := q.User
		if u.GroupID != 0 && a.Groups[u.GroupID].ID == 0 {
			fail("用户分组不存在，请重新选择")
			return
		}
		u.DisplayName = strings.TrimSpace(u.DisplayName)
		if strings.ContainsAny(u.DisplayName, "\r\n\x00") {
			fail("名称不能包含换行或空字符")
			return
		}
		batch := action == "batchUsers"
		if batch && (q.Count < 1 || q.Count > 500 || u.ID != 0) {
			fail("批量新增数量须为 1 至 500 的整数")
			return
		}
		old, exists := a.Users[u.ID]
		if !batch && (!validName(u.Name) || (!exists && (q.Password == "" || u.ID != 0)) || len(q.Password) > 255) {
			fail("请检查用户信息和密码长度")
			return
		}
		if u.MaxUDP < 0 || u.MaxUDP > 10000 || u.Max < 0 || u.Limit < 0 || u.Cycle != "" && u.Cycle != "day" && u.Cycle != "month" {
			fail("请检查用户信息和密码长度")
			return
		}
		if u.Expires != "" {
			if _, e := time.Parse(time.DateOnly, u.Expires); e != nil {
				fail("日期无效")
				return
			}
		}
		if u.Node != 0 && a.Nodes[u.Node].ID == 0 {
			fail("节点不存在")
			return
		}
		if !u.UDP || u.Node == 0 || !a.Settings.AllowUDPFallback || !a.Nodes[u.Node].UDP {
			u.UDPFallback = false
		}
		if batch {
			created = a.generateUsers(u, q.Count)
			msg = fmt.Sprintf("批量新增 %d 个用户", len(created))
			break
		}
		for _, other := range a.Users {
			if other.ID != u.ID && other.Name == u.Name {
				fail("用户名重复")
				return
			}
		}
		if !exists {
			a.Next++
			u.ID = a.Next
		}
		u.Used = old.Used
		u.Period = period(u.Cycle)
		if q.Password != "" {
			a.Passwords[u.ID] = q.Password
			delete(a.Hashes, u.ID)
		}
		a.Users[u.ID] = u
		if !usable(u) || q.Disconnect {
			disconnect = u.ID
		}
		msg = "保存用户 " + u.Name
	case "reset", "deleteUser":
		u, found := a.Users[q.ID]
		if !found {
			fail("用户不存在")
			return
		}
		if action == "reset" {
			u.Used = 0
			a.Users[q.ID] = u
			msg = "重置额度 " + u.Name
		} else {
			delete(a.Users, q.ID)
			delete(a.Hashes, q.ID)
			delete(a.Passwords, q.ID)
			disconnect = q.ID
			msg = "删除用户 " + u.Name
		}
	case "node", "importNode", "test":
		n := q.Node
		if !a.providerExists(n.ProviderID) {
			fail("供应商不存在，请重新选择")
			return
		}
		if n.Protocol != "SOCKS5" {
			n.UDP = false
		}
		if !n.UDP {
			n.RelayMode = ""
			n.RelayHost = ""
		}
		if n.RelayMode != "manual" {
			n.RelayHost = ""
		}
		if n.RelayMode == "manual" && !validHost(n.RelayHost) || n.RelayMode != "" && n.RelayMode != "peer" && n.RelayMode != "manual" {
			fail("请检查 UDP 中继地址")
			return
		}
		for _, other := range a.Nodes {
			if other.ID != n.ID && other.Name == n.Name {
				fail("节点名称重复")
				return
			}
		}
		if n.ID == 0 {
			a.Next++
			n.ID = a.Next
		}
		if q.Clear || n.Login == "" {
			delete(a.Secrets, n.ID)
		} else if q.Password != "" {
			a.Secrets[n.ID] = enc.EncodeToString(a.box.Seal(nil, nil, []byte(q.Password), []byte(strconv.Itoa(n.ID))))
		}
		n.HasPassword = a.Secrets[n.ID] != ""
		a.Nodes[n.ID] = n
		q.Node = n
		msg = "保存节点 " + n.Name
		if action == "test" {
			msg = "检测节点 " + n.Name
		}
	case "deleteNode":
		if a.Nodes[q.ID].ID == 0 {
			fail("节点不存在")
			return
		}
		for _, u := range a.Users {
			if u.Node == q.ID {
				fail("请先迁移关联用户")
				return
			}
		}
		msg = "删除节点 " + a.Nodes[q.ID].Name
		delete(a.Nodes, q.ID)
		delete(a.Secrets, q.ID)
	default:
		fail("未知操作")
		return
	}
	a.event("操作", msg)
	if e := a.save(); e != nil {
		a.Config = Config{}
		must(json.Unmarshal(before, &a.Config))
		fail("保存失败，请检查磁盘")
		return
	}
	if action == "deleteUser" {
		delete(a.rates, q.ID)
	}
	for _, v := range a.live {
		if v.Protocol != "UDP" {
			continue
		}
		node := a.Nodes[v.NodeID]
		if v.Fallback && !a.Users[v.UID].UDPFallback || !a.Settings.UDP || !a.Users[v.UID].UDP || v.NodeID != 0 && (!node.UDP || !node.Enabled) {
			a.kick(0, v.ID)
		}
	}
	if disconnect != 0 {
		a.kick(disconnect, 0)
	}
	if action == "password" {
		clear(a.sessions)
	}
	if created != nil {
		ok(map[string]any{"users": created, "endpoint": env("PUBLIC_SOCKS_ENDPOINT", "")})
		return
	}
	if nodeAction {
		ok(q.Node)
		return
	}
	ok(true)
}
func validName(s string) bool {
	return len(s) > 0 && len(s) <= 100 && strings.TrimSpace(s) == s && !strings.ContainsAny(s, "\r\n\x00")
}
