package main

import (
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"net/netip"
	"slices"
	"strings"
	"time"
	"unicode"
)

// Plans live for five minutes, in memory only. The client never supplies the
// operation or target again on commit, only the single-use opaque handle.
type changePlan struct {
	ID, KeyID, Operation, RequestID string
	Expires, Version                int64
	Approved, RequireApproval       bool
	Arguments                       obj
	Impact                          obj
	fingerprint                     [32]byte
	sealedAuth                      []byte // Never serialized with the plan.
}

func (g *mcpGateway) pendingPlans() []*changePlan {
	out := []*changePlan{}
	for id, p := range g.plans {
		if p.Expires <= time.Now().Unix() {
			delete(g.plans, id)
			continue
		}
		if p.RequireApproval {
			out = append(out, p)
		}
	}
	slices.SortFunc(out, func(a, b *changePlan) int { return strings.Compare(a.ID, b.ID) })
	return out
}
func (g *mcpGateway) review(c keyCommand, ip string) (any, error) {
	p := g.plans[c.ID]
	if p == nil || !p.RequireApproval || p.Approved || p.Expires <= time.Now().Unix() {
		return nil, errors.New("计划已处理或过期")
	}
	k, _, e := g.app.lookupKey(p.KeyID)
	if e != nil || !k.active() || k.Version != p.Version {
		return nil, errors.New("授权已变化")
	}
	var sealed []byte
	if c.Action == "approve" && p.Arguments["web_auth"] == true {
		if len(c.NodeLogin) == 0 || len(c.NodeLogin) > 255 || len(c.NodePassword) == 0 || len(c.NodePassword) > 255 || strings.Contains(c.NodeLogin, ":") || strings.IndexFunc(c.NodeLogin, unicode.IsControl) >= 0 || strings.IndexFunc(c.NodePassword, unicode.IsControl) >= 0 {
			return nil, errors.New("账号和密码各需 1 至 255 字节，不允许控制字符，账号不能含冒号")
		}
		raw, err := json.Marshal([2]string{c.NodeLogin, c.NodePassword})
		if err != nil {
			return nil, errors.New("认证信息无效")
		}
		sealed = g.app.box.Seal(nil, nil, raw, []byte("plan:"+p.ID))
		clear(raw)
	}
	if e = recordAudit(g.app.db, auditEntry{KeyID: p.KeyID, IP: ip, RequestID: nonce(12), Action: "admin." + c.Action + "." + p.Operation, Target: "preview=" + p.RequestID + " " + targetSummary(p.Arguments), Outcome: "ok"}); e != nil {
		return nil, errors.New("审计写入失败")
	}
	if c.Action == "approve" {
		p.sealedAuth = sealed
		p.Approved = true
	} else {
		delete(g.plans, c.ID)
	}
	return true, nil
}
func (g *mcpGateway) preview(k keyInfo, op string, q obj, ev *auditEntry) (any, error) {
	g.pendingPlans()
	perKey := 0
	for _, plan := range g.plans {
		if plan.KeyID == k.ID {
			perKey++
		}
	}
	if len(g.plans) >= 500 || perKey >= 50 {
		return nil, errors.New("待处理计划过多，请稍后再试")
	}
	p := &changePlan{ID: nonce(24), RequestID: ev.RequestID, KeyID: k.ID, Version: k.Version, Operation: op, Arguments: q, Expires: time.Now().Unix() + 300, RequireApproval: k.RequireApproval || (op == "create_node" && q["web_auth"] == true)}
	if err := g.app.describe(k, p); err != nil {
		return nil, err
	}
	g.plans[p.ID] = p
	return obj{"plan_id": p.ID, "operation": p.Operation, "arguments": p.Arguments, "impact": p.Impact, "expires_at": p.Expires, "requires_web_approval": p.RequireApproval, "applied": false}, nil
}
func (g *mcpGateway) commitPlan(k keyInfo, id string, ev *auditEntry) (any, error) {
	p := g.plans[id]
	if p == nil || p.KeyID != k.ID || p.Version != k.Version || time.Now().Unix() >= p.Expires || !toolsByName[p.Operation].visible(k) {
		return nil, errors.New("计划不存在、已提交、过期或授权已变化，请先回查")
	}
	ev.Action = "apply." + p.Operation
	ev.Target = "preview=" + p.RequestID + " " + targetSummary(p.Arguments)
	if p.RequireApproval && !p.Approved {
		return nil, errors.New("需要在网页的 API 与 MCP 页面审批")
	}
	delete(g.plans, id)
	prior := p.fingerprint
	if err := g.app.describe(k, p); err != nil || prior != p.fingerprint {
		return nil, errors.New("目标或受影响连接已变化，请重新预览")
	}
	a := g.app
	ev.Outcome = "committed"
	a.commitAudit = ev
	defer func() { a.commitAudit = nil }()
	return a.applyPlan(p)
}
func (q changePlan) userIDs(a *App) []int {
	ids := []int{}
	if q.Operation == "migrate_users" {
		for i, u := range a.Users {
			if u.Node == num(q.Arguments, "source_node_id") {
				ids = append(ids, i)
			}
		}
		slices.Sort(ids)
	} else if list, ok := q.Arguments["user_ids"].([]any); ok {
		for _, v := range list {
			ids = append(ids, int(v.(float64)))
		}
	}
	return ids
}
func checkText(s string) bool { return validName(s) && strings.IndexFunc(s, unicode.IsControl) < 0 }
func (a *App) userFields(q obj, u User) (User, error) {
	if s, ok := q["display_name"].(string); ok {
		if s != "" && !checkText(s) {
			return u, errors.New("显示名无效")
		}
		u.DisplayName = s
	}
	if q["group_id"] != nil {
		u.GroupID = num(q, "group_id")
		if u.GroupID != 0 && a.Groups[u.GroupID].ID == 0 {
			return u, errors.New("分组不存在")
		}
	}
	if e, ok := q["expires"].(string); ok {
		if _, err := time.Parse(time.DateOnly, e); e != "" && err != nil {
			return u, errors.New("日期应为 YYYY-MM-DD")
		}
		u.Expires = e
	}
	if q["limit_bytes"] != nil {
		u.Limit = int64(num(q, "limit_bytes"))
	}
	if q["max_connections"] != nil {
		u.Max = num(q, "max_connections")
	}
	if flag, ok := q["enabled"].(bool); ok {
		u.Enabled = flag
	}
	if flag, ok := q["udp"].(bool); ok {
		if flag && (!a.Settings.UDP || u.Node != 0 && !a.Nodes[u.Node].UDP) {
			return u, errors.New("当前出口或系统未启用 UDP")
		}
		u.UDP = flag
		if !flag {
			u.UDPFallback = false
		}
	}
	return u, nil
}
func (a *App) describe(k keyInfo, p *changePlan) error {
	q := p.Arguments
	op := p.Operation
	id := num(q, "id")
	impact := obj{}
	snapshot := []any{}
	users := map[int]bool{}
	closeUser, closeUDP, closeNode := false, false, false
	target := func(i int) error {
		if i == 0 {
			if !k.can("routes:direct") {
				return errors.New("本机直连需要 routes:direct 权限")
			}
			impact["warning"] = "将使用服务器本机出口"
		} else if !a.Nodes[i].Enabled {
			return errors.New("目标节点不存在或已停用")
		}
		snapshot = append(snapshot, a.Nodes[i])
		return nil
	}
	switch op {
	case "create_provider", "update_provider", "delete_provider":
		return a.describeProvider(k, p)
	case "set_node_provider":
		return a.describeProviderLinks(k, p)
	case "create_user", "batch_create_users":
		if err := target(num(q, "node_id")); err != nil {
			return err
		}
		if q["name"] != nil {
			if !checkText(str(q, "name")) {
				return errors.New("用户名无效")
			}
			for _, u := range a.Users {
				if u.Name == str(q, "name") {
					return errors.New("用户名重复")
				}
			}
		}
		if _, e := a.userFields(q, User{Enabled: true, Node: num(q, "node_id")}); e != nil {
			return e
		}
		impact["new_users"] = max(num(q, "count"), 1)
		snapshot = append(snapshot, a.Groups[num(q, "group_id")])
	case "update_user", "disable_user", "reset_quota":
		u, ok := a.Users[id]
		if !ok {
			return errors.New("用户不存在")
		}
		users[id] = true
		if op == "update_user" {
			if len(q) == 1 {
				return errors.New("请提供要变更的字段")
			}
			next, err := a.userFields(q, u)
			if err != nil {
				return err
			}
			closeUser = !usable(next)
			closeUDP = !next.UDP
			snapshot = append(snapshot, a.Groups[next.GroupID])
		} else {
			closeUser = op == "disable_user" || !u.Enabled || u.Expires != "" && u.Expires < time.Now().Format(time.DateOnly)
		}
	case "switch_route", "preview_route_change", "migrate_users":
		dest := num(q, "target_node_id")
		if err := target(dest); err != nil {
			return err
		}
		ids := p.userIDs(a)
		if len(ids) == 0 || len(ids) > 100 {
			return errors.New("每次迁移需有 1 至 100 个关联用户")
		}
		if op == "migrate_users" && num(q, "source_node_id") == dest {
			return errors.New("来源与目标节点相同")
		}
		changed := 0
		for _, i := range ids {
			u, exists := a.Users[i]
			if !exists {
				return errors.New("用户不存在")
			}
			users[i] = true
			if u.Node != dest {
				changed++
			}
		}
		impact["change_count"] = changed
		impact["clears_udp_fallback"] = changed > 0
		closeUser = q["disconnect_existing"].(bool)
	case "disconnect_session":
		c := a.live[id]
		if c == nil || c.stopped || c.remote == nil {
			return errors.New("连接已结束")
		}
	case "create_node", "update_node":
		if date, ok := q["expires"].(string); ok {
			if err := validateNodeDate(date); err != nil {
				return err
			}
			impact["previous_expires"] = a.Nodes[id].Expires
			impact["expires"] = date
			impact["expiry_reminder_only"] = true
		}
		if q["provider_id"] != nil {
			provider, err := a.linkTarget(k, num(q, "provider_id"))
			if err != nil {
				return err
			}
			impact["provider_id"] = provider.ID
			impact["previous_provider_id"] = a.Nodes[id].ProviderID
			snapshot = append(snapshot, provider.ID, provider.Name)
		}
		if op == "create_node" {
			ip, err := netip.ParseAddr(str(q, "host"))
			if err != nil || ip.Zone() != "" || !public(ip) {
				return errors.New("仅允许公网 IP")
			}
			impact["enabled"] = false
			if q["web_auth"] == true {
				impact["requires_web_credentials"] = true
			}
		} else {
			if a.Nodes[id].ID == 0 || len(q) == 1 {
				return errors.New("节点不存在或没有变更")
			}
			snapshot = append(snapshot, a.Nodes[id])
			closeNode = q["enabled"] == false
		}
		if q["name"] != nil {
			name := str(q, "name")
			if !checkText(name) || name == "本机直连" {
				return errors.New("名称无效")
			}
			for _, n := range a.Nodes {
				if n.ID != id && n.Name == name {
					return errors.New("名称重复")
				}
			}
		}
	default:
		return errors.New("不支持的变更")
	}
	if len(users) > 0 {
		ids := sortedIDs(users)
		impact["user_ids"] = ids
		for _, i := range ids {
			u := a.Users[i]
			u.Used = 0
			u.Period = ""
			snapshot = append(snapshot, u)
		}
	}
	disconnects := []int{}
	for i, c := range a.live {
		if c.stopped {
			continue
		}
		route := q["target_node_id"] != nil
		if op == "disconnect_session" && i == id || closeNode && c.NodeID == id ||
			users[c.UID] && ((closeUser && (!route || a.Users[c.UID].Node != num(q, "target_node_id"))) || closeUDP && c.Protocol == "UDP" || route && !usable(a.Users[c.UID])) {
			disconnects = append(disconnects, i)
		}
	}
	slices.Sort(disconnects)
	impact["disconnect_count"] = len(disconnects)
	if op == "update_node" {
		affected := 0
		for _, u := range a.Users {
			if u.Node == id {
				affected++
			}
		}
		impact["linked_users"] = affected
	}
	if op == "disconnect_session" {
		impact["user_id"] = a.live[id].UID
	}
	p.Impact = impact
	raw, _ := json.Marshal([]any{snapshot, impact, disconnects})
	p.fingerprint = sha256.Sum256(raw)
	return nil
}

// App lock is held. Reuse the existing bulk transaction for route changes,
// user deactivation and quota resets. Close sessions only after commit.
func (a *App) applyPlan(p *changePlan) (any, error) {
	op, q := p.Operation, p.Arguments
	id := num(q, "id")
	result := obj{"operation": op, "applied": true, "impact": p.Impact}
	switch op {
	case "create_provider", "update_provider", "delete_provider":
		return a.applyProvider(p, result)
	case "switch_route", "preview_route_change", "migrate_users":
		dest, disconnect := num(q, "target_node_id"), q["disconnect_existing"].(bool)
		_, err := a.bulk(false, BulkRequest{IDs: p.userIDs(a), Operation: "route", Target: &dest, Disconnect: &disconnect})
		return result, err
	case "disable_user", "reset_quota":
		action := "disable"
		if op == "reset_quota" {
			action = "reset"
		}
		_, err := a.bulk(false, BulkRequest{IDs: []int{id}, Operation: action})
		return result, err
	case "disconnect_session":
		if err := recordAudit(a.db, *a.commitAudit); err != nil {
			return nil, errors.New("审计写入失败")
		}
		a.kick(0, id)
		return result, nil
	}
	before := a.Config
	switch op {
	case "set_node_provider":
		a.Nodes = maps.Clone(a.Nodes)
		for _, raw := range q["node_ids"].([]any) {
			n := a.Nodes[int(raw.(float64))]
			n.ProviderID = num(q, "provider_id")
			a.Nodes[n.ID] = n
		}
	case "create_user", "batch_create_users":
		u, err := a.userFields(q, User{Enabled: true, Node: num(q, "node_id")})
		if err != nil {
			return nil, err
		}
		a.Users = maps.Clone(a.Users)
		a.Passwords = maps.Clone(a.Passwords)
		a.generateUsers(u, max(num(q, "count"), 1))
		if q["name"] != nil {
			v := a.Users[a.Next]
			v.Name = str(q, "name")
			a.Users[a.Next] = v
		}
		ids := []int{}
		for i := before.Next + 1; i <= a.Next; i++ {
			ids = append(ids, i)
		}
		result["created_ids"] = ids
		a.commitAudit.Target += fmt.Sprint(" created=", ids)
	case "update_user":
		next, err := a.userFields(q, a.Users[id])
		if err != nil {
			return nil, err
		}
		a.Users = maps.Clone(a.Users)
		a.Users[id] = next
	case "create_node", "update_node":
		n := a.Nodes[id]
		if op == "create_node" {
			var auth [2]string
			if q["web_auth"] == true {
				if !p.Approved || len(p.sealedAuth) == 0 {
					return nil, errors.New("缺少网页认证信息")
				}
				raw, err := a.box.Open(nil, nil, p.sealedAuth, []byte("plan:"+p.ID))
				if err != nil {
					return nil, errors.New("计划认证信息不可用")
				}
				err = json.Unmarshal(raw, &auth)
				clear(raw)
				if err != nil || auth[0] == "" || auth[1] == "" {
					return nil, errors.New("计划认证信息无效")
				}
			}
			a.Next++
			id = a.Next
			n = Node{ID: id, Host: str(q, "host"), Port: num(q, "port"), Protocol: str(q, "protocol")}
			if auth[0] != "" {
				n.Login, n.HasPassword = auth[0], true
				a.Secrets = maps.Clone(a.Secrets)
				a.Secrets[id] = enc.EncodeToString(a.box.Seal(nil, nil, []byte(auth[1]), []byte(fmt.Sprint(id))))
			}
			result["created_id"] = id
			a.commitAudit.Target += fmt.Sprintf(" created=%d", id)
		}
		if q["name"] != nil {
			n.Name = str(q, "name")
		}
		if q["provider_id"] != nil {
			n.ProviderID = num(q, "provider_id")
		}
		if date, ok := q["expires"].(string); ok {
			n.Expires = date
		}
		if flag, ok := q["enabled"].(bool); ok {
			n.Enabled = flag
		}
		a.Nodes = maps.Clone(a.Nodes)
		a.Nodes[id] = n
	default:
		return nil, errors.New("未支持此操作")
	}
	a.event("操作", "MCP "+op)
	if err := a.save(); err != nil {
		a.Config = before
		return nil, errors.New("未保存变更")
	}
	for _, c := range a.live {
		if op == "update_node" && q["enabled"] == false && c.NodeID == id {
			c.stop()
		}
		if op == "update_user" && c.UID == id && (!usable(a.Users[id]) || !a.Users[id].UDP && c.Protocol == "UDP") {
			c.stop()
		}
	}
	return result, nil
}
