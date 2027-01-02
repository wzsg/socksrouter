package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/google/jsonschema-go/jsonschema"
)

type obj = map[string]any
type toolSpec struct {
	name, scope, description string
	write                    bool
	schema                   *jsonschema.Schema
	validator                *jsonschema.Resolved
}

func (s *toolSpec) visible(k keyInfo) bool {
	if s.name == "apply_change" {
		for _, other := range toolsByName {
			if other.write && other.visible(k) {
				return true
			}
		}
		return false
	}
	return k.can(s.scope) && (s.name != "set_node_provider" || k.can("nodes:write"))
}

var toolsByName = make(map[string]*toolSpec)

func init() {
	positive := obj{"type": "integer", "minimum": 1, "maximum": 2147483647}
	nonnegative := obj{"type": "integer", "minimum": 0, "maximum": 2147483647}
	flag := obj{"type": "boolean"}
	fields := obj{
		"id": positive, "node_id": nonnegative, "group_id": nonnegative, "source_node_id": positive, "target_node_id": nonnegative,
		"user_ids":      obj{"type": "array", "minItems": 1, "maxItems": 100, "uniqueItems": true, "items": positive},
		"expiry_status": obj{"type": "string", "enum": []string{"unset", "active", "soon", "today", "expired"}},
		"provider_id":   nonnegative, "website": obj{"type": "string", "minLength": 1, "maxLength": 2048},
		"page": positive, "page_size": obj{"type": "integer", "minimum": 1, "maximum": 100},
		"days":            obj{"type": "integer", "minimum": 1, "maximum": 31},
		"count":           obj{"type": "integer", "minimum": 1, "maximum": 100},
		"max_connections": nonnegative, "limit_bytes": obj{"type": "integer", "minimum": 0, "maximum": 9007199254740991},
		"port":     obj{"type": "integer", "minimum": 1, "maximum": 65535},
		"protocol": obj{"type": "string", "enum": []string{"SOCKS5", "HTTP"}},
		"username": obj{"type": "string", "minLength": 1, "maxLength": 255}, "password": obj{"type": "string", "minLength": 1, "maxLength": 255, "writeOnly": true}, "disconnect_existing": flag, "udp": flag, "enabled": flag, "online": flag,
	}
	fields["node_ids"] = fields["user_ids"]
	for _, k := range []string{"name", "display_name", "query", "expires", "host", "plan_id"} {
		fields[k] = obj{"type": "string", "maxLength": 100}
	}
	add := func(name, scope, desc, params string, write bool) {
		props := obj{}
		required := []string{}
		for _, p := range strings.Fields(params) {
			field := strings.TrimPrefix(p, "!")
			if field != p {
				required = append(required, field)
			}
			if fields[field] == nil {
				panic(field)
			}
			props[field] = fields[field]
		}
		raw, e := json.Marshal(obj{"type": "object", "properties": props, "required": required, "additionalProperties": false})
		must(e)
		var schema jsonschema.Schema
		must(json.Unmarshal(raw, &schema))
		v, e := schema.Resolve(nil)
		must(e)
		if write {
			desc += "。仅预览，核对后用 apply_change 提交。"
		}
		toolsByName[name] = &toolSpec{name, scope, desc, write, &schema, v}
	}
	add("whoami", "", "查询当前密钥的权限、到期时间和审批要求", "", false)
	add("get_overview", "system:read", "查询服务启动时间、在线数及上海时间今日流量（字节）", "", false)
	add("list_users", "users:read", "按名称、分组、节点、在线及启用状态查询用户，默认每页 50 条", "query group_id node_id enabled online page page_size", false)
	add("get_user", "users:read", "按 ID 查用户配置与配额，账号密码使用 get_user_credentials 查询", "!id", false)
	add("get_user_credentials", "users:read", "按用户 ID 查询单个 SOCKS5 用户的账号、明文密码和已配置的公网连接地址。仅在明确需要用户鉴权信息时调用", "!id", false)
	add("list_nodes", "nodes:read", "查询节点和最近检测结果。按 provider_id 筛选供应商，0 表示未关联。包含停用节点。expiry_status 可选 unset 未设置、active 超过7天、soon 剩余1至7天、today 今天、expired 已过期，按北京时间仅提醒", "query enabled provider_id expiry_status page page_size", false)
	add("get_node", "nodes:read", "查询节点及到期日期 expires、到期状态和剩余天数，未设置时 days_remaining 为 null", "!id", false)
	add("get_node_users", "users:read", "按节点 ID 列出关联用户", "!node_id page page_size", false)
	add("list_groups", "groups:read", "查询用户分组及人数", "page page_size", false)
	add("list_routes", "routes:read", "列出用户 ID 与节点 ID 的映射，0 表示直连", "node_id page page_size", false)
	add("list_sessions", "sessions:read", "查询在线会话，不含来源及访问目标", "page page_size", false)
	add("list_providers", "providers:read", "按名称模糊查询供应商 ID、名称与关联节点数，使用 list_nodes 的 provider_id 查看节点", "query page page_size", false)
	add("get_provider", "providers:read", "查询指定供应商的名称、公开网址和关联节点数，不返回账号、密码和备注", "!id", false)
	add("create_provider", "providers:write", "新增供应商，提供名称和公开网址。不要传凭据、查询参数或片段", "!name !website", true)
	add("update_provider", "providers:write", "按 ID 修改供应商名称或公开网址，保留账号、密码、备注和节点关联", "!id name website", true)
	add("delete_provider", "providers:delete", "永久删除无关联节点的供应商及其私有资料。先核对 ID 和影响", "!id", true)
	add("set_node_provider", "providers:write", "为 1–100 个节点指定或更换供应商，provider_id 为 0 时解除关联。保持启用状态、用户路由及连接不变", "!node_ids !provider_id", true)
	add("get_traffic", "traffic:read", "按协议汇总最近若干自然日流量，默认今天，上海时间，字节", "days", false)
	add("get_logs", "logs:read", "最新系统事件时间和分类，省略自由文本及访问目标", "page page_size", false)
	add("test_node", "nodes:test", "通过已登记节点访问固定 IP2Location 检测出口，不修改配置，限并发", "!id", false)
	const create = "!node_id group_id display_name limit_bytes max_connections expires udp"
	add("create_user", "users:create", "新建一个用户，密码由服务器生成，可按 ID 调用 get_user_credentials 查询。node_id=0 为直连，expires 格式 YYYY-MM-DD", create+" name", true)
	add("batch_create_users", "users:create", "批量创建随机账号，凭据可按 ID 调用 get_user_credentials 查询，最多 100 个，node_id=0 为直连", "!count "+create, true)
	add("update_user", "users:write", "仅变更给出的字段。expires 为空串取消到期，额度字节数和连接上限为 0 时不限", "!id display_name group_id limit_bytes max_connections expires udp enabled", true)
	add("disable_user", "users:write", "禁用用户并断开全部会话", "!id", true)
	add("reset_quota", "users:quota", "重置用户当前周期用量，保留历史", "!id", true)
	add("create_node", "nodes:write", "创建停用上游节点，host 必须是公网 IP。认证时同时传 username 和 password，仅限上游节点凭据，预览不回显。指定 provider_id 需 providers:write。可选 expires 为 YYYY-MM-DD，仅提醒", "!name !host !port !protocol provider_id expires username password", true)
	add("update_node", "nodes:write", "改名、启停或关联供应商。provider_id 需 providers:write，0 表示解除。expires 为 YYYY-MM-DD，空串清除，仅提醒。仅禁用会断开连接", "!id name enabled provider_id expires", true)
	add("disconnect_session", "sessions:kick", "只断开指定会话，不禁用账号", "!id", true)
	const route = "!user_ids !target_node_id !disconnect_existing"
	add("switch_route", "routes:write", "切换 1–100 个用户的出口；0 表示直连，切换会关闭这些用户的 UDP 回退", route, true)
	add("preview_route_change", "routes:write", "预览切换出口的影响，等价于 switch_route", route, true)
	add("migrate_users", "routes:write", "迁移来源节点全部关联用户。目标 0 是本机直连", "!source_node_id !target_node_id !disconnect_existing", true)
	add("apply_change", "", "执行五分钟内同一密钥创建、已获授权的一次性变更计划。必须先向用户确认具体影响", "!plan_id", false)
}
func num(args obj, key string) int    { v, _ := args[key].(float64); return int(v) }
func str(args obj, key string) string { v, _ := args[key].(string); return v }
func pageOf(rows []obj, args obj) obj {
	size := num(args, "page_size")
	if size == 0 {
		size = 50
	}
	page := max(num(args, "page"), 1)
	start := min(len(rows), (page-1)*size)
	return obj{"items": rows[start:min(len(rows), start+size)], "total": len(rows), "page": page, "page_size": size}
}
func sortedIDs[T any](items map[int]T) []int {
	ids := make([]int, 0, len(items))
	for id := range items {
		ids = append(ids, id)
	}
	slices.Sort(ids)
	return ids
}
func (a *App) readTool(action string, q obj, k keyInfo) (any, error) {
	rows := []obj{}
	match := func(name string) bool {
		return strings.Contains(strings.ToLower(name), strings.ToLower(str(q, "query")))
	}
	filter := func(key string, v any) bool { return q[key] == nil || q[key] == v }
	switch action {
	case "whoami":
		return obj{"key_id": k.ID, "scopes": k.Scopes, "expires": k.Expires, "rpm": k.RPM, "approval": k.RequireApproval}, nil
	case "get_user_credentials":
		id := num(q, "id")
		u, ok := a.Users[id]
		if !ok {
			return nil, errors.New("用户不存在")
		}
		password := a.Passwords[id]
		if password == "" {
			return nil, errors.New("该用户没有可读取的密码，请在用户管理中重新保存密码")
		}
		return obj{"id": id, "username": u.Name, "password": password, "endpoint": env("PUBLIC_SOCKS_ENDPOINT", "")}, nil
	case "get_overview":
		return obj{"users": len(a.Users), "nodes": len(a.Nodes), "sessions": len(a.live), "started": a.started, "today_tcp": a.today("TCP"), "today_udp": a.today("UDP")}, nil
	case "list_users", "get_user", "get_node_users", "list_routes":
		online := map[int]bool{}
		for _, c := range a.live {
			if c.remote != nil && !c.stopped {
				online[c.UID] = true
			}
		}
		for _, id := range sortedIDs(a.Users) {
			u := a.Users[id]
			if !filter("node_id", float64(u.Node)) || !filter("group_id", float64(u.GroupID)) || !filter("enabled", u.Enabled) || !filter("online", online[id]) || !match(u.Name+" "+u.DisplayName) {
				continue
			}
			if action == "list_routes" {
				rows = append(rows, obj{"user_id": id, "node_id": u.Node, "udp_fallback": u.UDPFallback})
				continue
			}
			row := obj{"id": id, "name": u.Name, "display_name": u.DisplayName, "group_id": u.GroupID, "node_id": u.Node, "enabled": u.Enabled, "usable": usable(u), "online": online[id], "expires": u.Expires, "used_bytes": u.Used, "limit_bytes": u.Limit, "cycle": u.Cycle, "udp": u.UDP, "max_connections": u.Max}
			if action == "get_user" && id == num(q, "id") {
				return row, nil
			}
			rows = append(rows, row)
		}
	case "list_nodes", "get_node":
		today := expiryToday(time.Now())
		for _, id := range sortedIDs(a.Nodes) {
			n := a.Nodes[id]
			expiry := n.expiryOn(today)
			if !filter("expiry_status", expiry.ExpiryStatus) || !filter("provider_id", float64(n.ProviderID)) || !filter("enabled", n.Enabled) || !match(n.Name+" "+n.Country) {
				continue
			}
			row := obj{"id": id, "name": n.Name, "host": n.Host, "port": n.Port, "protocol": n.Protocol, "enabled": n.Enabled, "udp": n.UDP, "provider_id": n.ProviderID, "country": n.Country, "exit_ip": n.ExitIP, "checked_at": n.CheckedAt, "last_check_failed": n.CheckError != ""}
			row["auth_configured"] = n.Login != "" && n.HasPassword
			row["expires"], row["expiry_status"], row["days_remaining"] = n.Expires, expiry.ExpiryStatus, expiry.DaysRemaining
			if action == "get_node" && id == num(q, "id") {
				return row, nil
			}
			rows = append(rows, row)
		}
	case "list_sessions":
		for _, id := range sortedIDs(a.live) {
			c := a.live[id]
			if c.remote != nil && !c.stopped {
				rows = append(rows, obj{"id": id, "user_id": c.UID, "node_id": c.NodeID, "protocol": c.Protocol, "started": c.Start, "up": c.Up, "down": c.Down})
			}
		}
	case "list_groups":
		counts := map[int]int{}
		for _, u := range a.Users {
			counts[u.GroupID]++
		}
		for _, id := range sortedIDs(a.Groups) {
			rows = append(rows, obj{"id": id, "name": a.Groups[id].Name, "users": counts[id]})
		}
	case "list_providers", "get_provider":
		p, err := a.providers()
		if err != nil {
			return nil, errors.New("供应商读取失败")
		}
		counts := map[int]int{}
		for _, n := range a.Nodes {
			counts[n.ProviderID]++
		}
		for _, id := range sortedIDs(p) {
			if !match(p[id].Name) {
				continue
			}
			row := obj{"id": id, "name": p[id].Name, "nodes": counts[id]}
			if action == "get_provider" && id == num(q, "id") {
				row["website"] = publicProviderWebsite(p[id].Website)
				return row, nil
			}
			rows = append(rows, row)
		}
	case "get_logs":
		for _, e := range a.Events {
			rows = append(rows, obj{"time": e.Time, "kind": e.Kind})
		}
	case "get_traffic":
		now := time.Now()
		days := max(1, num(q, "days"))
		from := now.Unix()/3600 - int64(now.Hour()+(days-1)*24)
		sums := map[string]Count{}
		for protocol, table := range map[string]string{"TCP": "traffic", "UDP": "udp_traffic"} {
			var c Count
			if err := a.db.QueryRow("SELECT coalesce(sum(up),0),coalesce(sum(down),0) FROM "+table+" WHERE hour>=?", from).Scan(&c.Up, &c.Down); err != nil {
				return nil, errors.New("统计读取失败")
			}
			for key, v := range a.pending {
				if key.Protocol == protocol && key.Hour >= from {
					c.Up += v.Up
					c.Down += v.Down
				}
			}
			sums[protocol] = c
		}
		return obj{"days": days, "traffic_bytes": sums}, nil
	default:
		return nil, errors.New("未知操作")
	}
	if action == "get_user" || action == "get_node" || action == "get_provider" {
		return nil, errors.New("记录不存在")
	}
	return pageOf(rows, q), nil
}
func (g *mcpGateway) testNode(ctx context.Context, k keyInfo, q obj, ev auditEntry) (any, error) {
	a := g.app
	id := num(q, "id")
	n, ok := a.Nodes[id]
	if !ok {
		return nil, errors.New("节点不存在")
	}
	if !g.allow("test:"+k.ID, 12) {
		return nil, errors.New("超过检测频率限制")
	}
	select {
	case g.probes <- struct{}{}:
		defer func() { <-g.probes }()
	default:
		return nil, errors.New("检测繁忙")
	}
	pw, e := a.secret(id)
	if e != nil {
		return nil, errors.New("节点凭据不可用")
	}
	timeout := a.Settings.Timeout
	a.Unlock()
	info := probeExit(ctx, n, pw, timeout)
	a.Lock()
	if ctx.Err() != nil || !g.current(k, ev.IP) || a.Nodes[id] != n {
		return nil, errors.New("授权或节点已变化")
	}
	if info.CheckError != "" {
		return nil, fmt.Errorf("节点 #%d 出口检测失败", id)
	}
	return obj{"id": id, "exit_ip": info.ExitIP, "country": info.Country, "latency_ms": info.LatencyMS}, nil
}
