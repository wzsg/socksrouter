package main

import (
	"errors"
	"fmt"
	"maps"
	"net"
	"strconv"
	"time"
)

type BulkRequest struct {
	IDs        []int
	Operation  string
	Target     *int
	Disconnect *bool // Omitted by older clients, which always disconnected on route changes.
	Expires    *string
}

var bulkLabels = map[string]string{
	"group":  "设置分组",
	"enable": "启用", "disable": "禁用", "udpOn": "开启 UDP", "udpOff": "关闭 UDP", "delete": "删除",
	"route": "切换出口", "reset": "重置额度", "kick": "强制下线", "expiry": "调整有效期",
	"migrate": "迁移关联用户", "provider": "设置供应商",
}

// The caller holds the app lock. Stage changes on copy-on-write maps;
// disconnect sessions only after the full configuration has committed.
func (a *App) bulk(nodes bool, b BulkRequest) (any, error) {
	if len(b.IDs) == 0 || len(b.IDs) > 1000 {
		return nil, errors.New("每次请选择 1 至 1000 条记录")
	}
	selected := make(map[int]bool, len(b.IDs))
	for _, id := range b.IDs {
		if id <= 0 || selected[id] || nodes && a.Nodes[id].ID == 0 || !nodes && a.Users[id].ID == 0 {
			return nil, errors.New("选择包含重复或已失效的记录，请刷新后重试")
		}
		selected[id] = true
	}
	op := b.Operation
	if nodes && op == "export" {
		return a.exportNodes(b.IDs)
	}
	if !nodes && op == "copy" {
		users := make([]generatedUser, 0, len(b.IDs))
		for _, id := range b.IDs {
			u := a.Users[id]
			if a.Passwords[id] == "" {
				return nil, fmt.Errorf("%s 没有可读取的密码，请先重新设置", u.Name)
			}
			users = append(users, generatedUser{u.Name, a.Passwords[id]})
		}
		a.event("操作", fmt.Sprintf("批量读取 %d 个用户连接信息", len(users)))
		return map[string]any{"users": users, "endpoint": env("PUBLIC_SOCKS_ENDPOINT", "")}, nil
	}
	invalid := errors.New("批量操作无效")
	switch op {
	case "enable", "disable", "delete", "udpOff", "udpOn":
	case "route", "migrate":
		if nodes != (op == "migrate") || b.Target == nil {
			return nil, invalid
		}
		if *b.Target != 0 && (!a.Nodes[*b.Target].Enabled || nodes && selected[*b.Target]) {
			return nil, errors.New("请选择已启用且不在迁移来源中的目标节点")
		}
	case "group":
		if nodes || b.Target == nil || *b.Target != 0 && a.Groups[*b.Target].ID == 0 {
			return nil, errors.New("请选择有效的用户分组")
		}
	case "provider":
		if !nodes || b.Target == nil || !a.providerExists(*b.Target) {
			return nil, errors.New("请选择有效供应商")
		}
	case "kick", "reset":
		if nodes {
			return nil, invalid
		}
	case "expiry":
		if b.Expires == nil {
			return nil, invalid
		}
		if nodes {
			if err := validateNodeDate(*b.Expires); err != nil {
				return nil, err
			}
		} else if *b.Expires != "" {
			if _, err := time.Parse(time.DateOnly, *b.Expires); err != nil {
				return nil, errors.New("日期无效")
			}
		}
	default:
		return nil, invalid
	}
	before := a.Config
	disconnect := make(map[int]bool)
	affected := 0
	kind := "用户"
	if nodes {
		kind = "节点"
		if op == "delete" {
			for _, u := range a.Users {
				if selected[u.Node] {
					return nil, errors.New("请先迁移关联用户，未删除任何节点")
				}
			}
		}
		if op == "udpOn" {
			for id := range selected {
				if a.Nodes[id].Protocol != "SOCKS5" {
					return nil, errors.New("只有 SOCKS5 节点支持 UDP，请取消选择 HTTP 节点")
				}
			}
		}
		a.Nodes = maps.Clone(a.Nodes)
		if op == "delete" {
			a.Secrets = maps.Clone(a.Secrets)
		}
		for id := range selected {
			n := a.Nodes[id]
			switch op {
			case "delete":
				delete(a.Nodes, id)
				delete(a.Secrets, id)
				continue
			case "enable", "disable":
				n.Enabled = op == "enable"
			case "provider":
				n.ProviderID = *b.Target
			case "expiry":
				n.Expires = *b.Expires
			case "udpOn":
				n.UDP = true
			case "udpOff":
				n.UDP = false
				n.RelayMode = ""
				n.RelayHost = ""
			}
			a.Nodes[id] = n
		}
	} else if op == "delete" {
		a.Passwords = maps.Clone(a.Passwords)
		a.Hashes = maps.Clone(a.Hashes)
	}
	a.Users = maps.Clone(a.Users)
	for id, u := range a.Users {
		if nodes {
			if !selected[u.Node] {
				continue
			}
			affected++
			if op == "udpOff" {
				u.UDPFallback = false
				a.Users[id] = u
			}
			if op != "migrate" {
				continue
			}
		} else if !selected[id] {
			continue
		}
		switch op {
		case "group":
			u.GroupID = *b.Target
		case "route", "migrate":
			if u.Node != *b.Target {
				disconnect[id] = b.Disconnect == nil || *b.Disconnect
				u.Node = *b.Target
				u.UDPFallback = false
			}
		case "enable", "disable":
			u.Enabled = op == "enable"
		case "kick":
			disconnect[id] = true
		case "expiry":
			u.Expires = *b.Expires
		case "reset":
			u.Used = 0
			u.Period = period(u.Cycle)
		case "udpOn", "udpOff":
			u.UDP = op == "udpOn"
			if !u.UDP {
				u.UDPFallback = false
			}
		case "delete":
			disconnect[id] = true
			delete(a.Users, id)
			delete(a.Hashes, id)
			delete(a.Passwords, id)
			continue
		}
		if !usable(u) {
			disconnect[id] = true
		}
		a.Users[id] = u
	}
	msg := fmt.Sprintf("批量%s · %d 个%s", bulkLabels[op], len(selected), kind)
	if op == "migrate" {
		msg += fmt.Sprintf(" · %d 个用户", affected)
	}
	a.event("操作", msg)
	if err := a.save(); err != nil {
		a.Config = before
		return nil, errors.New("保存失败，未执行批量操作")
	}
	if op == "delete" && !nodes {
		for id := range selected {
			delete(a.rates, id)
		}
	}
	for _, c := range a.live {
		nodeMatch := nodes && selected[c.NodeID]
		stopUDP := op == "udpOff" && c.Protocol == "UDP" && (nodeMatch || !nodes && selected[c.UID])
		if disconnect[c.UID] || stopUDP || nodeMatch && (op == "disable" || op == "delete") {
			c.stop()
		}
	}
	return msg, nil
}

func (a *App) exportNodes(ids []int) ([]string, error) {
	lines := make([]string, 0, len(ids))
	for _, id := range ids {
		n := a.Nodes[id]
		pw, err := a.secret(id)
		line := net.JoinHostPort(n.Host, strconv.Itoa(n.Port)) + ":" + n.Login + ":" + pw
		host, port, login, password, parseErr := parseProxyLine(line)
		if err != nil || parseErr != nil || host != n.Host || port != n.Port || login != n.Login || password != pw {
			return nil, fmt.Errorf("节点 %s 的认证信息无法按此格式导出", n.Name)
		}
		lines = append(lines, line)
	}
	a.event("操作", fmt.Sprintf("批量导出 %d 个节点", len(ids)))
	return lines, nil
}
