package main

import (
	"crypto/sha256"
	"crypto/subtle"
	"database/sql"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"slices"
	"strings"
	"time"
)

// These tables are additive. No key material is serialized into Config or /api/state.
const mcpSchema = `
CREATE TABLE IF NOT EXISTS mcp_keys (
 id TEXT PRIMARY KEY, digest BLOB NOT NULL, policy TEXT NOT NULL,
 created INTEGER NOT NULL, last_used INTEGER NOT NULL DEFAULT 0, last_ip TEXT NOT NULL DEFAULT '',
 revoked INTEGER NOT NULL DEFAULT 0, version INTEGER NOT NULL DEFAULT 1
);
CREATE TABLE IF NOT EXISTS mcp_audit (
 seq INTEGER PRIMARY KEY AUTOINCREMENT, at INTEGER NOT NULL, key_id TEXT NOT NULL,
 ip TEXT NOT NULL, action TEXT NOT NULL, target TEXT NOT NULL, outcome TEXT NOT NULL, request_id TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS mcp_audit_key ON mcp_audit(key_id,seq);
`

type keyPolicy struct {
	Name            string
	Scopes          []string
	IPs             []string
	Expires         int64
	RPM             int
	Enabled         bool
	RequireApproval bool
}
type keyInfo struct {
	keyPolicy
	ID                                  string
	Created, LastUsed, Revoked, Version int64
	LastIP                              string
}
type keyCommand struct {
	Action, ID              string
	NodeLogin, NodePassword string
	Version, Before         int64
	Policy                  keyPolicy
}
type auditEntry struct {
	Seq, At                                       int64
	KeyID, IP, Action, Target, Outcome, RequestID string
}
type auditWriter interface {
	Exec(string, ...any) (sql.Result, error)
}

func recordAudit(db auditWriter, e auditEntry) error {
	res, err := db.Exec("INSERT INTO mcp_audit(at,key_id,ip,action,target,outcome,request_id) VALUES(?,?,?,?,?,?,?)",
		time.Now().Unix(), e.KeyID, e.IP, e.Action, e.Target, e.Outcome, e.RequestID)
	if err != nil {
		return err
	}
	if n, _ := res.LastInsertId(); n%100 == 0 {
		_, err = db.Exec("DELETE FROM mcp_audit WHERE seq<=?", n-10000)
	}
	return err
}
func nonce(n int) string { return base64.RawURLEncoding.EncodeToString(random(n)) }

var scopeLabels = map[string]string{
	"system:read": "系统概况", "users:read": "用户查询", "users:create": "创建用户", "users:write": "修改用户与启停", "users:quota": "重置流量额度",
	"groups:read": "用户分组", "nodes:read": "上游节点查询", "nodes:write": "新增及修改节点", "nodes:test": "检测登记节点",
	"routes:read": "出口映射查询", "routes:write": "切换出口与迁移", "routes:direct": "允许选择本机直连", "sessions:read": "在线会话", "sessions:kick": "断开会话",
	"providers:read": "供应商查询", "providers:write": "新增、修改及关联供应商", "providers:delete": "删除未关联的供应商",
	"traffic:read": "流量统计", "logs:read": "系统事件摘要",
}

func (p keyPolicy) validate() error {
	if !validName(p.Name) || p.RPM < 1 || p.RPM > 600 || p.Expires < 0 || p.Expires > 253402300799 || p.Expires != 0 && p.Expires <= time.Now().Unix() {
		return errors.New("请检查名称、有效期及每分钟限额 (1–600)")
	}
	if len(p.Scopes) == 0 || len(p.Scopes) > len(scopeLabels) || len(p.IPs) > 32 {
		return errors.New("请选择权限，最多允许 32 个来源")
	}
	for i, v := range p.Scopes {
		if scopeLabels[v] == "" || slices.Contains(p.Scopes[:i], v) {
			return errors.New("权限无效或重复")
		}
	}
	for _, s := range p.IPs {
		if ip, err := netip.ParseAddr(s); err == nil && ip.Zone() == "" {
			continue
		}
		if n, err := netip.ParsePrefix(s); err != nil || n != n.Masked() {
			return errors.New("请使用准确的 IP 或 CIDR 网络地址")
		}
	}
	return nil
}
func (p keyPolicy) allows(ip string) bool {
	if len(p.IPs) == 0 {
		return true
	}
	addr, err := netip.ParseAddr(ip)
	if err != nil {
		return false
	}
	for _, s := range p.IPs {
		if x, err := netip.ParseAddr(s); err == nil && x.Unmap() == addr.Unmap() {
			return true
		}
		if n, err := netip.ParsePrefix(s); err == nil && n.Contains(addr) {
			return true
		}
	}
	return false
}
func (k keyInfo) active() bool {
	return k.Enabled && k.Revoked == 0 && (k.Expires == 0 || time.Now().Unix() < k.Expires)
}
func (k keyInfo) can(scope string) bool { return scope == "" || slices.Contains(k.Scopes, scope) }

type scanner interface{ Scan(...any) error }

const keyFields = "id,policy,created,last_used,last_ip,revoked,version,digest"

func scanKey(row scanner) (k keyInfo, digest []byte, err error) {
	var body []byte
	err = row.Scan(&k.ID, &body, &k.Created, &k.LastUsed, &k.LastIP, &k.Revoked, &k.Version, &digest)
	if err == nil {
		err = json.Unmarshal(body, &k.keyPolicy)
	}
	return
}
func (a *App) lookupKey(id string) (keyInfo, []byte, error) {
	return scanKey(a.db.QueryRow("SELECT "+keyFields+" FROM mcp_keys WHERE id=?", id))
}
func (a *App) keys() ([]keyInfo, error) {
	rows, e := a.db.Query("SELECT " + keyFields + " FROM mcp_keys ORDER BY created DESC,id")
	if e != nil {
		return nil, e
	}
	defer rows.Close()
	out := []keyInfo{}
	for rows.Next() {
		k, _, e := scanKey(rows)
		if e != nil {
			return nil, e
		}
		out = append(out, k)
	}
	return out, rows.Err()
}
func (a *App) auditPage(c keyCommand) ([]auditEntry, error) {
	rows, e := a.db.Query("SELECT seq,at,key_id,ip,action,target,outcome,request_id FROM mcp_audit WHERE (?1=0 OR seq<?1) AND (?2='' OR key_id=?2) ORDER BY seq DESC LIMIT 50", c.Before, c.ID)
	if e != nil {
		return nil, e
	}
	defer rows.Close()
	out := []auditEntry{}
	for rows.Next() {
		var v auditEntry
		if e = rows.Scan(&v.Seq, &v.At, &v.KeyID, &v.IP, &v.Action, &v.Target, &v.Outcome, &v.RequestID); e != nil {
			return nil, e
		}
		out = append(out, v)
	}
	return out, rows.Err()
}

// Caller holds App.Lock and has authenticated the web administrator.
func (a *App) keyAdmin(c keyCommand, ip string) (any, error) {
	unavailable := errors.New("密钥或审计存储不可用")
	switch c.Action {
	case "plans":
		return a.gateway.pendingPlans(), nil
	case "approve", "reject":
		return a.gateway.review(c, ip)
	case "list":
		keys, err := a.keys()
		if err != nil {
			return nil, unavailable
		}
		return map[string]any{"keys": keys, "scopes": scopeLabels}, nil
	case "audit":
		entries, err := a.auditPage(c)
		if err != nil {
			return nil, unavailable
		}
		return entries, nil
	case "create", "edit", "enable", "disable", "rotate", "revoke":
	default:
		return nil, errors.New("未知密钥操作")
	}
	var k keyInfo
	var digest []byte
	var err error
	if c.Action == "create" {
		k.ID = nonce(12)
		k.keyPolicy = c.Policy
		k.Enabled = true
	} else {
		k, digest, err = a.lookupKey(c.ID)
		if err != nil || k.Revoked != 0 || k.Version != c.Version {
			return nil, errors.New("密钥已更新或已撤销，请刷新")
		}
		switch c.Action {
		case "edit":
			c.Policy.Enabled = k.Enabled
			k.keyPolicy = c.Policy
		case "enable":
			k.Enabled = true
		case "disable":
			k.Enabled = false
		case "revoke":
			k.Enabled = false
			k.Revoked = time.Now().Unix()
			digest = []byte{}
		}
	}
	if c.Action != "revoke" && c.Action != "disable" {
		if err = k.validate(); err != nil {
			return nil, err
		}
	}
	token := ""
	if c.Action == "create" || c.Action == "rotate" {
		token = "sr_live_" + k.ID + "." + nonce(32)
		d := sha256.Sum256([]byte(token))
		digest = d[:]
	}
	raw, _ := json.Marshal(k.keyPolicy)
	tx, err := a.db.Begin()
	if err != nil {
		return nil, unavailable
	}
	defer tx.Rollback()
	if c.Action == "create" {
		_, err = tx.Exec("INSERT INTO mcp_keys(id,digest,policy,created) VALUES(?,?,?,?)", k.ID, digest, string(raw), time.Now().Unix())
	} else {
		_, err = tx.Exec("UPDATE mcp_keys SET digest=?,policy=?,revoked=?,version=version+1 WHERE id=?", digest, string(raw), k.Revoked, k.ID)
	}
	target := fmt.Sprintf("v%d", k.Version+1)
	if c.Action == "create" || c.Action == "edit" {
		target += fmt.Sprintf(" %s rpm=%d ips=%d exp=%d approval=%t", strings.Join(k.Scopes, ","), k.RPM, len(k.IPs), k.Expires, k.RequireApproval)
	}
	if err != nil || recordAudit(tx, auditEntry{KeyID: k.ID, IP: ip, Action: "admin." + c.Action, Target: target, Outcome: "ok", RequestID: nonce(12)}) != nil || tx.Commit() != nil {
		return nil, unavailable
	}
	for id, plan := range a.gateway.plans {
		if plan.KeyID == k.ID {
			delete(a.gateway.plans, id)
		}
	}
	return map[string]string{"id": k.ID, "token": token}, nil
}

// Only the configured HTTP proxy can supply client identity. Never trust the
// first X-Forwarded-For entry from an untrusted forwarding chain.
func mcpPeer(r *http.Request) (string, bool) {
	host, _, _ := net.SplitHostPort(r.RemoteAddr)
	addr, err := netip.ParseAddr(host)
	if err != nil {
		return "", false
	}
	addr = addr.Unmap()
	if trusted, err := netip.ParseAddr(env("MCP_TRUSTED_PROXY", "")); err == nil && addr == trusted.Unmap() {
		parts := strings.Split(strings.Join(r.Header.Values("X-Forwarded-For"), ","), ",")
		client, e := netip.ParseAddr(strings.TrimSpace(parts[len(parts)-1]))
		if e != nil || r.Header.Get("X-Forwarded-Proto") != "https" {
			return addr.String(), false
		}
		return client.Unmap().String(), true
	}
	return addr.String(), r.TLS != nil || addr.IsLoopback()
}
func (a *App) bearer(r *http.Request) (keyInfo, bool) {
	parts := strings.Fields(r.Header.Get("Authorization"))
	if len(r.Header.Values("Authorization")) != 1 || len(parts) != 2 || !strings.EqualFold(parts[0], "Bearer") || !strings.HasPrefix(parts[1], "sr_live_") {
		return keyInfo{}, false
	}
	id, secret, ok := strings.Cut(parts[1][8:], ".")
	if !ok || len(id) != 16 || len(secret) != 43 {
		return keyInfo{}, false
	}
	k, sum, err := a.lookupKey(id)
	digest := sha256.Sum256([]byte(parts[1]))
	if err != nil || subtle.ConstantTimeCompare(sum, digest[:]) != 1 {
		return keyInfo{}, false
	}
	return k, true
}
