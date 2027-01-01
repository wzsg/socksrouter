package main

import (
	"crypto/sha256"
	"encoding/json"
	"errors"
	"net/url"
	"strings"
)

// The web UI may have saved a URL with query tokens. Never include those in
// MCP results. No provider URL is fetched by the server.
func publicProviderWebsite(raw string) string {
	u, err := url.Parse(raw)
	if err != nil || u.Hostname() == "" || u.User != nil || (u.Scheme != "https" && u.Scheme != "http") {
		return ""
	}
	u.RawQuery = ""
	u.ForceQuery = false
	u.Fragment = ""
	u.RawFragment = ""
	return u.String()
}

func (a *App) linkTarget(k keyInfo, id int) (Provider, error) {
	if !k.can("providers:write") || !k.can("nodes:write") {
		return Provider{}, errors.New("关联供应商需要 providers:write 与 nodes:write 权限")
	}
	p := Provider{ID: id}
	if id != 0 {
		if err := a.db.QueryRow("SELECT name FROM providers WHERE id=?", id).Scan(&p.Name); err != nil {
			return Provider{}, errors.New("目标供应商不存在或无法读取")
		}
	}
	return p, nil
}

// Only provider assignment changes. Include the old owner and node identity
// in the fingerprint so a concurrent edit cannot silently move a different node.
func (a *App) describeProviderLinks(k keyInfo, p *changePlan) error {
	target, err := a.linkTarget(k, num(p.Arguments, "provider_id"))
	if err != nil {
		return err
	}
	links := []obj{}
	snapshot := []any{target.ID, target.Name}
	changed := 0
	for _, raw := range p.Arguments["node_ids"].([]any) {
		id := int(raw.(float64))
		n, ok := a.Nodes[id]
		if !ok {
			return errors.New("存在无效的节点 ID，整批未处理")
		}
		snapshot = append(snapshot, n.ID, n.Name, n.Host, n.Port, n.Protocol, n.ProviderID)
		links = append(links, obj{"node_id": id, "previous_provider_id": n.ProviderID})
		if n.ProviderID != target.ID {
			changed++
		}
	}
	p.Impact = obj{"provider_id": target.ID, "nodes": links, "change_count": changed, "disconnect_count": 0}
	if k.can("providers:read") && target.ID != 0 {
		p.Impact["provider_name"] = target.Name
	}
	raw, _ := json.Marshal(snapshot)
	p.fingerprint = sha256.Sum256(raw)
	return nil
}

// A provider patch never accepts secrets, account details, or free-form notes.
// Look up the original record under the app lock, preserving omitted fields.
func (a *App) providerPatch(p *changePlan) (Provider, error) {
	all, err := a.providers()
	if err != nil {
		return Provider{}, errors.New("无法读取供应商")
	}
	q := p.Arguments
	id := num(q, "id")
	next, found := all[id]
	if p.Operation != "create_provider" && !found {
		return Provider{}, errors.New("供应商不存在")
	}
	if p.Operation == "delete_provider" {
		return next, nil
	}
	if q["name"] == nil && q["website"] == nil {
		return Provider{}, errors.New("请提供名称或公开网址")
	}
	if q["name"] != nil {
		next.Name = str(q, "name")
	}
	if q["website"] != nil {
		next.Website = str(q, "website")
	}
	if err := normalizeProvider(&next); err != nil {
		return Provider{}, err
	}
	if !checkText(next.Name) {
		return Provider{}, errors.New("供应商名称无效")
	}
	if q["website"] != nil && (strings.ContainsAny(next.Website, "?#") || publicProviderWebsite(next.Website) == "") {
		return Provider{}, errors.New("请提供不含凭据、查询参数和片段的公开网址")
	}
	for key, other := range all {
		if key != id && strings.EqualFold(other.Name, next.Name) {
			return Provider{}, errors.New("供应商名称已存在")
		}
	}
	return next, nil
}

func (a *App) describeProvider(k keyInfo, p *changePlan) error {
	next, err := a.providerPatch(p)
	if err != nil {
		return err
	}
	impact := obj{"disconnect_count": 0}
	snapshot := []any{next.ID, next.Name, next.Website}
	if next.ID != 0 {
		var oldName, oldWebsite string
		var savedPassword []byte
		if err := a.db.QueryRow("SELECT name,website,password FROM providers WHERE id=?", next.ID).Scan(&oldName, &oldWebsite, &savedPassword); err != nil {
			return errors.New("无法读取供应商")
		}
		snapshot = append(snapshot, oldName, oldWebsite)
		linked := 0
		for _, id := range sortedIDs(a.Nodes) {
			if a.Nodes[id].ProviderID == next.ID {
				linked++
				snapshot = append(snapshot, id)
			}
		}
		impact["provider_id"] = next.ID
		impact["linked_nodes"] = linked
		if k.can("providers:read") {
			impact["previous_name"] = oldName
			impact["previous_website"] = publicProviderWebsite(oldWebsite)
		}
		if p.Operation == "delete_provider" {
			if linked != 0 {
				return errors.New("供应商仍有关联节点（含停用节点），请先解除或更改关联")
			}
			// A changed password must invalidate a pending deletion. Only the
			// fingerprint is kept in the plan, never the private fields themselves.
			snapshot = append(snapshot, next.Account, next.Note, savedPassword)
			impact["warning"] = "将永久删除此供应商及其保存的账号、密码和备注"
		}
	}
	p.Impact = impact
	raw, _ := json.Marshal(snapshot)
	p.fingerprint = sha256.Sum256(raw)
	return nil
}

func (a *App) applyProvider(p *changePlan, result obj) (any, error) {
	if p.Operation == "delete_provider" {
		if err := a.deleteProvider(num(p.Arguments, "id")); err != nil {
			return nil, errors.New("删除供应商失败，未保存变更")
		}
	} else {
		next, err := a.providerPatch(p)
		if err != nil {
			return nil, err
		}
		id, err := a.saveProvider(Input{Provider: next})
		if err != nil {
			return nil, errors.New("保存供应商失败，未保存变更")
		}
		if next.ID == 0 {
			result["created_id"] = id
		}
		result["provider_id"] = id
	}
	return result, nil
}
