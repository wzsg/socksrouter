package main

import (
	"database/sql"
	"errors"
	"fmt"
	"net/url"
	"strings"
)

type Provider struct {
	ID                           int
	Name, Website, Account, Note string
	HasPassword                  bool
}

func (a *App) providers() (map[int]Provider, error) {
	rows, err := a.db.Query("SELECT id,name,website,account,note,password<>'' FROM providers ORDER BY id")
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := make(map[int]Provider)
	for rows.Next() {
		var p Provider
		if err = rows.Scan(&p.ID, &p.Name, &p.Website, &p.Account, &p.Note, &p.HasPassword); err != nil {
			return nil, err
		}
		out[p.ID] = p
	}
	return out, rows.Err()
}

func (a *App) providerExists(id int) bool {
	var found bool
	return id == 0 || (a.db.QueryRow("SELECT EXISTS(SELECT 1 FROM providers WHERE id=?)", id).Scan(&found) == nil && found)
}

func (a *App) providerPassword(id int) (string, error) {
	var ciphertext []byte
	if err := a.db.QueryRow("SELECT password FROM providers WHERE id=?", id).Scan(&ciphertext); err != nil {
		return "", err
	}
	if len(ciphertext) == 0 {
		return "", nil
	}
	plain, err := a.box.Open(nil, nil, ciphertext, []byte(fmt.Sprintf("provider:%d", id)))
	return string(plain), err
}

func normalizeProvider(p *Provider) error {
	p.Name = strings.TrimSpace(p.Name)
	p.Website = strings.TrimSpace(p.Website)
	if !validName(p.Name) || p.Website == "" {
		return errors.New("名称和网址必填")
	}
	if !strings.Contains(p.Website, "://") {
		p.Website = "https://" + p.Website
	}
	u, e := url.Parse(p.Website)
	if e != nil || u.Hostname() == "" || u.User != nil || (u.Scheme != "https" && u.Scheme != "http") || strings.ContainsAny(p.Website, "\r\n\t\\ ") {
		return errors.New("请输入有效的 HTTP 或 HTTPS 网址")
	}
	return nil
}

// Web and MCP callers hold App.Lock. MCP edits and their audit record must
// commit together, even though providers live outside the config document.
func (a *App) commitProvider(tx *sql.Tx, id int) error {
	if a.commitAudit != nil {
		a.commitAudit.Target += fmt.Sprintf(" provider_id=%d", id)
		if err := recordAudit(tx, *a.commitAudit); err != nil {
			return err
		}
	}
	return tx.Commit()
}

func (a *App) saveProvider(q Input) (int, error) {
	p := q.Provider
	if err := normalizeProvider(&p); err != nil {
		return 0, err
	}
	if !a.providerExists(p.ID) {
		return 0, errors.New("供应商不存在")
	}
	tx, e := a.db.Begin()
	if e != nil {
		return 0, e
	}
	defer tx.Rollback()
	if p.ID == 0 {
		result, e := tx.Exec("INSERT INTO providers(name,website,account,note) VALUES(?,?,?,?)", p.Name, p.Website, p.Account, p.Note)
		if e != nil {
			return 0, e
		}
		id, e := result.LastInsertId()
		if e != nil {
			return 0, e
		}
		p.ID = int(id)
	} else {
		_, e = tx.Exec("UPDATE providers SET name=?,website=?,account=?,note=? WHERE id=?", p.Name, p.Website, p.Account, p.Note, p.ID)
		if e != nil {
			return 0, e
		}
	}
	if q.Clear || q.Password != "" {
		var value any = ""
		if !q.Clear {
			value = a.box.Seal(nil, nil, []byte(q.Password), []byte(fmt.Sprintf("provider:%d", p.ID)))
		}
		if _, e = tx.Exec("UPDATE providers SET password=? WHERE id=?", value, p.ID); e != nil {
			return 0, e
		}
	}
	if e = a.commitProvider(tx, p.ID); e != nil {
		return 0, e
	}
	a.event("操作", "保存代理供应商 "+p.Name)
	return p.ID, nil
}
func (a *App) deleteProvider(id int) error {
	for _, n := range a.Nodes {
		if n.ProviderID == id {
			return errors.New("请先解除或更改关联节点的供应商")
		}
	}
	if id <= 0 || !a.providerExists(id) {
		return errors.New("供应商不存在")
	}
	tx, err := a.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if _, err = tx.Exec("DELETE FROM providers WHERE id=?", id); err != nil {
		return err
	}
	if err = a.commitProvider(tx, id); err != nil {
		return err
	}
	a.event("操作", fmt.Sprintf("删除代理供应商 #%d", id))
	return nil
}
