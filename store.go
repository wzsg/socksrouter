package main

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/subtle"
	"database/sql"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"golang.org/x/crypto/argon2"
	"log"
	_ "modernc.org/sqlite"
	"net"
	"os"
	"sync"
	"time"
)

type UserGroup struct {
	ID   int
	Name string
}
type User struct {
	GroupID                            int
	DisplayName                        string
	UDPFallback                        bool
	UDP                                bool
	MaxUDP                             int
	ID, Node, Max                      int
	Name, Note, Expires, Cycle, Period string
	Enabled                            bool
	Limit, Used                        int64
}
type Node struct {
	ProviderID int
	Expires    string // Optional supplier date. Informational only, independent of Enabled.
	ExitCheck
	UDP                         bool
	RelayMode, RelayHost        string
	ID, Port                    int
	Name, Host, Protocol, Login string
	Enabled, HasPassword        bool
}
type Settings struct {
	AllowUDPFallback                       bool
	UDP, DefaultUDP                        bool
	MaxUDP, UserUDP, UDPIdle, PPS, UDPTest int
	Timeout, Idle, Max                     int
	LogTargets                             bool
}
type Event struct{ Time, Kind, Message string }
type Config struct {
	Groups                     map[int]UserGroup
	Admin, Hash                string
	Next                       int
	Users                      map[int]User
	Nodes                      map[int]Node
	Hashes, Secrets, Passwords map[int]string
	Settings                   Settings
	Events                     []Event
}
type Key struct {
	Protocol   string
	Hour       int64
	User, Node string
}
type Count struct{ Up, Down int64 }
type Bucket struct {
	Key
	Count
}
type Conn struct {
	Fallback                        bool
	Protocol                        string
	RelayPort, ClientPort           int
	LastActive                      time.Time
	PacketsUp, PacketsDown, Dropped int64
	Recent                          []string
	stopped                         bool
	ID, UID, NodeID                 int
	User, Exit, Source, Target      string
	Start                           time.Time
	Count
	client, remote net.Conn
}
type App struct {
	gateway     *mcpGateway
	commitAudit *auditEntry
	pool        udpPool
	rates       map[int]packetRate
	sync.Mutex
	Config
	db       *sql.DB
	box      cipher.AEAD
	pending  map[Key]Count
	sessions map[string]time.Time
	attempts map[string]int
	live     map[int]*Conn
	seq      int
	started  time.Time
	total    Count
}

func must(e error) {
	if e != nil {
		panic(e)
	}
}
func openApp(dir string) *App {
	must(os.MkdirAll(dir, 0700))
	db, e := sql.Open("sqlite", dir+"/socksrouter.db")
	must(e)
	db.SetMaxOpenConns(1)
	_, e = db.Exec(`PRAGMA locking_mode=EXCLUSIVE; PRAGMA journal_mode=WAL;
 CREATE TABLE IF NOT EXISTS providers(
 id INTEGER PRIMARY KEY AUTOINCREMENT,
 name TEXT NOT NULL CHECK(trim(name) <> ''),
 website TEXT NOT NULL CHECK(trim(website) <> ''),
 account TEXT NOT NULL DEFAULT '',
 password BLOB NOT NULL DEFAULT '',
 note TEXT NOT NULL DEFAULT '');
 CREATE TABLE IF NOT EXISTS config(id INTEGER PRIMARY KEY CHECK(id=1), body BLOB NOT NULL);
 CREATE TABLE IF NOT EXISTS udp_traffic(hour INTEGER,user TEXT,node TEXT,up INTEGER,down INTEGER,PRIMARY KEY(hour,user,node));
 CREATE TABLE IF NOT EXISTS traffic(hour INTEGER,user TEXT,node TEXT,up INTEGER,down INTEGER,PRIMARY KEY(hour,user,node));`)
	must(e)
	_, e = db.Exec(mcpSchema)
	must(e)
	a := &App{pool: loadPool(), rates: map[int]packetRate{}, db: db, started: time.Now(), sessions: map[string]time.Time{}, attempts: map[string]int{}, pending: map[Key]Count{}, live: map[int]*Conn{}}
	a.Config = Config{Users: map[int]User{}, Nodes: map[int]Node{}, Hashes: map[int]string{}, Secrets: map[int]string{}, Passwords: map[int]string{}, Settings: Settings{Timeout: 10, Idle: 300, Max: 10000, UDP: true, DefaultUDP: true, MaxUDP: a.pool.capacity(), UserUDP: 10, UDPIdle: 300, PPS: 1000, UDPTest: 5}, Events: []Event{}}
	var b []byte
	e = db.QueryRow("SELECT body FROM config WHERE id=1").Scan(&b)
	if e != sql.ErrNoRows {
		must(e)
		must(json.Unmarshal(b, &a.Config))
	}
	if a.Groups == nil {
		a.Groups = make(map[int]UserGroup)
	}
	if a.Settings.MaxUDP > a.pool.capacity() {
		a.Settings.MaxUDP = a.pool.capacity()
	}
	path := dir + "/master.key"
	var hasProviderSecrets bool
	must(db.QueryRow("SELECT EXISTS(SELECT 1 FROM providers WHERE length(password)>0)").Scan(&hasProviderSecrets))
	key, e := os.ReadFile(path)
	if errors.Is(e, os.ErrNotExist) && len(a.Secrets) == 0 && !hasProviderSecrets {
		key = random(32)
		e = os.WriteFile(path, key, 0600)
	}
	must(e)
	block, e := aes.NewCipher(key)
	must(e)
	a.box, e = cipher.NewGCMWithRandomNonce(block)
	must(e)
	for id := range a.Secrets {
		_, e = a.secret(id)
		must(e)
	}
	return a
}
func random(n int) []byte { b := make([]byte, n); _, e := rand.Read(b); must(e); return b }

var enc = base64.RawStdEncoding
var workers = make(chan struct{}, 4)

func derive(password string, salt []byte) []byte {
	workers <- struct{}{}
	defer func() { <-workers }()
	return argon2.IDKey([]byte(password), salt, 2, 32768, 1, 32)
}
func hash(p string) string { s := random(16); return enc.EncodeToString(append(s, derive(p, s)...)) }
func check(p, h string) bool {
	b, e := enc.DecodeString(h)
	return e == nil && len(b) == 48 && subtle.ConstantTimeCompare(b[16:], derive(p, b[:16])) == 1
}
func (a *App) secret(id int) (string, error) {
	if a.Secrets[id] == "" {
		return "", nil
	}
	b, e := enc.DecodeString(a.Secrets[id])
	if e != nil {
		return "", e
	}
	p, e := a.box.Open(nil, nil, b, []byte(fmt.Sprint(id)))
	return string(p), e
}
func (a *App) event(kind, msg string) {
	a.Events = append([]Event{{time.Now().Format("01-02 15:04:05"), kind, msg}}, a.Events[:min(499, len(a.Events))]...)
}

// Call with the state lock held. Quota counters and hourly deltas commit together.
func (a *App) save() error {
	tx, e := a.db.Begin()
	if e != nil {
		return e
	}
	defer tx.Rollback()
	b, e := json.Marshal(a.Config)
	if e != nil {
		return e
	}
	_, e = tx.Exec("INSERT OR REPLACE INTO config VALUES(1,?)", b)
	if e != nil {
		return e
	}
	for k, c := range a.pending {
		table := "traffic"
		if k.Protocol == "UDP" {
			table = "udp_traffic"
		}
		_, e = tx.Exec("INSERT INTO "+table+" VALUES(?,?,?,?,?) ON CONFLICT DO UPDATE SET up=up+excluded.up,down=down+excluded.down", k.Hour, k.User, k.Node, c.Up, c.Down)
		if e != nil {
			return e
		}
	}
	if a.commitAudit != nil {
		if err := recordAudit(tx, *a.commitAudit); err != nil {
			return err
		}
	}
	if e = tx.Commit(); e == nil {
		clear(a.pending)
	}
	return e
}
func (a *App) history(from, to int64) ([]Bucket, error) {
	if e := a.save(); e != nil {
		return nil, e
	}
	rows, e := a.db.Query("SELECT *,'TCP' FROM traffic WHERE hour>=?1 AND hour<?2 UNION ALL SELECT *,'UDP' FROM udp_traffic WHERE hour>=?1 AND hour<?2 ORDER BY hour", from, to)
	if e != nil {
		return nil, e
	}
	defer rows.Close()
	out := []Bucket{}
	for rows.Next() {
		var b Bucket
		if e = rows.Scan(&b.Hour, &b.User, &b.Node, &b.Up, &b.Down, &b.Protocol); e != nil {
			return nil, e
		}
		out = append(out, b)
	}
	return out, rows.Err()
}
func period(cycle string) string {
	switch cycle {
	case "day":
		return time.Now().Format(time.DateOnly)
	case "month":
		return time.Now().Format("2006-01")
	}
	return ""
}
func (a *App) maintain() {
	a.Lock()
	defer a.Unlock()
	for id, u := range a.Users {
		if p := period(u.Cycle); p != u.Period {
			u.Period = p
			u.Used = 0
			a.Users[id] = u
		}
		if !usable(u) {
			a.kick(id, 0)
		}
	}
	for k, t := range a.sessions {
		if time.Now().After(t) {
			delete(a.sessions, k)
		}
	}
}
func (a *App) flush() {
	a.Lock()
	defer a.Unlock()
	if e := a.save(); e != nil {
		log.Print(e)
	}
}

func (a *App) today(protocol string) Count {
	table := "traffic"
	if protocol == "UDP" {
		table = "udp_traffic"
	}
	t := time.Now()
	h := t.Unix()/3600 - int64(t.Hour())
	var b Count
	if err := a.db.QueryRow("SELECT coalesce(sum(up),0),coalesce(sum(down),0) FROM "+table+" WHERE hour>=?", h).Scan(&b.Up, &b.Down); err != nil {
		log.Print(err)
	}
	for k, c := range a.pending {
		if k.Hour >= h && protocol == k.Protocol {
			b.Up += c.Up
			b.Down += c.Down
		}
	}
	return b
}
