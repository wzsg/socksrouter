package main

import (
	"context"
	"embed"
	"io/fs"
	"log"
	"net"
	"net/http"
	"os"
	"os/signal"
	"strings"
	"sync"
	"syscall"
	"time"
	_ "time/tzdata"
)

//go:embed all:web/dist
var assets embed.FS

func env(key, d string) string {
	if v := os.Getenv(key); v != "" {
		return v
	}
	return d
}
func (a *App) handler() http.Handler {
	root, e := fs.Sub(assets, "web/dist")
	must(e)
	files := http.FileServer(http.FS(root))
	mux := http.NewServeMux()
	mux.Handle("/favicon.ico", files)
	mux.HandleFunc("/api/", a.api)
	mux.Handle("/mcp", a.mcpHandler())
	mux.HandleFunc("/health", func(w http.ResponseWriter, r *http.Request) { w.Write([]byte("ok")) })
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		if !strings.HasPrefix(r.URL.Path, "/assets/") {
			r.URL.Path = "/"
		}
		files.ServeHTTP(w, r)
	})
	protected := http.NewCrossOriginProtection().Handler(mux)
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("Content-Security-Policy", "default-src 'self'; style-src 'self' 'unsafe-inline'; frame-ancestors 'none'; base-uri 'none'")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		protected.ServeHTTP(w, r)
	})
}
func main() {
	time.Local, _ = time.LoadLocation("Asia/Shanghai")
	a := openApp(env("DATA_DIR", "data"))
	defer a.db.Close()
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	l, e := net.Listen("tcp", env("SOCKS_ADDR", "127.0.0.1:1080"))
	must(e)
	web, e := net.Listen("tcp", env("WEB_ADDR", "127.0.0.1:8080"))
	must(e)
	server := http.Server{Handler: a.handler(), ReadTimeout: 15 * time.Second, WriteTimeout: 150 * time.Second, IdleTimeout: 60 * time.Second}
	log.Println("Web", web.Addr(), "SOCKS5", l.Addr())
	go func() {
		if e := server.Serve(web); e != http.ErrServerClosed {
			log.Print(e)
			stop()
		}
	}()
	var wg sync.WaitGroup
	wg.Go(func() {
		slots := make(chan struct{}, 10000)
		for {
			c, e := l.Accept()
			if e != nil {
				stop()
				return
			}
			select {
			case slots <- struct{}{}:
				wg.Go(func() { defer func() { <-slots }(); a.serve(c) })
			default:
				c.Close()
			}
		}
	})
	tick := time.NewTicker(time.Second)
	defer tick.Stop()
	for i := 0; ; i++ {
		select {
		case <-ctx.Done():
			l.Close()
			a.Lock()
			a.kick(0, 0)
			a.Unlock()
			end, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			server.Shutdown(end)
			cancel()
			done := make(chan struct{})
			go func() { wg.Wait(); close(done) }()
			select {
			case <-done:
			case <-time.After(time.Second * 3):
			}
			a.flush()
			return
		case <-tick.C:
			a.maintain()
			if i%10 == 0 {
				a.flush()
			}
			if i%60 == 0 {
				a.Lock()
				clear(a.attempts)
				a.Unlock()
			}
			if i%86400 == 0 {
				a.db.Exec("DELETE FROM udp_traffic WHERE hour<?", time.Now().Unix()/3600-8760)
				a.db.Exec("DELETE FROM traffic WHERE hour<?", time.Now().Unix()/3600-8760)
			}
		}
	}
}
