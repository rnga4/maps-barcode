package main

import (
	"crypto/rand"
	"crypto/subtle"
	"database/sql"
	"encoding/base64"
	"encoding/csv"
	"encoding/json"
	"fmt"
	"html/template"
	"image/color"
	"log"
	"net"
	"net/http"
	"net/url"
	"os"
	"strings"
	"sync"
	"time"

	_ "github.com/mattn/go-sqlite3"
	"github.com/skip2/go-qrcode"
)

var db *sql.DB

type Link struct {
	ID          int    `json:"id"`
	ShortCode   string `json:"short_code"`
	Category    string `json:"category"`
	TargetURL   string `json:"target_url"`
	ClickCount  int    `json:"click_count"`
	LastDevice  string `json:"last_device"`
	LastScanned string `json:"last_scanned"`
	CreatedAt   string `json:"created_at"`
	StoreName   string `json:"store_name"`
}

type BioItem struct {
	Label string `json:"label"`
	URL   string `json:"url"`
}

type DailyStat struct {
	Date  string `json:"date"`
	Count int    `json:"count"`
}

type DeviceStat struct {
	Device string `json:"device"`
	Count  int    `json:"count"`
}

type authFailEntry struct {
	fails     int
	blockedAt time.Time
}

var (
	authMu       sync.Mutex
	authFailures = make(map[string]*authFailEntry)
)

var reservedShortCodes = map[string]bool{
	"r": true, "qr": true, "avatar": true, "api": true,
}

func validShortCode(code string) bool {
	if code == "" || len(code) > 64 || reservedShortCodes[code] {
		return false
	}
	prevDash := true // tolak tanda hubung di awal
	for i := 0; i < len(code); i++ {
		c := code[i]
		switch {
		case c >= 'a' && c <= 'z', c >= '0' && c <= '9':
			prevDash = false
		case c == '-':
			if prevDash {
				return false
			}
			prevDash = true
		default:
			return false
		}
	}
	return !prevDash // tolak tanda hubung di akhir
}

// generateShortCode makes a random code for booked QR codes; i/l/o/0/1 are
// skipped so a printed code stays unambiguous.
func generateShortCode() (string, error) {
	const alphabet = "abcdefghjkmnpqrstuvwxyz23456789"
	buf := make([]byte, 5)
	if _, err := rand.Read(buf); err != nil {
		return "", err
	}
	out := make([]byte, 0, len(buf)+3)
	out = append(out, "qr-"...)
	for _, b := range buf {
		out = append(out, alphabet[int(b)%len(alphabet)])
	}
	return string(out), nil
}

func normalizeURL(raw string) string {
	u := strings.TrimSpace(raw)
	if u == "" {
		return ""
	}
	lower := strings.ToLower(u)
	if strings.HasPrefix(lower, "http://") || strings.HasPrefix(lower, "https://") ||
		strings.HasPrefix(lower, "mailto:") || strings.HasPrefix(lower, "tel:") {
		return u
	}
	return "https://" + u
}

func parseBioItems(raw string) []BioItem {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return nil
	}

	var jsonItems []BioItem
	if strings.HasPrefix(trimmed, "[") && json.Unmarshal([]byte(trimmed), &jsonItems) == nil {
		out := make([]BioItem, 0, len(jsonItems))
		for _, it := range jsonItems {
			u := normalizeURL(it.URL)
			if u != "" {
				lbl := strings.TrimSpace(it.Label)
				if lbl == "" {
					lbl = u
				}
				out = append(out, BioItem{Label: lbl, URL: u})
			}
		}
		return out
	}

	lines := strings.Split(trimmed, "\n")
	out := make([]BioItem, 0, len(lines))
	for _, line := range lines {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		parts := strings.SplitN(line, "|", 2)
		if len(parts) == 2 {
			lbl := strings.TrimSpace(parts[0])
			u := normalizeURL(parts[1])
			if u != "" {
				if lbl == "" {
					lbl = u
				}
				out = append(out, BioItem{Label: lbl, URL: u})
			}
		} else {
			u := normalizeURL(line)
			if u != "" {
				out = append(out, BioItem{Label: u, URL: u})
			}
		}
	}
	return out
}

func buildPublicBaseURL(r *http.Request) string {
	if base := strings.TrimRight(strings.TrimSpace(os.Getenv("PUBLIC_BASE_URL")), "/"); base != "" {
		return base
	}

	scheme := "http"
	if proto := r.Header.Get("X-Forwarded-Proto"); proto != "" {
		scheme = strings.Split(proto, ",")[0]
	} else if r.TLS != nil {
		scheme = "https"
	}

	host := r.Host
	if fwdHost := r.Header.Get("X-Forwarded-Host"); fwdHost != "" {
		host = strings.Split(fwdHost, ",")[0]
	}
	return fmt.Sprintf("%s://%s", strings.TrimSpace(scheme), strings.TrimSpace(host))
}

func clientIP(r *http.Request) string {
	if xff := r.Header.Get("X-Forwarded-For"); xff != "" {
		parts := strings.Split(xff, ",")
		if ip := strings.TrimSpace(parts[0]); ip != "" {
			return ip
		}
	}
	if xri := strings.TrimSpace(r.Header.Get("X-Real-IP")); xri != "" {
		return xri
	}
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err == nil && host != "" {
		return host
	}
	return r.RemoteAddr
}

func basicAuth(next http.HandlerFunc) http.HandlerFunc {
	user := strings.TrimSpace(os.Getenv("AUTH_USER"))
	pass := os.Getenv("AUTH_PASS")

	return func(w http.ResponseWriter, r *http.Request) {
		if user == "" || pass == "" {
			next(w, r)
			return
		}

		ip := clientIP(r)
		now := time.Now()

		authMu.Lock()
		entry := authFailures[ip]
		if entry != nil && !entry.blockedAt.IsZero() {
			if now.Sub(entry.blockedAt) < 5*time.Minute {
				authMu.Unlock()
				http.Error(w, "Terlalu banyak percobaan login gagal. Coba lagi beberapa menit.", http.StatusTooManyRequests)
				return
			}
			delete(authFailures, ip)
			entry = nil
		}
		authMu.Unlock()

		reqUser, reqPass, ok := r.BasicAuth()
		userMatch := ok && subtle.ConstantTimeCompare([]byte(reqUser), []byte(user)) == 1
		passMatch := ok && subtle.ConstantTimeCompare([]byte(reqPass), []byte(pass)) == 1

		if !userMatch || !passMatch {
			authMu.Lock()
			if entry == nil {
				entry = &authFailEntry{}
				authFailures[ip] = entry
			}
			entry.fails++
			if entry.fails >= 8 {
				entry.blockedAt = now
				log.Printf("auth rate limit triggered for IP %s after %d failed attempts", ip, entry.fails)
			}
			authMu.Unlock()

			w.Header().Set("WWW-Authenticate", `Basic realm="UMKM Dynamic QR Manager"`)
			http.Error(w, "Unauthorized", http.StatusUnauthorized)
			return
		}

		authMu.Lock()
		delete(authFailures, ip)
		authMu.Unlock()

		next(w, r)
	}
}

func ensureSchema(db *sql.DB) error {
	_, err := db.Exec(`CREATE TABLE IF NOT EXISTS links (
		id INTEGER PRIMARY KEY AUTOINCREMENT,
		short_code TEXT UNIQUE NOT NULL,
		category TEXT DEFAULT 'General',
		target_url TEXT NOT NULL,
		click_count INTEGER DEFAULT 0,
		last_device TEXT DEFAULT '-',
		last_scanned TEXT DEFAULT '-',
		created_at DATETIME DEFAULT CURRENT_TIMESTAMP
	);`)
	if err != nil {
		return err
	}

	_, err = db.Exec(`CREATE TABLE IF NOT EXISTS scan_logs (
		id INTEGER PRIMARY KEY AUTOINCREMENT,
		link_id INTEGER NOT NULL,
		short_code TEXT NOT NULL,
		device TEXT DEFAULT 'Other',
		scan_date TEXT NOT NULL,
		scanned_at DATETIME DEFAULT CURRENT_TIMESTAMP
	);`)
	if err != nil {
		return err
	}

	_, _ = db.Exec(`CREATE INDEX IF NOT EXISTS idx_scan_logs_date ON scan_logs(scan_date);`)
	_, _ = db.Exec(`CREATE INDEX IF NOT EXISTS idx_scan_logs_code ON scan_logs(short_code);`)

	if _, err := db.Exec(`CREATE TABLE IF NOT EXISTS settings (
		key TEXT PRIMARY KEY,
		value TEXT NOT NULL
	);`); err != nil {
		return err
	}
	if _, err := db.Exec(`CREATE TABLE IF NOT EXISTS qr_designs (
		short_code TEXT PRIMARY KEY,
		image TEXT NOT NULL,
		options TEXT NOT NULL DEFAULT '{}',
		updated_at DATETIME DEFAULT CURRENT_TIMESTAMP
	);`); err != nil {
		return err
	}
	_, _ = db.Exec(`ALTER TABLE qr_designs ADD COLUMN show_public INTEGER DEFAULT 0`)
	// migrate legacy single published QR -> show_public flag (once)
	var legacyCode, legacyPNG string
	_ = db.QueryRow(`SELECT value FROM settings WHERE key='public_qr_code'`).Scan(&legacyCode)
	_ = db.QueryRow(`SELECT value FROM settings WHERE key='public_qr_png'`).Scan(&legacyPNG)
	if legacyCode != "" && legacyPNG != "" {
		var anyPublic int
		_ = db.QueryRow(`SELECT COUNT(*) FROM qr_designs WHERE show_public = 1`).Scan(&anyPublic)
		if anyPublic == 0 {
			_, _ = db.Exec(`INSERT INTO qr_designs (short_code, image, options, show_public, updated_at)
				VALUES (?, ?, '{}', 1, CURRENT_TIMESTAMP)
				ON CONFLICT(short_code) DO UPDATE SET show_public = 1`, legacyCode, legacyPNG)
		}
		_, _ = db.Exec(`DELETE FROM settings WHERE key IN ('public_qr_code','public_qr_png')`)
	}

	rows, err := db.Query(`PRAGMA table_info(links)`)
	if err != nil {
		return err
	}
	defer rows.Close()

	existing := make(map[string]bool)
	for rows.Next() {
		var cid int
		var name, colType string
		var notNull int
		var dflt sql.NullString
		var pk int
		if err := rows.Scan(&cid, &name, &colType, &notNull, &dflt, &pk); err == nil {
			existing[strings.ToLower(name)] = true
		}
	}

	migrations := []struct {
		col string
		sql string
	}{
		{"category", `ALTER TABLE links ADD COLUMN category TEXT DEFAULT 'General'`},
		{"click_count", `ALTER TABLE links ADD COLUMN click_count INTEGER DEFAULT 0`},
		{"last_device", `ALTER TABLE links ADD COLUMN last_device TEXT DEFAULT '-'`},
		{"last_scanned", `ALTER TABLE links ADD COLUMN last_scanned TEXT DEFAULT '-'`},
		{"avatar", `ALTER TABLE links ADD COLUMN avatar TEXT DEFAULT ''`},
		{"store_name", `ALTER TABLE links ADD COLUMN store_name TEXT DEFAULT ''`},
	}

	for _, m := range migrations {
		if !existing[m.col] {
			log.Printf("migrating SQLite schema: adding column %s", m.col)
			if _, err := db.Exec(m.sql); err != nil {
				return fmt.Errorf("migration %s failed: %w", m.col, err)
			}
		}
	}

	return nil
}

func main() {
	dbPath := os.Getenv("DB_PATH")
	if dbPath == "" {
		dbPath = "./data/database.db"
	}

	_ = os.MkdirAll("./data", 0755)
	_ = os.MkdirAll("./static", 0755)

	dsn := dbPath
	if !strings.Contains(dsn, "?") {
		dsn += "?_busy_timeout=5000&_journal_mode=WAL"
	}

	var err error
	db, err = sql.Open("sqlite3", dsn)
	if err != nil {
		log.Fatalf("sql.Open error: %v", err)
	}
	defer db.Close()

	if err := db.Ping(); err != nil {
		log.Fatalf("db.Ping error: %v", err)
	}

	if err := ensureSchema(db); err != nil {
		log.Fatalf("ensureSchema error: %v", err)
	}

	// Dashboard lives at /admin so Cloudflare Access can protect it by path.
	http.HandleFunc("/admin", basicAuth(func(w http.ResponseWriter, r *http.Request) {
		http.ServeFile(w, r, "./static/index.html")
	}))
	http.HandleFunc("/admin/", func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "/admin", http.StatusFound)
	})
	// Public announcement page; dashboard is only at /admin.
	http.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/" {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Cache-Control", "no-cache")
		http.ServeFile(w, r, "./static/public/index.html")
	})
	http.Handle("/public/", http.StripPrefix("/public/", http.FileServer(http.Dir("./static/public"))))
	http.HandleFunc("/api/links", basicAuth(handleListLinks))
	http.HandleFunc("/api/stats", basicAuth(handleStats))
	http.HandleFunc("/api/create", basicAuth(handleCreateLink))
	http.HandleFunc("/api/update", basicAuth(handleUpdateLink))
	http.HandleFunc("/api/delete", basicAuth(handleDeleteLink))
	http.HandleFunc("/api/reset-stats", basicAuth(handleResetStats))
	http.HandleFunc("/api/export.csv", basicAuth(handleExportCSV))
	http.HandleFunc("/api/avatar", basicAuth(handleSetAvatar))
	http.HandleFunc("/api/publish-qr", basicAuth(handlePublishQR))
	http.HandleFunc("/api/save-qr-design", basicAuth(handleSaveQRDesign))
	http.HandleFunc("/api/qr-design-settings", basicAuth(handleQRDesignSettings))
	http.HandleFunc("/api/qr-design", handleQRDesignImage)
	http.HandleFunc("/api/public-examples", handlePublicQRExamples)
	http.HandleFunc("/api/published-qr", handlePublishedQR)
	http.HandleFunc("/api/config", basicAuth(handleConfig))

	// Public redirect, bio page, QR, and favicon routes
	http.HandleFunc("/favicon.ico", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "image/svg+xml; charset=utf-8")
		w.Header().Set("Cache-Control", "public, max-age=86400")
		http.ServeFile(w, r, "./static/public/favicon.svg")
	})
	http.HandleFunc("/r/", handleRedirect)
	http.HandleFunc("/qr/", handleDownloadQR)
	http.HandleFunc("/avatar/", handleAvatar)

	port := ":8080"
	log.Printf("UMKM Dynamic QR Manager running on port %s...", port)
	log.Fatal(http.ListenAndServe(port, nil))
}

func detectDevice(ua string) string {
	ua = strings.ToLower(ua)
	switch {
	case strings.Contains(ua, "android"):
		return "Android"
	case strings.Contains(ua, "iphone"), strings.Contains(ua, "ipad"):
		return "iOS"
	case strings.Contains(ua, "windows"), strings.Contains(ua, "macintosh"), strings.Contains(ua, "linux"):
		return "Desktop"
	default:
		return "Other"
	}
}

var bioTmpl = template.Must(template.New("bio").Parse(`<!DOCTYPE html>
<html lang="id">
<head>
	<meta charset="UTF-8">
	<meta name="viewport" content="width=device-width, initial-scale=1.0, viewport-fit=cover">
	<meta name="theme-color" content="#f9fbfd">
	<meta name="robots" content="noindex">
	<link rel="icon" href="/public/favicon.svg" type="image/svg+xml">
	<title>{{.Title}} — Tautan UMKM</title>
	<style>
		:root {
			--bg: #f9fbfd;
			--card: #ffffff;
			--text: #0f172a;
			--muted: #64748b;
			--line: #e6ebf2;
			--accent: #2563eb;
			--accent-2: #0ea5e9;
			--shadow: 0 24px 60px -24px rgba(15, 23, 42, 0.28);
		}
		* { box-sizing: border-box; -webkit-tap-highlight-color: transparent; }
		body {
			margin: 0;
			min-height: 100dvh;
			display: flex;
			align-items: center;
			justify-content: center;
			padding: max(20px, env(safe-area-inset-top)) 16px max(20px, env(safe-area-inset-bottom));
			background:
				radial-gradient(120% 80% at 50% -10%, #ffffff 0%, rgba(255,255,255,0) 55%),
				linear-gradient(180deg, #f9fbfd 0%, #eef3f9 100%);
			color: var(--text);
			font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, "Helvetica Neue", sans-serif;
			-webkit-font-smoothing: antialiased;
		}
		.card {
			width: 100%;
			max-width: 420px;
			background: var(--card);
			border: 1px solid rgba(226, 232, 240, 0.9);
			border-radius: 26px;
			padding: 30px 20px 22px;
			box-shadow: var(--shadow);
			text-align: center;
			animation: rise 0.45s cubic-bezier(0.22, 1, 0.36, 1) both;
		}
		.avatar {
			width: 68px;
			height: 68px;
			margin: 0 auto 14px;
			border-radius: 50%;
			display: grid;
			place-items: center;
			background: linear-gradient(140deg, var(--accent), var(--accent-2));
			color: #fff;
			font-size: 27px;
			font-weight: 700;
			line-height: 1;
			box-shadow: 0 10px 24px -8px rgba(37, 99, 235, 0.55);
			object-fit: cover;
		}
		h1 { font-size: 21px; line-height: 1.25; margin: 0 0 6px; text-transform: capitalize; overflow-wrap: anywhere; }
		p.sub { margin: 0 0 22px; color: var(--muted); font-size: 13.5px; }
		.links { display: flex; flex-direction: column; gap: 10px; }
		a.btn {
			display: flex;
			align-items: center;
			justify-content: space-between;
			gap: 12px;
			min-height: 54px;
			padding: 13px 15px;
			border: 1px solid var(--line);
			border-radius: 16px;
			background: #fff;
			color: var(--text);
			text-decoration: none;
			font-size: 14.5px;
			font-weight: 600;
			text-align: left;
			animation: rise 0.5s cubic-bezier(0.22, 1, 0.36, 1) both;
			transition: transform 0.16s ease, border-color 0.16s ease, box-shadow 0.16s ease, background 0.16s ease;
		}
		a.btn span { overflow-wrap: anywhere; }
		a.btn svg { flex-shrink: 0; color: #94a3b8; transition: color 0.16s ease, transform 0.16s ease; }
		a.btn:hover { border-color: #c7d6ee; background: #fbfdff; transform: translateY(-1.5px); box-shadow: 0 12px 22px -16px rgba(15, 23, 42, 0.45); }
		a.btn:hover svg { color: var(--accent); transform: translateX(2px); }
		a.btn:active { transform: translateY(0) scale(.985); }
		a.btn:focus-visible { outline: 3px solid rgba(37, 99, 235, 0.35); outline-offset: 2px; }
		a.btn:nth-child(1) { animation-delay: 0.04s; }
		a.btn:nth-child(2) { animation-delay: 0.08s; }
		a.btn:nth-child(3) { animation-delay: 0.12s; }
		a.btn:nth-child(4) { animation-delay: 0.16s; }
		a.btn:nth-child(5) { animation-delay: 0.2s; }
		a.btn:nth-child(n+6) { animation-delay: 0.24s; }
		.foot { margin-top: 22px; font-size: 11px; color: #94a3b8; }
		@keyframes rise { from { opacity: 0; transform: translateY(8px); } to { opacity: 1; transform: translateY(0); } }
		@media (hover: none) {
			a.btn:hover { transform: none; box-shadow: none; background: #fff; border-color: var(--line); }
			a.btn:hover svg { color: #94a3b8; transform: none; }
		}
		@media (prefers-color-scheme: dark) {
			:root { --card: #111a2c; --text: #e6edf7; --muted: #94a3b8; --line: #22304a; --shadow: 0 24px 60px -24px rgba(0, 0, 0, 0.7); }
			body { background: radial-gradient(120% 80% at 50% -10%, #16233a 0%, rgba(0, 0, 0, 0) 55%), linear-gradient(180deg, #0b1220 0%, #0a0f19 100%); }
			.card { border-color: #1c2942; }
			a.btn { background: #0e1728; }
			a.btn:hover { background: #13203a; border-color: #2d3f5f; }
			@media (hover: none) { a.btn:hover { background: #0e1728; border-color: var(--line); } }
			.foot { color: #64748b; }
		}
		@media (prefers-reduced-motion: reduce) {
			* { animation: none !important; transition: none !important; }
		}
	</style>
</head>
<body>
	<main class="card">
		{{if .AvatarURL}}
		<img class="avatar" src="{{.AvatarURL}}" alt="">
		{{else}}
		<div class="avatar" aria-hidden="true">{{printf "%.1s" .Title}}</div>
		{{end}}
		<h1>{{.Title}}</h1>
		<p class="sub">{{if .Sub}}{{.Sub}}{{else}}Pilih tautan tujuan di bawah ini{{end}}</p>
		{{if .Items}}
		<nav class="links">
			{{range .Items}}
			<a class="btn" href="{{.URL}}" rel="noopener noreferrer"><span>{{.Label}}</span><svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="m9 18 6-6-6-6"/></svg></a>
			{{end}}
		</nav>
		{{end}}
		<div class="foot">Powered by UMKM Dynamic QR Manager</div>
	</main>
</body>
</html>`))

func handleRedirect(w http.ResponseWriter, r *http.Request) {
	code := strings.TrimPrefix(r.URL.Path, "/r/")
	if code == "" {
		http.NotFound(w, r)
		return
	}

	var linkID int
	var category, targetURL, avatar, storeName string
	err := db.QueryRow("SELECT id, category, target_url, avatar, store_name FROM links WHERE short_code = ?", code).Scan(&linkID, &category, &targetURL, &avatar, &storeName)
	if err != nil {
		http.Error(w, "Link tidak ditemukan atau sudah dihapus", http.StatusNotFound)
		return
	}

	// Preview from the dashboard must not inflate scan statistics.
	if r.URL.Query().Get("preview") != "1" {
		device := detectDevice(r.UserAgent())
		nowTime := time.Now()
		nowStr := nowTime.Format("2006-01-02 15:04")
		scanDate := nowTime.Format("2006-01-02")

		if _, err := db.Exec(
			"UPDATE links SET click_count = click_count + 1, last_device = ?, last_scanned = ? WHERE id = ?",
			device, nowStr, linkID,
		); err != nil {
			log.Printf("gagal update statistik %s: %v", code, err)
		}

		if _, err := db.Exec(
			"INSERT INTO scan_logs (link_id, short_code, device, scan_date) VALUES (?, ?, ?, ?)",
			linkID, code, device, scanDate,
		); err != nil {
			log.Printf("gagal insert scan_log %s: %v", code, err)
		}
	}

	items := []BioItem{}
	if strings.EqualFold(category, "Bio") {
		items = parseBioItems(targetURL)
	}

	// Booked but not filled yet: keep the printed QR valid and say so.
	if len(items) > 0 || strings.TrimSpace(targetURL) == "" {
		avatarURL := ""
		if avatar != "" {
			avatarURL = "/avatar/" + url.PathEscape(code)
		}
		sub := ""
		if len(items) == 0 {
			sub = "Halaman ini belum aktif. Silakan hubungi pemilik usaha."
		}
		title := strings.TrimSpace(storeName)
		if title == "" {
			title = code
		}
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		_ = bioTmpl.Execute(w, struct {
			Title     string
			Items     []BioItem
			AvatarURL string
			Sub       string
		}{
			Title:     title,
			Items:     items,
			AvatarURL: avatarURL,
			Sub:       sub,
		})
		return
	}

	http.Redirect(w, r, normalizeURL(targetURL), http.StatusFound)
}

func handleConfig(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]string{"base_url": buildPublicBaseURL(r)})
}

func handleAvatar(w http.ResponseWriter, r *http.Request) {
	code := strings.TrimPrefix(r.URL.Path, "/avatar/")
	if code == "" {
		http.NotFound(w, r)
		return
	}

	var avatar string
	if err := db.QueryRow("SELECT avatar FROM links WHERE short_code = ?", code).Scan(&avatar); err != nil || avatar == "" {
		http.NotFound(w, r)
		return
	}

	raw, err := base64.StdEncoding.DecodeString(avatar)
	if err != nil {
		http.NotFound(w, r)
		return
	}

	w.Header().Set("Content-Type", "image/jpeg")
	w.Header().Set("Cache-Control", "no-store")
	_, _ = w.Write(raw)
}

func handleSetAvatar(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
		return
	}

	r.Body = http.MaxBytesReader(w, r.Body, 2<<20)

	var req struct {
		ID    int    `json:"id"`
		Image string `json:"image"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil || req.ID == 0 {
		w.WriteHeader(http.StatusBadRequest)
		_, _ = w.Write([]byte(`{"error":"Payload tidak valid"}`))
		return
	}

	var category string
	if err := db.QueryRow("SELECT category FROM links WHERE id = ?", req.ID).Scan(&category); err != nil || !strings.EqualFold(category, "Bio") {
		w.WriteHeader(http.StatusBadRequest)
		_, _ = w.Write([]byte(`{"error":"Foto profil hanya untuk halaman Bio"}`))
		return
	}

	image := strings.TrimSpace(req.Image)
	if image == "" {
		if _, err := db.Exec("UPDATE links SET avatar = '' WHERE id = ?", req.ID); err != nil {
			log.Printf("handleSetAvatar clear error: %v", err)
			w.WriteHeader(http.StatusInternalServerError)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"status":"cleared"}`))
		return
	}

	const prefix = "data:image/jpeg;base64,"
	if !strings.HasPrefix(image, prefix) {
		w.WriteHeader(http.StatusBadRequest)
		_, _ = w.Write([]byte(`{"error":"Format foto harus JPEG"}`))
		return
	}

	raw, err := base64.StdEncoding.DecodeString(strings.TrimPrefix(image, prefix))
	if err != nil || len(raw) < 4 || raw[0] != 0xFF || raw[1] != 0xD8 || raw[2] != 0xFF {
		w.WriteHeader(http.StatusBadRequest)
		_, _ = w.Write([]byte(`{"error":"File foto tidak valid"}`))
		return
	}
	if len(raw) > 512<<10 {
		w.WriteHeader(http.StatusBadRequest)
		_, _ = w.Write([]byte(`{"error":"Foto terlalu besar (maks 512 KB)"}`))
		return
	}

	if _, err := db.Exec("UPDATE links SET avatar = ? WHERE id = ?", base64.StdEncoding.EncodeToString(raw), req.ID); err != nil {
		log.Printf("handleSetAvatar update error: %v", err)
		w.WriteHeader(http.StatusInternalServerError)
		return
	}

	w.Header().Set("Content-Type", "application/json")
	_, _ = w.Write([]byte(`{"status":"saved"}`))
}

// Publishes the QR rendered in the dashboard so the public page shows exactly
// the same colors, logo and caption.
func handlePublishQR(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
		return
	}

	r.Body = http.MaxBytesReader(w, r.Body, 8<<20)

	var req struct {
		Image     string `json:"image"`
		ShortCode string `json:"short_code"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		w.WriteHeader(http.StatusBadRequest)
		_, _ = w.Write([]byte(`{"error":"Payload tidak valid"}`))
		return
	}

	const prefix = "data:image/png;base64,"
	image := strings.TrimSpace(req.Image)
	if !strings.HasPrefix(image, prefix) {
		w.WriteHeader(http.StatusBadRequest)
		_, _ = w.Write([]byte(`{"error":"Format QR harus PNG"}`))
		return
	}

	raw, err := base64.StdEncoding.DecodeString(strings.TrimPrefix(image, prefix))
	if err != nil || len(raw) < 8 || raw[0] != 0x89 || raw[1] != 'P' || raw[2] != 'N' || raw[3] != 'G' {
		w.WriteHeader(http.StatusBadRequest)
		_, _ = w.Write([]byte(`{"error":"File QR tidak valid"}`))
		return
	}
	if len(raw) > 5<<20 {
		w.WriteHeader(http.StatusBadRequest)
		_, _ = w.Write([]byte(`{"error":"QR terlalu besar (maks 5 MB)"}`))
		return
	}

	tx, err := db.Begin()
	if err != nil {
		log.Printf("handlePublishQR transaction error: %v", err)
		w.WriteHeader(http.StatusInternalServerError)
		return
	}
	if _, err := tx.Exec(`INSERT INTO settings (key, value) VALUES ('public_qr_png', ?)
		ON CONFLICT(key) DO UPDATE SET value = excluded.value`, base64.StdEncoding.EncodeToString(raw)); err != nil {
		log.Printf("handlePublishQR save error: %v", err)
		_ = tx.Rollback()
		w.WriteHeader(http.StatusInternalServerError)
		return
	}
	if code := strings.TrimSpace(req.ShortCode); validShortCode(code) {
		if _, err := tx.Exec(`INSERT INTO settings (key, value) VALUES ('public_qr_code', ?)
			ON CONFLICT(key) DO UPDATE SET value = excluded.value`, code); err != nil {
			log.Printf("handlePublishQR code save error: %v", err)
			_ = tx.Rollback()
			w.WriteHeader(http.StatusInternalServerError)
			return
		}
	} else if _, err := tx.Exec(`DELETE FROM settings WHERE key = 'public_qr_code'`); err != nil {
		log.Printf("handlePublishQR code cleanup error: %v", err)
		_ = tx.Rollback()
		w.WriteHeader(http.StatusInternalServerError)
		return
	}
	if err := tx.Commit(); err != nil {
		log.Printf("handlePublishQR commit error: %v", err)
		w.WriteHeader(http.StatusInternalServerError)
		return
	}

	w.Header().Set("Content-Type", "application/json")
	_, _ = w.Write([]byte(`{"status":"saved"}`))
}

func handleSaveQRDesign(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, 16<<20)

	var req struct {
		ShortCode  string          `json:"short_code"`
		Image      string          `json:"image"`
		Options    json.RawMessage `json:"options"`
		ShowPublic *bool           `json:"show_public,omitempty"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil || !validShortCode(req.ShortCode) {
		http.Error(w, "Payload tidak valid", http.StatusBadRequest)
		return
	}
	const prefix = "data:image/png;base64,"
	if !strings.HasPrefix(req.Image, prefix) {
		http.Error(w, "Format QR harus PNG", http.StatusBadRequest)
		return
	}
	raw, err := base64.StdEncoding.DecodeString(strings.TrimPrefix(req.Image, prefix))
	if err != nil || len(raw) < 8 || len(raw) > 5<<20 || raw[0] != 0x89 || raw[1] != 'P' || raw[2] != 'N' || raw[3] != 'G' {
		http.Error(w, "File QR tidak valid atau terlalu besar", http.StatusBadRequest)
		return
	}
	if len(req.Options) == 0 {
		req.Options = json.RawMessage(`{}`)
	}
	if len(req.Options) > 8<<20 || !json.Valid(req.Options) {
		http.Error(w, "Pengaturan desain tidak valid", http.StatusBadRequest)
		return
	}
	var exists int
	if err := db.QueryRow(`SELECT 1 FROM links WHERE short_code = ?`, req.ShortCode).Scan(&exists); err != nil {
		http.NotFound(w, r)
		return
	}
	showVal := -1
	if req.ShowPublic != nil {
		if *req.ShowPublic { showVal = 1 } else { showVal = 0 }
	}
	if _, err := db.Exec(`INSERT INTO qr_designs (short_code, image, options, show_public, updated_at)
		VALUES (?, ?, ?, CASE WHEN ? < 0 THEN 0 ELSE ? END, CURRENT_TIMESTAMP)
		ON CONFLICT(short_code) DO UPDATE SET image = excluded.image, options = excluded.options,
		show_public = CASE WHEN ? < 0 THEN qr_designs.show_public ELSE ? END, updated_at = CURRENT_TIMESTAMP`,
		req.ShortCode, base64.StdEncoding.EncodeToString(raw), string(req.Options), showVal, showVal, showVal, showVal); err != nil {
		log.Printf("handleSaveQRDesign save error: %v", err)
		http.Error(w, "Gagal menyimpan desain QR", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	_, _ = w.Write([]byte(`{"status":"saved"}`))
}

func handleQRDesignSettings(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
		return
	}
	code := r.URL.Query().Get("code")
	if !validShortCode(code) {
		http.NotFound(w, r)
		return
	}
	var options string
	var showPublic int
	var updatedAt string
	if err := db.QueryRow(`SELECT options, show_public, COALESCE(updated_at,'') FROM qr_designs WHERE short_code = ?`, code).Scan(&options, &showPublic, &updatedAt); err != nil {
		http.NotFound(w, r)
		return
	}
	var m map[string]any
	if err := json.Unmarshal([]byte(options), &m); err != nil || m == nil {
		m = map[string]any{}
	}
	m["showPublic"] = showPublic == 1
	m["updatedAt"] = updatedAt
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	_ = json.NewEncoder(w).Encode(m)
}

func handleQRDesignImage(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
		return
	}
	code := r.URL.Query().Get("code")
	if !validShortCode(code) {
		http.NotFound(w, r)
		return
	}
	var image string
	if err := db.QueryRow(`SELECT image FROM qr_designs WHERE short_code = ?`, code).Scan(&image); err != nil {
		http.NotFound(w, r)
		return
	}
	raw, err := base64.StdEncoding.DecodeString(image)
	if err != nil {
		http.Error(w, "File QR rusak", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "image/png")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Content-Length", fmt.Sprint(len(raw)))
	_, _ = w.Write(raw)
}

// Public demo QR codes use the current public host for local destinations so
// they remain valid across local, staging, and production deployments.
func demoQRCode(r *http.Request, design string) ([]byte, error) {
	base := strings.TrimRight(buildPublicBaseURL(r), "/")
	content := ""
	foreground := color.RGBA{R: 30, G: 64, B: 175, A: 255}
	background := color.RGBA{R: 255, G: 255, B: 255, A: 255}

	switch design {
	case "royal":
		content = base + "/r/barber-shop"
	case "emerald":
		content = "https://www.google.com/maps/search/?api=1&query=barbershop+Jakarta"
		foreground = color.RGBA{R: 5, G: 150, B: 105, A: 255}
	case "amber":
		content = "https://www.google.com/search?q=katalog+barbershop+Jakarta"
		foreground = color.RGBA{R: 217, G: 119, B: 6, A: 255}
	case "berry":
		content = "https://wa.me/6282217739814?text=Halo%2C%20saya%20mau%20tanya%20soal%20QR%20dinamis%20untuk%20usaha%20saya."
		foreground = color.RGBA{R: 190, G: 24, B: 93, A: 255}
	case "dark":
		content = base + "/"
		foreground = color.RGBA{R: 24, G: 24, B: 27, A: 255}
	default:
		return nil, fmt.Errorf("desain QR tidak dikenal")
	}

	code, err := qrcode.New(content, qrcode.High)
	if err != nil {
		return nil, err
	}
	code.ForegroundColor = foreground
	code.BackgroundColor = background
	return code.PNG(768)
}

func handlePublicQRExamples(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
		return
	}

	type publicQRExample struct {
		ShortCode string `json:"short_code"`
		Category  string `json:"category"`
		ImageURL  string `json:"image_url,omitempty"`
		UpdatedAt string `json:"updated_at,omitempty"`
	}

	examples := make([]publicQRExample, 0, 8)
	rows, err := db.Query(`SELECT l.short_code, l.category, d.updated_at
		FROM qr_designs d JOIN links l ON l.short_code = d.short_code
		WHERE d.show_public = 1 AND TRIM(l.target_url) <> ''
		ORDER BY d.updated_at DESC`)
	if err != nil {
		http.Error(w, "Gagal memuat contoh QR", http.StatusInternalServerError)
		return
	}
	defer rows.Close()

	seen := map[string]bool{}
	for rows.Next() {
		var example publicQRExample
		if err := rows.Scan(&example.ShortCode, &example.Category, &example.UpdatedAt); err != nil {
			http.Error(w, "Gagal membaca contoh QR", http.StatusInternalServerError)
			return
		}
		if seen[example.ShortCode] {
			continue
		}
		seen[example.ShortCode] = true
		example.ImageURL = "/api/qr-design?code=" + example.ShortCode
		examples = append(examples, example)
	}
	if err := rows.Err(); err != nil {
		http.Error(w, "Gagal membaca contoh QR", http.StatusInternalServerError)
		return
	}

	if len(examples) == 0 {
		// backward compat: legacy single published QR
		var publishedCode, publishedImage string
		if err := db.QueryRow(`SELECT value FROM settings WHERE key = 'public_qr_png'`).Scan(&publishedImage); err == nil && publishedImage != "" {
			_ = db.QueryRow(`SELECT value FROM settings WHERE key = 'public_qr_code'`).Scan(&publishedCode)
			ex := publicQRExample{ShortCode: publishedCode, Category: "QR custom", ImageURL: "/api/published-qr"}
			if publishedCode != "" {
				_ = db.QueryRow(`SELECT category FROM links WHERE short_code = ?`, publishedCode).Scan(&ex.Category)
			}
			examples = append(examples, ex)
		}
	}

	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	_ = json.NewEncoder(w).Encode(examples)
}

// Public: last published QR, or a generated, scannable default when none was saved yet.
func handlePublishedQR(w http.ResponseWriter, r *http.Request) {
	var value string
	w.Header().Set("Cache-Control", "no-cache")
	if err := db.QueryRow(`SELECT value FROM settings WHERE key = 'public_qr_png'`).Scan(&value); err != nil {
		writeFallbackPublishedQR(w, r)
		return
	}

	raw, err := base64.StdEncoding.DecodeString(value)
	if err != nil {
		writeFallbackPublishedQR(w, r)
		return
	}

	w.Header().Set("Content-Type", "image/png")
	w.Header().Set("Content-Length", fmt.Sprint(len(raw)))
	_, _ = w.Write(raw)
}

func writeFallbackPublishedQR(w http.ResponseWriter, r *http.Request) {
	raw, err := demoQRCode(r, "royal")
	if err != nil {
		http.Error(w, "QR demo tidak dapat dibuat", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "image/png")
	w.Header().Set("Content-Length", fmt.Sprint(len(raw)))
	_, _ = w.Write(raw)
}

func handleDownloadQR(w http.ResponseWriter, r *http.Request) {
	code := strings.TrimPrefix(r.URL.Path, "/qr/")
	if code == "" {
		http.NotFound(w, r)
		return
	}

	size := 1024
	if r.URL.Query().Get("size") == "512" {
		size = 512
	}

	redirectURL := fmt.Sprintf("%s/r/%s", buildPublicBaseURL(r), code)

	png, err := qrcode.Encode(redirectURL, qrcode.High, size)
	if err != nil {
		http.Error(w, "Gagal membuat QR", http.StatusInternalServerError)
		return
	}

	w.Header().Set("Content-Type", "image/png")
	w.Header().Set("Content-Disposition", fmt.Sprintf(`attachment; filename="QR-%s-%dpx.png"`, code, size))
	_, _ = w.Write(png)
}

func handleListLinks(w http.ResponseWriter, r *http.Request) {
	rows, err := db.Query(`SELECT id, short_code, category, target_url, click_count, last_device, last_scanned, created_at, store_name FROM links ORDER BY id DESC`)
	if err != nil {
		log.Printf("handleListLinks query error: %v", err)
		http.Error(w, `{"error":"Gagal membaca data link"}`, http.StatusInternalServerError)
		return
	}
	defer rows.Close()

	links := make([]Link, 0)
	for rows.Next() {
		var l Link
		if err := rows.Scan(&l.ID, &l.ShortCode, &l.Category, &l.TargetURL, &l.ClickCount, &l.LastDevice, &l.LastScanned, &l.CreatedAt, &l.StoreName); err != nil {
			log.Printf("handleListLinks scan error: %v", err)
			http.Error(w, `{"error":"Gagal memproses data link"}`, http.StatusInternalServerError)
			return
		}
		links = append(links, l)
	}
	if err := rows.Err(); err != nil {
		log.Printf("handleListLinks rows error: %v", err)
		http.Error(w, `{"error":"Kesalahan iterasi data"}`, http.StatusInternalServerError)
		return
	}

	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(links)
}

func handleStats(w http.ResponseWriter, r *http.Request) {
	days := 7
	if r.URL.Query().Get("range") == "30d" {
		days = 30
	}
	codeFilter := strings.TrimSpace(r.URL.Query().Get("code"))

	startDate := time.Now().AddDate(0, 0, -(days - 1)).Format("2006-01-02")

	var rows *sql.Rows
	var devRows *sql.Rows
	var err error

	if codeFilter != "" && codeFilter != "ALL" {
		rows, err = db.Query(`SELECT scan_date, COUNT(*) FROM scan_logs WHERE scan_date >= ? AND short_code = ? GROUP BY scan_date ORDER BY scan_date ASC`, startDate, codeFilter)
		if err == nil {
			devRows, _ = db.Query(`SELECT device, COUNT(*) FROM scan_logs WHERE scan_date >= ? AND short_code = ? GROUP BY device ORDER BY COUNT(*) DESC`, startDate, codeFilter)
		}
	} else {
		rows, err = db.Query(`SELECT scan_date, COUNT(*) FROM scan_logs WHERE scan_date >= ? GROUP BY scan_date ORDER BY scan_date ASC`, startDate)
		if err == nil {
			devRows, _ = db.Query(`SELECT device, COUNT(*) FROM scan_logs WHERE scan_date >= ? GROUP BY device ORDER BY COUNT(*) DESC`, startDate)
		}
	}

	if err != nil {
		log.Printf("handleStats daily error: %v", err)
		http.Error(w, `{"error":"Gagal memuat statistik"}`, http.StatusInternalServerError)
		return
	}
	defer rows.Close()
	if devRows != nil {
		defer devRows.Close()
	}

	countsByDate := make(map[string]int)
	for rows.Next() {
		var d string
		var c int
		if err := rows.Scan(&d, &c); err == nil {
			countsByDate[d] = c
		}
	}

	daily := make([]DailyStat, 0, days)
	totalRange := 0
	for i := days - 1; i >= 0; i-- {
		d := time.Now().AddDate(0, 0, -i).Format("2006-01-02")
		c := countsByDate[d]
		totalRange += c
		daily = append(daily, DailyStat{Date: d, Count: c})
	}

	devices := make([]DeviceStat, 0)
	if devRows != nil {
		for devRows.Next() {
			var ds DeviceStat
			if err := devRows.Scan(&ds.Device, &ds.Count); err == nil {
				devices = append(devices, ds)
			}
		}
	}

	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]any{
		"range":       fmt.Sprintf("%dd", days),
		"code":        codeFilter,
		"total_scans": totalRange,
		"daily":       daily,
		"devices":     devices,
	})
}

func handleCreateLink(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
		return
	}

	var req struct {
		ShortCode string `json:"short_code"`
		Category  string `json:"category"`
		TargetURL string `json:"target_url"`
		WaPhone   string `json:"wa_phone"`
		WaText    string `json:"wa_text"`
		StoreName string `json:"store_name"`
	}

	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		w.WriteHeader(http.StatusBadRequest)
		_, _ = w.Write([]byte(`{"error":"Payload tidak valid"}`))
		return
	}

	req.ShortCode = strings.TrimSpace(req.ShortCode)
	autoCode := req.ShortCode == ""
	if !autoCode && !validShortCode(req.ShortCode) {
		w.WriteHeader(http.StatusBadRequest)
		_, _ = w.Write([]byte(`{"error":"Short code hanya huruf kecil, angka, dan tanda hubung (maks 64)"}`))
		return
	}

	if req.Category == "" {
		req.Category = "General"
	}

	finalURL := strings.TrimSpace(req.TargetURL)
	if req.Category == "WhatsApp" && req.WaPhone != "" {
		phone := strings.TrimLeft(strings.TrimSpace(req.WaPhone), "+")
		if strings.HasPrefix(phone, "0") {
			phone = "62" + phone[1:]
		}
		finalURL = fmt.Sprintf("https://wa.me/%s?text=%s", phone, url.QueryEscape(req.WaText))
	} else if !strings.EqualFold(req.Category, "Bio") {
		finalURL = normalizeURL(finalURL)
	}
	// Empty finalURL is a booked-but-unfilled QR: allowed on purpose.

	insert := func(code string) error {
		_, err := db.Exec("INSERT INTO links (short_code, category, target_url, store_name) VALUES (?, ?, ?, ?)", code, req.Category, finalURL, strings.TrimSpace(req.StoreName))
		return err
	}

	var err error
	if autoCode {
		err = fmt.Errorf("tidak bisa membuat kode")
		for i := 0; i < 5 && req.ShortCode == ""; i++ {
			var code string
			if code, err = generateShortCode(); err != nil {
				break
			}
			if err = insert(code); err == nil {
				req.ShortCode = code
			} else if !strings.Contains(err.Error(), "UNIQUE") {
				break
			}
		}
	} else {
		err = insert(req.ShortCode)
	}
	if err != nil || req.ShortCode == "" {
		log.Printf("handleCreateLink insert error (%s): %v", req.ShortCode, err)
		w.WriteHeader(http.StatusBadRequest)
		_, _ = w.Write([]byte(`{"error":"Short code sudah dipakai atau input tidak valid"}`))
		return
	}

	redirectURL := fmt.Sprintf("%s/r/%s", buildPublicBaseURL(r), req.ShortCode)

	png, _ := qrcode.Encode(redirectURL, qrcode.Medium, 256)
	qrBase64 := fmt.Sprintf("data:image/png;base64,%s", base64.StdEncoding.EncodeToString(png))

	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]string{
		"short_code":   req.ShortCode,
		"redirect_url": redirectURL,
		"qr_code":      qrBase64,
	})
}

func handleUpdateLink(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
		return
	}

	var req struct {
		ID        int     `json:"id"`
		TargetURL string  `json:"target_url"`
		StoreName *string `json:"store_name"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil || req.ID == 0 {
		w.WriteHeader(http.StatusBadRequest)
		return
	}

	var category, currentTarget string
	if err := db.QueryRow("SELECT category, target_url FROM links WHERE id = ?", req.ID).Scan(&category, &currentTarget); err != nil {
		w.WriteHeader(http.StatusBadRequest)
		return
	}

	newURL := strings.TrimSpace(req.TargetURL)
	if !strings.EqualFold(category, "Bio") {
		newURL = normalizeURL(newURL)
	}
	// Draft (booked, belum diisi) boleh diganti nama saja; link terisi tidak boleh dikosongkan.
	if newURL == "" && (strings.TrimSpace(currentTarget) != "" || req.StoreName == nil) {
		w.WriteHeader(http.StatusBadRequest)
		return
	}

	var err error
	if req.StoreName != nil && newURL != "" {
		_, err = db.Exec("UPDATE links SET target_url = ?, store_name = ? WHERE id = ?", newURL, strings.TrimSpace(*req.StoreName), req.ID)
	} else if req.StoreName != nil {
		_, err = db.Exec("UPDATE links SET store_name = ? WHERE id = ?", strings.TrimSpace(*req.StoreName), req.ID)
	} else {
		_, err = db.Exec("UPDATE links SET target_url = ? WHERE id = ?", newURL, req.ID)
	}
	if err != nil {
		log.Printf("handleUpdateLink error: %v", err)
		w.WriteHeader(http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	_, _ = w.Write([]byte(`{"status":"updated"}`))
}

func handleResetStats(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
		return
	}

	var req struct {
		ID int `json:"id"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil || req.ID == 0 {
		w.WriteHeader(http.StatusBadRequest)
		return
	}

	if _, err := db.Exec("UPDATE links SET click_count = 0, last_device = '-', last_scanned = '-' WHERE id = ?", req.ID); err != nil {
		log.Printf("handleResetStats update error: %v", err)
		w.WriteHeader(http.StatusInternalServerError)
		return
	}
	_, _ = db.Exec("DELETE FROM scan_logs WHERE link_id = ?", req.ID)

	w.Header().Set("Content-Type", "application/json")
	_, _ = w.Write([]byte(`{"status":"reset"}`))
}

func handleDeleteLink(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
		return
	}

	var req struct {
		ID int `json:"id"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil || req.ID == 0 {
		w.WriteHeader(http.StatusBadRequest)
		return
	}

	var code string
	_ = db.QueryRow("SELECT short_code FROM links WHERE id = ?", req.ID).Scan(&code)
	_, _ = db.Exec("DELETE FROM scan_logs WHERE link_id = ?", req.ID)
	if _, err := db.Exec("DELETE FROM links WHERE id = ?", req.ID); err != nil {
		log.Printf("handleDeleteLink error: %v", err)
		w.WriteHeader(http.StatusInternalServerError)
		return
	}
	if code != "" {
		_, _ = db.Exec("DELETE FROM qr_designs WHERE short_code = ?", code)
	}
	w.Header().Set("Content-Type", "application/json")
	_, _ = w.Write([]byte(`{"status":"deleted"}`))
}

func handleExportCSV(w http.ResponseWriter, r *http.Request) {
	rows, err := db.Query(`SELECT id, short_code, category, target_url, click_count, last_device, last_scanned, created_at FROM links ORDER BY id DESC`)
	if err != nil {
		log.Printf("handleExportCSV error: %v", err)
		http.Error(w, "Gagal mengekspor CSV", http.StatusInternalServerError)
		return
	}
	defer rows.Close()

	w.Header().Set("Content-Type", "text/csv; charset=utf-8")
	w.Header().Set("Content-Disposition", `attachment; filename="umkm-qr-links.csv"`)

	cw := csv.NewWriter(w)
	_ = cw.Write([]string{"id", "short_code", "category", "target_url", "click_count", "last_device", "last_scanned", "created_at"})

	for rows.Next() {
		var l Link
		if err := rows.Scan(&l.ID, &l.ShortCode, &l.Category, &l.TargetURL, &l.ClickCount, &l.LastDevice, &l.LastScanned, &l.CreatedAt); err == nil {
			_ = cw.Write([]string{
				fmt.Sprintf("%d", l.ID),
				l.ShortCode,
				l.Category,
				l.TargetURL,
				fmt.Sprintf("%d", l.ClickCount),
				l.LastDevice,
				l.LastScanned,
				l.CreatedAt,
			})
		}
	}
	cw.Flush()
}
