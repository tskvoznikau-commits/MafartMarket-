package main

// ============================================================================
// Mafart Studio: кабинет разработчика + витрина.
//   POST /v1/studio/register              создать аккаунт: сервер САМ выдаёт длинный ключ (показывается один раз)
//   POST /v1/studio/login                 ключ -> токен
//   PUT  /v1/studio/assets                иконка / скриншот (png, jpg, webp до 4 МиБ) -> имя файла
//   GET  /assets/{name}                   публично
//   POST /v1/studio/uploads               начать публикацию APK вместе с карточкой (дальше PUT/complete/GET из /v1/dev/uploads/{id})
//   POST /v1/studio/uploads/{id}/consent  «Да, разрешаю выложить в маркет» -> публикация
//   GET  /v1/studio/apps                  мои приложения
//   PUT  /v1/studio/apps/{pkg}/listing    изменить название, описание, иконку, скриншоты
//   GET  /v1/catalog/apps                 витрина для приложения-маркета (публично)
// ============================================================================

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/base32"
	"encoding/hex"
	"encoding/json"
	"io"
	"log"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"
	"unicode/utf8"
)

const studioTokenTTL = 7 * 24 * time.Hour

var supportedLangs = map[string]bool{"ru": true, "en": true, "fr": true, "es": true, "de": true, "it": true, "zh": true, "ja": true, "ko": true}

type Listing struct {
	Pkg    string            `json:"pkg"`
	Owner  string            `json:"owner"`
	Title  string            `json:"title"`
	Kind   string            `json:"kind"` // app | game
	Lang   string            `json:"lang"` // язык, на котором написал разработчик
	Source string            `json:"description"`
	Sub    string            `json:"sub"`
	Desc   map[string]string `json:"desc"` // оригинал + переводы ИИ
	Icon   string            `json:"icon"`
	Shots  []string          `json:"screenshots"`
	Slot   int               `json:"slot"` // место на полке: первое свободное
	Rev    int               `json:"rev"`
}

type listingIn struct {
	Title       string   `json:"title"`
	Kind        string   `json:"kind"`
	Lang        string   `json:"lang"`
	Description string   `json:"description"`
	Icon        string   `json:"icon"`
	Screenshots []string `json:"screenshots"`
}

type UploadSummary struct {
	Pkg         string   `json:"pkg"`
	VersionName string   `json:"version_name"`
	VersionCode int64    `json:"version_code"`
	SHA256      string   `json:"sha256"`
	Size        int64    `json:"size"`
	Permissions []string `json:"permissions"`
	Signer      string   `json:"signer_sha256"`
}

// ---------- сохранение состояния на диск (без этого аккаунты пропадали бы при перезапуске) ----------

type persisted struct {
	Accounts  map[string]string
	Listings  map[string]*Listing
	Apps      map[string]*App
	Releases  map[string][]*Release
	Artifacts map[string]ArtifactMeta
	Seq       int64
}

var saveMu sync.Mutex

func (s *Server) statePath() string { return filepath.Join(s.cfg.DataDir, "state.json") }

func (s *Server) save() {
	saveMu.Lock()
	defer saveMu.Unlock()
	s.mu.RLock()
	b, err := json.Marshal(persisted{s.accounts, s.listings, s.apps, s.releases, s.artifacts, s.seq})
	s.mu.RUnlock()
	if err != nil {
		log.Printf("save: %v", err)
		return
	}
	tmp := s.statePath() + ".tmp"
	if err := os.WriteFile(tmp, b, 0o600); err == nil {
		err = os.Rename(tmp, s.statePath())
		if err != nil {
			log.Printf("save: %v", err)
		}
	} else {
		log.Printf("save: %v", err)
	}
}

func (s *Server) load() {
	b, err := os.ReadFile(s.statePath())
	if err != nil {
		return
	}
	var p persisted
	if json.Unmarshal(b, &p) != nil {
		log.Printf("state.json повреждён, начинаем с чистого состояния")
		return
	}
	if p.Accounts != nil {
		s.accounts = p.Accounts
	}
	if p.Listings != nil {
		s.listings = p.Listings
	}
	if p.Apps != nil {
		s.apps = p.Apps
	}
	if p.Releases != nil {
		s.releases = p.Releases
	}
	if p.Artifacts != nil {
		s.artifacts = p.Artifacts
	}
	s.seq = p.Seq
}

// ---------- аккаунты ----------

func clientIP(r *http.Request) string {
	if h, _, err := net.SplitHostPort(r.RemoteAddr); err == nil {
		return h
	}
	return r.RemoteAddr
}

func normKey(k string) string {
	k = strings.ToUpper(k)
	return strings.NewReplacer("-", "", " ", "", "\n", "", "\t", "").Replace(k)
}

// Хеш не зависит от секрета сервера: ключ случайный на ≈125 бит, поэтому соль не нужна,
// а аккаунты не теряются, если сервер перезапустили без постоянного MK_SECRET.
func (s *Server) keyHash(k string) string {
	h := sha256.Sum256([]byte("mafart-studio-key|" + normKey(k)))
	return hex.EncodeToString(h[:])
}

// Ключ выдаёт сервер: 25 символов base32 (≈125 бит). Повторов не бывает, угадать нельзя.
// Свой пароль выбирать нельзя: «пароль должен быть уникальным» тогда выдавал бы чужие пароли и принимал слабые.
func newStudioKey() string {
	b := make([]byte, 16)
	rand.Read(b)
	k := base32.StdEncoding.WithPadding(base32.NoPadding).EncodeToString(b)[:25]
	return k[0:5] + "-" + k[5:10] + "-" + k[10:15] + "-" + k[15:20] + "-" + k[20:25]
}

func (s *Server) studioToken(dev string) string {
	return s.signToken(tokenPayload{DID: dev, JKT: "studio", Exp: time.Now().Add(studioTokenTTL).Unix()})
}

func (s *Server) handleStudioRegister(w http.ResponseWriter, r *http.Request) {
	if !s.rl.allow("reg:"+clientIP(r), 10) {
		httpErr(w, http.StatusTooManyRequests, "rate_limited")
		return
	}
	key := newStudioKey()
	dev := "s_" + randHex(8)
	s.mu.Lock()
	s.accounts[s.keyHash(key)] = dev
	s.mu.Unlock()
	s.save()
	writeJSON(w, http.StatusCreated, map[string]any{"account_id": dev, "key": key, "token": s.studioToken(dev), "expires_in": int(studioTokenTTL.Seconds())})
}

func (s *Server) handleStudioLogin(w http.ResponseWriter, r *http.Request) {
	if !s.rl.allow("login:"+clientIP(r), 10) {
		w.Header().Set("Retry-After", "60")
		httpErr(w, http.StatusTooManyRequests, "rate_limited")
		return
	}
	var req struct {
		Key string `json:"key"`
	}
	if !readJSON(w, r, &req, 1<<10) {
		return
	}
	s.mu.RLock()
	dev, ok := s.accounts[s.keyHash(req.Key)]
	s.mu.RUnlock()
	if !ok {
		httpErr(w, http.StatusUnauthorized, "invalid_key")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"account_id": dev, "token": s.studioToken(dev), "expires_in": int(studioTokenTTL.Seconds())})
}

// ---------- иконки и скриншоты ----------

var assetExt = map[string]string{"image/png": "png", "image/jpeg": "jpg", "image/webp": "webp"}
var assetMime = map[string]string{"png": "image/png", "jpg": "image/jpeg", "webp": "image/webp"}

func validAsset(n string) bool {
	base, ext, ok := strings.Cut(n, ".")
	return ok && isHex64(base) && assetMime[ext] != ""
}

func (s *Server) assetPath(n string) string { return filepath.Join(s.cfg.DataDir, "assets", n) }

func (s *Server) assetExists(n string) bool {
	if !validAsset(n) {
		return false
	}
	_, err := os.Stat(s.assetPath(n))
	return err == nil
}

func (s *Server) handleAssetPut(w http.ResponseWriter, r *http.Request) {
	if _, ok := s.devAuth(w, r); !ok {
		return
	}
	b, err := io.ReadAll(http.MaxBytesReader(w, r.Body, 4<<20))
	if err != nil || len(b) < 16 {
		httpErr(w, http.StatusRequestEntityTooLarge, "bad_or_too_large")
		return
	}
	n := len(b)
	if n > 512 {
		n = 512
	}
	ext := assetExt[http.DetectContentType(b[:n])]
	if ext == "" {
		httpErr(w, http.StatusUnsupportedMediaType, "png_jpg_webp_only")
		return
	}
	name := sha256hex(b) + "." + ext
	if _, err := os.Stat(s.assetPath(name)); err != nil {
		if err := os.WriteFile(s.assetPath(name), b, 0o640); err != nil {
			httpErr(w, http.StatusInternalServerError, "io_error")
			return
		}
	}
	writeJSON(w, http.StatusCreated, map[string]string{"asset": name, "url": s.cfg.PublicURL + "/assets/" + name})
}

func (s *Server) handleAssetGet(w http.ResponseWriter, r *http.Request) {
	n := r.PathValue("name")
	if !validAsset(n) {
		httpErr(w, http.StatusNotFound, "not_found")
		return
	}
	f, err := os.Open(s.assetPath(n))
	if err != nil {
		httpErr(w, http.StatusNotFound, "not_found")
		return
	}
	defer f.Close()
	st, _ := f.Stat()
	w.Header().Set("Content-Type", assetMime[n[strings.LastIndex(n, ".")+1:]])
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("Cache-Control", "public, max-age=31536000, immutable") // имя = хеш содержимого
	http.ServeContent(w, r, n, st.ModTime(), f)
}

// ---------- карточка приложения ----------

func (s *Server) checkListing(in *listingIn) (string, bool) {
	in.Title, in.Description = strings.TrimSpace(in.Title), strings.TrimSpace(in.Description)
	if in.Kind == "" {
		in.Kind = "app"
	}
	switch {
	case n(in.Title) < 1 || n(in.Title) > 60:
		return "bad_title", false
	case in.Kind != "app" && in.Kind != "game":
		return "bad_kind", false
	case !supportedLangs[in.Lang]:
		return "bad_lang", false
	case n(in.Description) < 1 || n(in.Description) > 4000:
		return "bad_description", false
	case !s.assetExists(in.Icon):
		return "icon_missing", false
	case len(in.Screenshots) > 8:
		return "too_many_screenshots", false
	}
	for _, sh := range in.Screenshots {
		if !s.assetExists(sh) {
			return "screenshot_missing", false
		}
	}
	return "", true
}

func n(s string) int { return utf8.RuneCountInString(s) }

func firstFreeSlot(ls map[string]*Listing) int {
	used := map[int]bool{}
	for _, l := range ls {
		used[l.Slot] = true
	}
	i := 0
	for used[i] {
		i++
	}
	return i
}

// под s.mu.Lock (вызывается из publish)
func (s *Server) applyListingLocked(up *Upload) {
	if up.Listing == nil {
		return
	}
	l := *up.Listing
	l.Pkg, l.Owner = up.Pkg, up.Dev
	l.Desc = map[string]string{l.Lang: l.Source}
	if old := s.listings[l.Pkg]; old != nil {
		l.Slot, l.Rev = old.Slot, old.Rev+1
	} else {
		l.Slot = firstFreeSlot(s.listings)
	}
	s.listings[l.Pkg] = &l
}

func (s *Server) translateAsync(pkg string) {
	go func() {
		s.mu.RLock()
		l := s.listings[pkg]
		if l == nil {
			s.mu.RUnlock()
			return
		}
		title, text, rev := l.Title, l.Source, l.Rev
		s.mu.RUnlock()
		sub, desc, err := translateViaAI(title, text)
		if err != nil {
			log.Printf("translate %s: %v", pkg, err)
			return
		}
		s.mu.Lock()
		if l := s.listings[pkg]; l != nil && l.Rev == rev {
			for k, v := range desc {
				if k != l.Lang && supportedLangs[k] && v != "" {
					l.Desc[k] = v
				}
			}
			if sub != "" {
				l.Sub = sub
			}
		}
		s.mu.Unlock()
		s.save()
	}()
}

func summaryOf(rep *ValidationReport) *UploadSummary {
	m := rep.Manifest
	return &UploadSummary{Pkg: m.Package, VersionName: m.VersionName, VersionCode: m.VersionCode, SHA256: rep.SHA256,
		Size: rep.Size, Permissions: m.Permissions, Signer: rep.Signature.SignerSHA256}
}

// POST /v1/studio/uploads {"pkg":"com.x.y","listing":{...}}
func (s *Server) handleStudioUploadInit(w http.ResponseWriter, r *http.Request) {
	dev, ok := s.devAuth(w, r)
	if !ok {
		return
	}
	var req struct {
		Pkg     string    `json:"pkg"`
		Notes   string    `json:"notes"` // что изменилось в этой версии
		Listing listingIn `json:"listing"`
	}
	if !readJSON(w, r, &req, 32<<10) {
		return
	}
	if req.Pkg == "" || len(req.Pkg) > 200 {
		httpErr(w, http.StatusBadRequest, "bad_pkg")
		return
	}
	req.Notes = strings.TrimSpace(req.Notes)
	if n(req.Notes) > 1000 {
		httpErr(w, http.StatusBadRequest, "notes_too_long")
		return
	}
	if code, ok := s.checkListing(&req.Listing); !ok {
		httpErr(w, http.StatusBadRequest, code)
		return
	}
	li := Listing{Title: req.Listing.Title, Kind: req.Listing.Kind, Lang: req.Listing.Lang, Source: req.Listing.Description,
		Icon: req.Listing.Icon, Shots: req.Listing.Screenshots}
	up := &Upload{ID: "u_" + randHex(8), Dev: dev, Pkg: req.Pkg, State: "INIT", NeedConsent: true, Listing: &li, Notes: req.Notes}
	up.Path = filepath.Join(s.cfg.DataDir, "quarantine", up.ID+".apk")
	s.mu.Lock()
	s.uploads[up.ID] = up
	s.mu.Unlock()
	writeJSON(w, http.StatusCreated, map[string]any{"upload_id": up.ID, "put_url": s.cfg.PublicURL + "/v1/dev/uploads/" + up.ID, "max_bytes": s.cfg.MaxUploadBytes})
}

// POST /v1/studio/uploads/{id}/consent {"accepted":true}
// Разработчик видит в ответе GET /v1/dev/uploads/{id} поле summary (пакет, версия, разрешения) и подтверждает, что
// именно ЭТО можно выложить в маркет. Без согласия публикации не будет.
func (s *Server) handleConsent(w http.ResponseWriter, r *http.Request) {
	dev, ok := s.devAuth(w, r)
	if !ok {
		return
	}
	up := s.getUpload(r.PathValue("id"))
	if up == nil || up.Dev != dev {
		httpErr(w, http.StatusNotFound, "not_found")
		return
	}
	var req struct {
		Accepted bool `json:"accepted"`
	}
	if !readJSON(w, r, &req, 1<<10) {
		return
	}
	s.mu.Lock()
	state := up.State
	if !up.NeedConsent || (state != "AWAITING_CONSENT" && state != "REVIEW") {
		s.mu.Unlock()
		httpErr(w, http.StatusConflict, "bad_state")
		return
	}
	if !req.Accepted {
		up.State, up.Errors = "REJECTED", []Issue{{"CONSENT_DECLINED", "developer declined publication"}}
		s.mu.Unlock()
		_ = os.Remove(up.Path)
		writeJSON(w, http.StatusOK, up)
		return
	}
	up.Consented, up.ConsentAt = true, time.Now().Unix()
	if state == "REVIEW" { // ждём ручную проверку: согласие записано, публикует администратор
		s.mu.Unlock()
		writeJSON(w, http.StatusOK, up)
		return
	}
	up.State = "VALIDATING"
	s.mu.Unlock()
	if err := s.publish(r.Context(), up); err != nil {
		log.Printf("publish failure upload=%s: %v", up.ID, err)
		s.setState(up, "FAILED", []Issue{{"PUBLISH_FAILED", err.Error()}})
		httpErr(w, http.StatusInternalServerError, "publish_failed")
		return
	}
	s.save()
	s.translateAsync(up.Pkg)
	s.mu.RLock()
	defer s.mu.RUnlock()
	writeJSON(w, http.StatusOK, up)
}

func (s *Server) latestActive(pkg string) *Release { // под s.mu
	for _, r := range s.releases[pkg] {
		if !r.Revoked {
			return r
		}
	}
	return nil
}

// GET /v1/studio/apps
func (s *Server) handleStudioApps(w http.ResponseWriter, r *http.Request) {
	dev, ok := s.devAuth(w, r)
	if !ok {
		return
	}
	type item struct {
		Listing
		IconURL     string `json:"icon_url"`
		VersionName string `json:"version_name,omitempty"`
		VersionCode int64  `json:"version_code,omitempty"`
		SHA256      string `json:"sha256,omitempty"`
		History     []Ver  `json:"history"`
	}
	out := []item{}
	s.mu.RLock()
	for _, l := range s.listings {
		if l.Owner != dev {
			continue
		}
		it := item{Listing: *l, IconURL: s.cfg.PublicURL + "/assets/" + l.Icon}
		it.Desc = copyMap(l.Desc)
		if rel := s.latestActive(l.Pkg); rel != nil {
			it.VersionName, it.VersionCode, it.SHA256 = rel.VersionName, rel.VersionCode, rel.SHA256
		}
		it.History = []Ver{}
		for _, rel := range s.releases[l.Pkg] { // новые сверху
			it.History = append(it.History, Ver{rel.VersionName, rel.VersionCode, rel.Notes})
		}
		out = append(out, it)
	}
	s.mu.RUnlock()
	sort.Slice(out, func(i, j int) bool { return out[i].Slot < out[j].Slot })
	writeJSON(w, http.StatusOK, out)
}

// Ver — одна строка истории версий в кабинете
type Ver struct {
	Name  string `json:"name"`
	Code  int64  `json:"code"`
	Notes string `json:"notes"`
}

func copyMap(m map[string]string) map[string]string {
	c := make(map[string]string, len(m))
	for k, v := range m {
		c[k] = v
	}
	return c
}

// PUT /v1/studio/apps/{pkg}/listing — полный объект карточки, как при публикации
func (s *Server) handleListingEdit(w http.ResponseWriter, r *http.Request) {
	dev, ok := s.devAuth(w, r)
	if !ok {
		return
	}
	var in listingIn
	if !readJSON(w, r, &in, 32<<10) {
		return
	}
	if code, ok := s.checkListing(&in); !ok {
		httpErr(w, http.StatusBadRequest, code)
		return
	}
	pkg := r.PathValue("pkg")
	s.mu.Lock()
	l := s.listings[pkg]
	if l == nil || l.Owner != dev {
		s.mu.Unlock()
		httpErr(w, http.StatusNotFound, "not_found")
		return
	}
	textChanged := l.Title != in.Title || l.Source != in.Description || l.Lang != in.Lang
	l.Title, l.Kind, l.Lang, l.Source, l.Icon, l.Shots = in.Title, in.Kind, in.Lang, in.Description, in.Icon, in.Screenshots
	if textChanged {
		l.Desc, l.Sub = map[string]string{l.Lang: l.Source}, ""
		l.Rev++
	}
	s.mu.Unlock()
	s.save()
	if textChanged {
		s.translateAsync(pkg)
	}
	w.WriteHeader(http.StatusNoContent)
}

// ---------- витрина ----------

type CatalogItem struct {
	ID          string            `json:"id"`
	Pkg         string            `json:"pkg"`
	Name        string            `json:"name"`
	Sub         string            `json:"sub"`
	IconURL     string            `json:"iconUrl"`
	Kind        string            `json:"kind"`
	Btn         string            `json:"btn"` // платежей пока нет: все приложения бесплатные
	Desc        map[string]string `json:"desc"`
	Screenshots []string          `json:"screenshots"`
	SHA256      string            `json:"sha256"`
	Size        int64             `json:"size"`
	VersionName string            `json:"versionName"`
	VersionCode int64             `json:"versionCode"`
	WhatsNew    string            `json:"whatsNew"`
	slot        int
}

// GET /v1/catalog/apps — порядок = места на полках (первое свободное место у того, кто опубликовался раньше)
func (s *Server) handleCatalogList(w http.ResponseWriter, r *http.Request) {
	items := []CatalogItem{}
	s.mu.RLock()
	for pkg, l := range s.listings {
		rel := s.latestActive(pkg)
		if rel == nil {
			continue
		}
		shots := make([]string, len(l.Shots))
		for i, sh := range l.Shots {
			shots[i] = s.cfg.PublicURL + "/assets/" + sh
		}
		items = append(items, CatalogItem{ID: pkg, Pkg: pkg, Name: l.Title, Sub: l.Sub, IconURL: s.cfg.PublicURL + "/assets/" + l.Icon,
			Kind: l.Kind, Btn: "dl", Desc: copyMap(l.Desc), Screenshots: shots, SHA256: rel.SHA256, Size: rel.Size,
			VersionName: rel.VersionName, VersionCode: rel.VersionCode, WhatsNew: rel.Notes, slot: l.Slot})
	}
	s.mu.RUnlock()
	sort.Slice(items, func(i, j int) bool { return items[i].slot < items[j].slot })
	w.Header().Set("Cache-Control", "public, max-age=30")
	writeJSON(w, http.StatusOK, items)
}
