// ============================================================================
// go_backend_update_publish_auth_api.go
//
// ЯЗЫК: Go (>= 1.22, только стандартная библиотека, Linux).
// РОЛЬ: control plane маркета приложений — API, авторизация, правила выдачи
//       обновлений, пайплайн публикации, оркестрация C++-ядра (mkcore).
//
// Что делает этот файл:
//   1. АВТОРИЗАЦИЯ И СЕССИИ
//        POST /v1/devices/enroll   регистрация устройства (публичный ключ из Android Keystore)
//        POST /v1/token            refresh с ротацией и обнаружением повторного использования
//        Каждый защищённый запрос: Authorization: DPoP <access> + заголовок DPoP (JWT, ES256, подпись
//        ключом устройства): htm/htu/iat/jti/ath. Токен привязан к ключу (cnf.jkt), jti одноразовый.
//   2. ОБНОВЛЕНИЯ
//        POST /v1/updates/check        фильтры, раскатка, выбор DELTA/FULL, подписанный манифест (Ed25519)
//        POST /v1/downloads/authorize  короткоживущие подписанные ссылки на артефакт и список чанков
//        GET  /blob/{sha256}[.chunks]  выдача с Range (прокси-фоллбэк; в проде это делает CDN/edge)
//        POST /v1/events               телеметрия клиента (результат установки, причина фоллбэка)
//   3. ПУБЛИКАЦИЯ
//        POST /v1/dev/uploads, PUT /v1/dev/uploads/{id}, POST .../complete, GET /v1/dev/uploads/{id}
//        Карантин -> mkcore validate (отдельный процесс, таймаут, kill группы) -> политики -> blob-хранилище
//        -> релиз -> очередь сборки дельт mkcore build-patch.
//        POST /v1/admin/uploads/{id}/approve, POST /v1/admin/releases/{id}/rollout
//
// Интеграция с C++ (см. cpp_core_apk_validator_and_delta_patch.cpp):
//   * Недоверенный ввод (APK) и тяжёлые задачи (дельта) — ТОЛЬКО отдельным процессом: runCore().
//     Падение/зависание парсера не затрагивает API. SandboxPrefix позволяет обернуть вызов в nsjail/bwrap.
//   * Мелкие чистые функции (хеш) можно подключить через cgo (mk_sha256_file), здесь не нужно.
//
// ВАЖНО: хранилища ниже — в памяти (замените на Postgres/Redis), аттестация ключа устройства и вход
// пользователя (OIDC + PKCE) — заглушки с описанием места интеграции. Код не гонялся под нагрузкой.
//
// Запуск:  MK_DEV_KEYS="devkey1=dev1" MK_ADMIN_KEY=adm go run . \
//            -core ./mkcore -data ./data -public-url http://localhost:8080
// ============================================================================

package main

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"math/big"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
)

const (
	ChunkSize      = 4 << 20 // 4 MiB: размер чанка для докачки и проверки на клиенте
	AccessTTL      = 10 * time.Minute
	RefreshTTL     = 30 * 24 * time.Hour
	TicketTTL      = 15 * time.Minute
	DPoPWindowSecs = 60
)

// ----------------------------------------------------------------------------
// Конфигурация
// ----------------------------------------------------------------------------

type Config struct {
	Addr               string
	DataDir            string
	CorePath           string
	PublicURL          string
	SandboxPrefix      []string // например: nsjail --config /etc/mk.cfg --
	MinTargetSDK       int
	RequireVerifiedSig bool // в проде true; с mkcore без OpenSSL подпись не верифицируется
	PatchBaseVersions  int  // сколько предыдущих версий покрываем патчами
	MaxUploadBytes     int64
	DevKeys            map[string]string // API-ключ -> id разработчика
	AdminKey           string
}

func loadConfig() Config {
	c := Config{MinTargetSDK: 30, PatchBaseVersions: 3, MaxUploadBytes: 2 << 30, DevKeys: map[string]string{}}
	flag.StringVar(&c.Addr, "addr", ":8080", "listen address")
	flag.StringVar(&c.DataDir, "data", "./data", "data dir (blobs, quarantine, tmp)")
	flag.StringVar(&c.CorePath, "core", "./mkcore", "path to mkcore binary")
	flag.StringVar(&c.PublicURL, "public-url", "http://localhost:8080", "externally visible base URL (used in DPoP htu and tickets)")
	flag.BoolVar(&c.RequireVerifiedSig, "require-verified-sig", false, "reject releases whose signature was not cryptographically verified")
	flag.Parse()
	c.PublicURL = strings.TrimRight(c.PublicURL, "/")
	for _, kv := range strings.Split(os.Getenv("MK_DEV_KEYS"), ",") {
		if k, v, ok := strings.Cut(kv, "="); ok {
			c.DevKeys[k] = v
		}
	}
	c.AdminKey = os.Getenv("MK_ADMIN_KEY")
	return c
}

// ----------------------------------------------------------------------------
// Модели
// ----------------------------------------------------------------------------

type Issue struct {
	Code   string `json:"code"`
	Detail string `json:"detail"`
}

type Release struct {
	ID           string
	Pkg          string
	VersionCode  int64
	VersionName  string
	MinSDK       int
	TargetSDK    int
	ABIs         []string
	SignerSHA256 string
	SHA256       string
	Size         int64
	ChunksSHA256 string
	Permissions  []string
	RolloutBP    int // доля раскатки в базисных пунктах: 100 = 1%, 10000 = 100%
	Revoked      bool
	Seq          int64
	Notes        string // «что изменилось» в этой версии, пишет разработчик
}

type App struct{ Pkg, Owner, PinnedSigner string }

type ArtifactMeta struct {
	Size         int64
	ChunksSHA256 string
}

type patchKey struct {
	Pkg       string
	FromVC    int64
	ToRelease string
}

type PatchEntry struct {
	State        string // READY | FAILED
	SHA256       string
	Size         int64
	ChunksSHA256 string
}

type Device struct {
	ID      string
	JKT     string // отпечаток публичного ключа (RFC 7638)
	Revoked bool
}

type refreshRec struct {
	Family   string
	DeviceID string
	JKT      string
	Exp      int64
	Used     bool
}

type Upload struct {
	ID        string            `json:"upload_id"`
	Dev       string            `json:"-"`
	Pkg       string            `json:"pkg"`
	State     string            `json:"state"` // INIT UPLOADING UPLOADED VALIDATING REJECTED REVIEW PUBLISHED FAILED
	Path      string            `json:"-"`
	Size      int64             `json:"size"`
	Errors    []Issue           `json:"errors,omitempty"`
	ReleaseID string            `json:"release_id,omitempty"`
	Report    *ValidationReport `json:"-"`

	NeedConsent bool           `json:"-"` // загрузка из Studio: нужно согласие разработчика
	Consented   bool           `json:"consented,omitempty"`
	ConsentAt   int64          `json:"-"`
	Listing     *Listing       `json:"-"`
	Notes       string         `json:"-"` // «что изменилось»
	Summary     *UploadSummary `json:"summary,omitempty"` // что именно будет выложено: показывается в окне согласия
}

// Отчёт mkcore validate (JSON из stdout C++-процесса)
type ValidationReport struct {
	OK       bool    `json:"ok"`
	Errors   []Issue `json:"errors"`
	Warnings []Issue `json:"warnings"`
	SHA256   string  `json:"sha256"`
	Size     int64   `json:"size"`
	Manifest struct {
		Package     string   `json:"package"`
		VersionCode int64    `json:"version_code"`
		VersionName string   `json:"version_name"`
		MinSDK      int      `json:"min_sdk"`
		TargetSDK   int      `json:"target_sdk"`
		Debuggable  bool     `json:"debuggable"`
		Cleartext   bool     `json:"cleartext"`
		Permissions []string `json:"permissions"`
		Exported    []string `json:"exported"`
	} `json:"manifest"`
	Signature struct {
		V2                bool   `json:"v2"`
		V3                bool   `json:"v3"`
		V31               bool   `json:"v31"`
		SignerSHA256      string `json:"signer_sha256"`
		DigestChecked     bool   `json:"digest_checked"`
		DigestOK          bool   `json:"digest_ok"`
		SignatureVerified bool   `json:"signature_verified"`
	} `json:"signature"`
	ABIs []string `json:"abis"`
}

// ----------------------------------------------------------------------------
// Сервер и состояние
// ----------------------------------------------------------------------------

type Server struct {
	cfg     Config
	secret  []byte // HMAC: access-токены и тикеты загрузки
	signKey ed25519.PrivateKey
	kid     string

	mu        sync.RWMutex
	seq       int64
	apps      map[string]*App
	releases  map[string][]*Release // по пакету, новые первыми
	artifacts map[string]ArtifactMeta
	patches   map[patchKey]*PatchEntry
	devices   map[string]*Device
	refresh   map[string]*refreshRec // ключ: sha256(refresh-токена)
	badFamily map[string]bool
	uploads   map[string]*Upload
	accounts  map[string]string   // хеш ключа Studio -> id разработчика
	listings  map[string]*Listing // карточки (название, описание, иконка, скриншоты)

	jtiMu sync.Mutex
	jtis  map[string]int64

	rl   *limiter
	orch *Orchestrator
}

func NewServer(cfg Config) *Server {
	s := &Server{
		cfg: cfg, kid: "k1",
		apps: map[string]*App{}, releases: map[string][]*Release{}, artifacts: map[string]ArtifactMeta{},
		patches: map[patchKey]*PatchEntry{}, devices: map[string]*Device{}, refresh: map[string]*refreshRec{},
		badFamily: map[string]bool{}, uploads: map[string]*Upload{}, accounts: map[string]string{}, listings: map[string]*Listing{}, jtis: map[string]int64{}, rl: &limiter{win: map[string]*winCount{}},
	}
	s.secret = keyFromEnv("MK_SECRET", 32)
	seed := keyFromEnv("MK_ED25519_SEED", ed25519.SeedSize)
	s.signKey = ed25519.NewKeyFromSeed(seed)
	pub := s.signKey.Public().(ed25519.PublicKey)
	log.Printf("manifest signing key kid=%s public=%s (зашейте в клиент)", s.kid, base64.StdEncoding.EncodeToString(pub))
	for _, d := range []string{"blobs", "quarantine", "tmp", "assets"} {
		if err := os.MkdirAll(filepath.Join(cfg.DataDir, d), 0o750); err != nil {
			log.Fatal(err)
		}
	}
	s.load()
	s.orch = &Orchestrator{s: s, sem: make(chan struct{}, 2), inflight: map[patchKey]bool{}}
	return s
}

func keyFromEnv(name string, n int) []byte {
	if v := os.Getenv(name); v != "" {
		if b, err := hex.DecodeString(v); err == nil && len(b) == n {
			return b
		}
		log.Fatalf("%s must be %d bytes in hex", name, n)
	}
	b := make([]byte, n)
	_, _ = rand.Read(b)
	log.Printf("WARNING: %s не задан, сгенерирован временный ключ (после рестарта все сессии станут недействительны)", name)
	return b
}

// ----------------------------------------------------------------------------
// Утилиты HTTP / JSON
// ----------------------------------------------------------------------------

var b64 = base64.RawURLEncoding

func writeJSON(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(v)
}

func httpErr(w http.ResponseWriter, code int, msg string) {
	writeJSON(w, code, map[string]string{"error": msg})
}

func readJSON(w http.ResponseWriter, r *http.Request, v any, max int64) bool {
	r.Body = http.MaxBytesReader(w, r.Body, max)
	if err := json.NewDecoder(r.Body).Decode(v); err != nil {
		httpErr(w, http.StatusBadRequest, "bad_json")
		return false
	}
	return true
}

func randHex(n int) string {
	b := make([]byte, n)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}

func sha256hex(b []byte) string { h := sha256.Sum256(b); return hex.EncodeToString(h[:]) }

// Простой лимитер: N запросов в минуту на ключ (в проде — токен-бакет в Redis)
type winCount struct {
	start int64
	n     int
}
type limiter struct {
	mu  sync.Mutex
	win map[string]*winCount
}

func (l *limiter) allow(key string, perMinute int) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	now := time.Now().Unix() / 60
	w := l.win[key]
	if w == nil || w.start != now {
		if len(l.win) > 100000 {
			l.win = map[string]*winCount{}
		}
		w = &winCount{start: now}
		l.win[key] = w
	}
	w.n++
	return w.n <= perMinute
}

// ----------------------------------------------------------------------------
// 1. АВТОРИЗАЦИЯ: токены, DPoP, сессии
// ----------------------------------------------------------------------------

type jwk struct {
	Kty string `json:"kty"`
	Crv string `json:"crv"`
	X   string `json:"x"`
	Y   string `json:"y"`
}

func (k jwk) publicKey() (*ecdsa.PublicKey, error) {
	if k.Kty != "EC" || k.Crv != "P-256" {
		return nil, errors.New("jwk must be EC P-256")
	}
	xb, err1 := b64.DecodeString(k.X)
	yb, err2 := b64.DecodeString(k.Y)
	if err1 != nil || err2 != nil || len(xb) == 0 || len(xb) > 32 || len(yb) == 0 || len(yb) > 32 {
		return nil, errors.New("bad jwk coordinates")
	}
	x, y := new(big.Int).SetBytes(xb), new(big.Int).SetBytes(yb)
	if !elliptic.P256().IsOnCurve(x, y) {
		return nil, errors.New("point is not on curve")
	}
	return &ecdsa.PublicKey{Curve: elliptic.P256(), X: x, Y: y}, nil
}

// RFC 7638: JSON с членами в лексикографическом порядке
func (k jwk) thumbprint() string {
	return b64.EncodeToString(func() []byte {
		s := fmt.Sprintf(`{"crv":%q,"kty":%q,"x":%q,"y":%q}`, k.Crv, k.Kty, k.X, k.Y)
		h := sha256.Sum256([]byte(s))
		return h[:]
	}())
}

type tokenPayload struct {
	DID string `json:"did"`
	JKT string `json:"jkt"` // cnf.jkt: токен годен только с подписью этого ключа
	Exp int64  `json:"exp"`
}

func (s *Server) signToken(p tokenPayload) string {
	body, _ := json.Marshal(p)
	enc := b64.EncodeToString(body)
	m := hmac.New(sha256.New, s.secret)
	m.Write([]byte(enc))
	return enc + "." + b64.EncodeToString(m.Sum(nil))
}

func (s *Server) parseToken(tok string) (tokenPayload, error) {
	var p tokenPayload
	enc, sig, ok := strings.Cut(tok, ".")
	if !ok {
		return p, errors.New("malformed token")
	}
	m := hmac.New(sha256.New, s.secret)
	m.Write([]byte(enc))
	want := b64.EncodeToString(m.Sum(nil))
	if !hmac.Equal([]byte(want), []byte(sig)) {
		return p, errors.New("bad token signature")
	}
	body, err := b64.DecodeString(enc)
	if err != nil || json.Unmarshal(body, &p) != nil {
		return p, errors.New("bad token body")
	}
	return p, nil
}

// verifyDPoP проверяет доказательство владения ключом устройства (RFC 9449, упрощённо):
// подпись ES256, метод и URL, свежесть iat, одноразовость jti, привязка к access-токену (ath).
func (s *Server) verifyDPoP(r *http.Request, accessToken string) (jkt string, err error) {
	parts := strings.Split(r.Header.Get("DPoP"), ".")
	if len(parts) != 3 {
		return "", errors.New("malformed proof")
	}
	hb, e1 := b64.DecodeString(parts[0])
	cb, e2 := b64.DecodeString(parts[1])
	sig, e3 := b64.DecodeString(parts[2])
	if e1 != nil || e2 != nil || e3 != nil || len(sig) != 64 {
		return "", errors.New("malformed proof")
	}
	var h struct {
		Typ string `json:"typ"`
		Alg string `json:"alg"`
		JWK jwk    `json:"jwk"`
	}
	var c struct {
		HTM string `json:"htm"`
		HTU string `json:"htu"`
		IAT int64  `json:"iat"`
		JTI string `json:"jti"`
		ATH string `json:"ath"`
	}
	if json.Unmarshal(hb, &h) != nil || json.Unmarshal(cb, &c) != nil {
		return "", errors.New("malformed proof")
	}
	if h.Typ != "dpop+jwt" || h.Alg != "ES256" {
		return "", errors.New("unsupported proof type")
	}
	pub, err := h.JWK.publicKey()
	if err != nil {
		return "", err
	}
	digest := sha256.Sum256([]byte(parts[0] + "." + parts[1]))
	if !ecdsa.Verify(pub, digest[:], new(big.Int).SetBytes(sig[:32]), new(big.Int).SetBytes(sig[32:])) {
		return "", errors.New("bad proof signature")
	}
	if c.HTM != r.Method || c.HTU != s.cfg.PublicURL+r.URL.Path {
		return "", errors.New("proof bound to another request")
	}
	now := time.Now().Unix()
	if c.IAT < now-DPoPWindowSecs || c.IAT > now+DPoPWindowSecs {
		return "", errors.New("proof expired")
	}
	if accessToken != "" {
		ath := sha256.Sum256([]byte(accessToken))
		if c.ATH != b64.EncodeToString(ath[:]) {
			return "", errors.New("proof not bound to this token")
		}
	}
	if c.JTI == "" || !s.rememberJTI(c.JTI, now+2*DPoPWindowSecs) {
		return "", errors.New("replayed proof")
	}
	return h.JWK.thumbprint(), nil
}

// rememberJTI: false, если jti уже встречался (replay). В проде: Redis SET NX EX.
func (s *Server) rememberJTI(jti string, expires int64) bool {
	s.jtiMu.Lock()
	defer s.jtiMu.Unlock()
	now := time.Now().Unix()
	if len(s.jtis) > 50000 {
		for k, e := range s.jtis {
			if e < now {
				delete(s.jtis, k)
			}
		}
	}
	if e, ok := s.jtis[jti]; ok && e >= now {
		return false
	}
	s.jtis[jti] = expires
	return true
}

// authed: защита всех пользовательских ручек
func (s *Server) authed(h func(http.ResponseWriter, *http.Request, *Device)) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		auth := r.Header.Get("Authorization")
		if !strings.HasPrefix(auth, "DPoP ") {
			httpErr(w, http.StatusUnauthorized, "dpop_required")
			return
		}
		tok := strings.TrimPrefix(auth, "DPoP ")
		p, err := s.parseToken(tok)
		if err != nil || p.Exp < time.Now().Unix() {
			httpErr(w, http.StatusUnauthorized, "invalid_token")
			return
		}
		jkt, err := s.verifyDPoP(r, tok)
		if err != nil || jkt != p.JKT {
			httpErr(w, http.StatusUnauthorized, "invalid_dpop")
			return
		}
		s.mu.RLock()
		dev := s.devices[p.DID]
		s.mu.RUnlock()
		if dev == nil || dev.Revoked {
			httpErr(w, http.StatusUnauthorized, "device_revoked")
			return
		}
		h(w, r, dev)
	}
}

type tokenResponse struct {
	AccessToken  string `json:"access_token"`
	TokenType    string `json:"token_type"`
	ExpiresIn    int    `json:"expires_in"`
	RefreshToken string `json:"refresh_token"`
}

func (s *Server) issueSession(dev *Device, family string) tokenResponse {
	access := s.signToken(tokenPayload{DID: dev.ID, JKT: dev.JKT, Exp: time.Now().Add(AccessTTL).Unix()})
	refresh := randHex(32) // 256 бит; в БД хранится только хеш
	s.mu.Lock()
	s.refresh[sha256hex([]byte(refresh))] = &refreshRec{Family: family, DeviceID: dev.ID, JKT: dev.JKT, Exp: time.Now().Add(RefreshTTL).Unix()}
	s.mu.Unlock()
	return tokenResponse{AccessToken: access, TokenType: "DPoP", ExpiresIn: int(AccessTTL.Seconds()), RefreshToken: refresh}
}

// POST /v1/devices/enroll
// В проде этому шагу предшествует вход пользователя (OIDC Authorization Code + PKCE), а здесь проверяется
// цепочка аттестации ключа Android Keystore (verifyAttestation) с challenge от сервера. Здесь — заглушка.
func (s *Server) handleEnroll(w http.ResponseWriter, r *http.Request) {
	var req struct {
		JWK         jwk      `json:"jwk"`
		Attestation []string `json:"attestation_chain"`
	}
	if !readJSON(w, r, &req, 64<<10) {
		return
	}
	if _, err := req.JWK.publicKey(); err != nil {
		httpErr(w, http.StatusBadRequest, "bad_key")
		return
	}
	// TODO(prod): verifyAttestation(req.Attestation, challenge) — аппаратный ключ, locked bootloader, пакет приложения
	dev := &Device{ID: "d_" + randHex(8), JKT: req.JWK.thumbprint()}
	s.mu.Lock()
	s.devices[dev.ID] = dev
	s.mu.Unlock()
	writeJSON(w, http.StatusOK, s.issueSession(dev, "f_"+randHex(8)))
}

// POST /v1/token  {"refresh_token": "..."}  + заголовок DPoP (подписан ключом устройства)
func (s *Server) handleToken(w http.ResponseWriter, r *http.Request) {
	var req struct {
		RefreshToken string `json:"refresh_token"`
	}
	if !readJSON(w, r, &req, 4<<10) {
		return
	}
	jkt, err := s.verifyDPoP(r, "")
	if err != nil {
		httpErr(w, http.StatusUnauthorized, "invalid_dpop")
		return
	}
	h := sha256hex([]byte(req.RefreshToken))
	s.mu.Lock()
	rec := s.refresh[h]
	switch {
	case rec == nil || rec.Exp < time.Now().Unix() || rec.JKT != jkt || s.badFamily[rec.Family]:
		s.mu.Unlock()
		httpErr(w, http.StatusUnauthorized, "invalid_grant")
		return
	case rec.Used:
		// Повторное использование уже ротированного токена = его украли. Отзываем всё семейство.
		s.badFamily[rec.Family] = true
		s.mu.Unlock()
		httpErr(w, http.StatusUnauthorized, "reuse_detected")
		return
	}
	rec.Used = true
	dev := s.devices[rec.DeviceID]
	family := rec.Family
	s.mu.Unlock()
	if dev == nil || dev.Revoked {
		httpErr(w, http.StatusUnauthorized, "device_revoked")
		return
	}
	writeJSON(w, http.StatusOK, s.issueSession(dev, family))
}

// ----------------------------------------------------------------------------
// 2. ОБНОВЛЕНИЯ
// ----------------------------------------------------------------------------

type InstalledApp struct {
	Pkg          string `json:"pkg"`
	VersionCode  int64  `json:"version_code"`
	SignerSHA256 string `json:"signer_sha256"`
}

type CheckRequest struct {
	Cursor        int64  `json:"catalog_cursor"`
	InventoryHash string `json:"inventory_hash"`
	Device        struct {
		SDK  int      `json:"sdk"`
		ABIs []string `json:"abis"`
	} `json:"device"`
	Installed []InstalledApp `json:"installed"`
}

type ArtifactRef struct {
	SHA256       string `json:"sha256"`
	Size         int64  `json:"size"`
	ChunkSize    int    `json:"chunk_size"`
	ChunksSHA256 string `json:"chunks_sha256"`
}

type PatchInfo struct {
	Format          string `json:"format"`
	BaseVersionCode int64  `json:"base_version_code"`
	BaseSHA256      string `json:"base_sha256"`
}

type Target struct {
	SHA256       string `json:"sha256"`
	Size         int64  `json:"size"`
	SignerSHA256 string `json:"signer_sha256"`
}

// Manifest — всё, что клиент обязан проверить. Подписывается целиком (клиент проверяет подпись над точными байтами).
type Manifest struct {
	Pkg          string       `json:"pkg"`
	VersionCode  int64        `json:"version_code"`
	Type         string       `json:"type"` // DELTA | FULL
	Artifact     ArtifactRef  `json:"artifact"`
	Patch        *PatchInfo   `json:"patch,omitempty"`
	FallbackFull *ArtifactRef `json:"fallback_full,omitempty"`
	Target       Target       `json:"target"`
	Device       string       `json:"device"`
	IssuedAt     int64        `json:"issued_at"`
	ExpiresAt    int64        `json:"expires_at"`
}

type SignedManifest struct {
	Payload string `json:"payload"` // base64 (std) от JSON Manifest
	Sig     string `json:"sig"`     // base64 (std), Ed25519 над декодированным payload
	KID     string `json:"kid"`
}

type UpdateItem struct {
	Pkg           string         `json:"pkg"`
	ToVersionCode int64          `json:"to_version_code"`
	ToVersionName string         `json:"to_version_name"`
	Type          string         `json:"type"`
	Manifest      SignedManifest `json:"manifest"`
}

type CheckResponse struct {
	Cursor  int64        `json:"cursor"`
	Updates []UpdateItem `json:"updates"`
}

func (s *Server) signManifest(m Manifest) SignedManifest {
	payload, _ := json.Marshal(m)
	return SignedManifest{
		Payload: base64.StdEncoding.EncodeToString(payload),
		Sig:     base64.StdEncoding.EncodeToString(ed25519.Sign(s.signKey, payload)),
		KID:     s.kid,
	}
}

// Детерминированный бакет раскатки: устройство стабильно попадает в одну и ту же долю
func rolloutBucket(deviceID, releaseID string) int {
	h := sha256.Sum256([]byte(deviceID + "|" + releaseID))
	return int(binary.BigEndian.Uint32(h[:4]) % 10000)
}

func abiCompatible(releaseABIs, deviceABIs []string) bool {
	if len(releaseABIs) == 0 {
		return true // нативного кода нет
	}
	for _, r := range releaseABIs {
		for _, d := range deviceABIs {
			if r == d {
				return true
			}
		}
	}
	return false
}

func (s *Server) eligible(rel *Release, req *CheckRequest, inst InstalledApp, devID string) bool {
	switch {
	case rel.Revoked, rel.VersionCode <= inst.VersionCode: // kill switch; только вверх
		return false
	case rel.MinSDK > req.Device.SDK:
		return false
	case !abiCompatible(rel.ABIs, req.Device.ABIs):
		return false
	case !strings.EqualFold(rel.SignerSHA256, inst.SignerSHA256): // Android всё равно откажет
		return false
	}
	return rolloutBucket(devID, rel.ID) < rel.RolloutBP
}

func (s *Server) findRelease(pkg string, vc int64) *Release { // под s.mu
	for _, r := range s.releases[pkg] {
		if r.VersionCode == vc {
			return r
		}
	}
	return nil
}

func (s *Server) withinPatchWindow(pkg string, vc int64) bool { // под s.mu
	for i, r := range s.releases[pkg] {
		if r.VersionCode == vc {
			return i <= s.cfg.PatchBaseVersions
		}
	}
	return false
}

// buildItem выбирает DELTA или FULL. Пользовательский запрос НИКОГДА не ждёт сборки патча:
// если патча нет, отдаём FULL и ставим задачу в очередь на будущее. Вызывать под s.mu.RLock.
func (s *Server) buildItem(dev *Device, inst InstalledApp, rel *Release) (UpdateItem, *[2]Release) {
	now := time.Now().Unix()
	full := ArtifactRef{SHA256: rel.SHA256, Size: rel.Size, ChunkSize: ChunkSize, ChunksSHA256: rel.ChunksSHA256}
	m := Manifest{
		Pkg: rel.Pkg, VersionCode: rel.VersionCode, Type: "FULL", Artifact: full,
		Target: Target{SHA256: rel.SHA256, Size: rel.Size, SignerSHA256: rel.SignerSHA256},
		Device: dev.ID, IssuedAt: now, ExpiresAt: now + 86400,
	}
	var build *[2]Release
	if base := s.findRelease(rel.Pkg, inst.VersionCode); base != nil {
		pe := s.patches[patchKey{rel.Pkg, inst.VersionCode, rel.ID}]
		switch {
		case pe != nil && pe.State == "READY" && pe.Size*10 < rel.Size*7: // патч должен быть < 70% полного
			m.Type = "DELTA"
			m.Artifact = ArtifactRef{SHA256: pe.SHA256, Size: pe.Size, ChunkSize: ChunkSize, ChunksSHA256: pe.ChunksSHA256}
			m.Patch = &PatchInfo{Format: "mkp1", BaseVersionCode: inst.VersionCode, BaseSHA256: base.SHA256}
			m.FallbackFull = &full // на клиенте любой сбой патча -> полный APK без нового запроса
		case pe == nil && s.withinPatchWindow(rel.Pkg, inst.VersionCode):
			b := [2]Release{*base, *rel}
			build = &b
		}
	}
	return UpdateItem{Pkg: rel.Pkg, ToVersionCode: rel.VersionCode, ToVersionName: rel.VersionName, Type: m.Type, Manifest: s.signManifest(m)}, build
}

// POST /v1/updates/check
func (s *Server) handleCheck(w http.ResponseWriter, r *http.Request, dev *Device) {
	var req CheckRequest
	if !readJSON(w, r, &req, 256<<10) {
		return
	}
	if len(req.Installed) > 2000 || len(req.Device.ABIs) > 8 {
		httpErr(w, http.StatusBadRequest, "too_large")
		return
	}
	s.mu.RLock()
	seq := s.seq
	// Быстрый путь: каталог не менялся с последней проверки (клиент шлёт cursor только при том же inventory_hash)
	if req.Cursor != 0 && req.Cursor == seq {
		s.mu.RUnlock()
		writeJSON(w, http.StatusOK, CheckResponse{Cursor: seq, Updates: []UpdateItem{}})
		return
	}
	updates := []UpdateItem{}
	var toBuild [][2]Release
	for _, inst := range req.Installed {
		var best *Release
		for _, rel := range s.releases[inst.Pkg] { // новые первыми
			if s.eligible(rel, &req, inst, dev.ID) {
				best = rel
				break
			}
		}
		if best == nil {
			continue
		}
		item, build := s.buildItem(dev, inst, best)
		updates = append(updates, item)
		if build != nil {
			toBuild = append(toBuild, *build)
		}
	}
	s.mu.RUnlock()
	for _, b := range toBuild {
		s.orch.Enqueue(b[0], b[1])
	}
	writeJSON(w, http.StatusOK, CheckResponse{Cursor: seq, Updates: updates})
}

// ---- Подписанные ссылки на загрузку ----

func devHash(devID string) string { return sha256hex([]byte(devID))[:16] }

func (s *Server) ticketSig(name string, exp int64, dev string) string {
	m := hmac.New(sha256.New, s.secret)
	fmt.Fprintf(m, "ticket|%s|%d|%s", name, exp, dev)
	return hex.EncodeToString(m.Sum(nil))
}

func (s *Server) ticketURL(name, devID string) (string, int64) {
	exp := time.Now().Add(TicketTTL).Unix()
	d := devHash(devID)
	return fmt.Sprintf("%s/blob/%s?exp=%d&dev=%s&sig=%s", s.cfg.PublicURL, name, exp, d, s.ticketSig(name, exp, d)), exp
}

// POST /v1/downloads/authorize {"artifact_sha256": "..."}
func (s *Server) handleAuthorize(w http.ResponseWriter, r *http.Request, dev *Device) {
	var req struct {
		SHA256 string `json:"artifact_sha256"`
	}
	if !readJSON(w, r, &req, 4<<10) {
		return
	}
	if !s.rl.allow("authz:"+dev.ID, 60) {
		w.Header().Set("Retry-After", "60")
		httpErr(w, http.StatusTooManyRequests, "rate_limited")
		return
	}
	req.SHA256 = strings.ToLower(req.SHA256)
	s.mu.RLock()
	_, ok := s.artifacts[req.SHA256]
	s.mu.RUnlock()
	// TODO(prod): проверка права (платное приложение, регион, возраст) для релиза, которому принадлежит артефакт
	if !ok || !isHex64(req.SHA256) {
		httpErr(w, http.StatusNotFound, "unknown_artifact")
		return
	}
	u, exp := s.ticketURL(req.SHA256, dev.ID)
	cu, _ := s.ticketURL(req.SHA256+".chunks", dev.ID)
	writeJSON(w, http.StatusOK, map[string]any{"url": u, "chunks_url": cu, "expires_at": exp, "range": true})
}

func isHex64(s string) bool {
	if len(s) != 64 {
		return false
	}
	_, err := hex.DecodeString(s)
	return err == nil
}

func (s *Server) blobPath(name string) string { return filepath.Join(s.cfg.DataDir, "blobs", name) }

// GET /blob/{name}: проверка подписи тикета + раздача с Range (http.ServeContent).
// В проде эту проверку выполняет edge/CDN, а Go остаётся запасным путём.
func (s *Server) handleBlob(w http.ResponseWriter, r *http.Request) {
	name := r.PathValue("name")
	base := strings.TrimSuffix(name, ".chunks")
	if !isHex64(base) {
		httpErr(w, http.StatusNotFound, "not_found")
		return
	}
	q := r.URL.Query()
	exp, err := strconv.ParseInt(q.Get("exp"), 10, 64)
	if err != nil || exp < time.Now().Unix() {
		httpErr(w, http.StatusForbidden, "ticket_expired")
		return
	}
	if !hmac.Equal([]byte(s.ticketSig(name, exp, q.Get("dev"))), []byte(q.Get("sig"))) {
		httpErr(w, http.StatusForbidden, "bad_ticket")
		return
	}
	f, err := os.Open(s.blobPath(name))
	if err != nil {
		httpErr(w, http.StatusNotFound, "not_found")
		return
	}
	defer f.Close()
	st, _ := f.Stat()
	w.Header().Set("Content-Type", "application/octet-stream")
	w.Header().Set("Cache-Control", "private, max-age=0")
	http.ServeContent(w, r, name, st.ModTime(), f)
}

// POST /v1/events
func (s *Server) handleEvent(w http.ResponseWriter, r *http.Request, dev *Device) {
	var ev map[string]any
	if !readJSON(w, r, &ev, 8<<10) {
		return
	}
	log.Printf("event device=%s %v", dev.ID, ev) // в проде: очередь в аналитику (порог DELTA, проблемные базовые версии)
	w.WriteHeader(http.StatusNoContent)
}

// ----------------------------------------------------------------------------
// Вызов C++-ядра: отдельный процесс, таймаут, убийство всей группы процессов, лимит вывода
// ----------------------------------------------------------------------------

type limitBuf struct {
	buf bytes.Buffer
	max int
}

func (l *limitBuf) Write(p []byte) (int, error) {
	if l.buf.Len()+len(p) > l.max {
		return 0, errors.New("output too large")
	}
	return l.buf.Write(p)
}

// runCore запускает mkcore. Код выхода 1 — «файл невалиден», JSON при этом корректен, это не сбой процесса.
func (s *Server) runCore(ctx context.Context, timeout time.Duration, args ...string) ([]byte, error) {
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	argv := append(append([]string{}, s.cfg.SandboxPrefix...), s.cfg.CorePath)
	argv = append(argv, args...)
	cmd := exec.CommandContext(ctx, argv[0], argv[1:]...)
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	cmd.Cancel = func() error { return syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL) }
	cmd.WaitDelay = 5 * time.Second
	out, stderr := &limitBuf{max: 1 << 20}, &limitBuf{max: 64 << 10}
	cmd.Stdout, cmd.Stderr = out, stderr
	if err := cmd.Run(); err != nil {
		var ee *exec.ExitError
		if !(errors.As(err, &ee) && ee.ExitCode() == 1) {
			return nil, fmt.Errorf("mkcore %s: %w: %s", args[0], err, strings.TrimSpace(stderr.buf.String()))
		}
	}
	return out.buf.Bytes(), nil
}

func (s *Server) runValidator(ctx context.Context, path string) (*ValidationReport, error) {
	out, err := s.runCore(ctx, 2*time.Minute, "validate", path)
	if err != nil {
		return nil, err
	}
	var rep ValidationReport
	if err := json.Unmarshal(out, &rep); err != nil {
		return nil, fmt.Errorf("bad validator output: %w", err)
	}
	return &rep, nil
}

// ingestBlob: C++ считает SHA-256 и список чанков; файл переезжает в адресуемое по содержимому хранилище.
func (s *Server) ingestBlob(ctx context.Context, path string) (sha string, size int64, chunksSHA string, err error) {
	chunksTmp := path + ".chunks"
	out, err := s.runCore(ctx, 5*time.Minute, "chunks", path, strconv.Itoa(ChunkSize), chunksTmp)
	if err != nil {
		return
	}
	var res struct {
		OK     bool   `json:"ok"`
		SHA256 string `json:"sha256"`
		Size   int64  `json:"size"`
	}
	if err = json.Unmarshal(out, &res); err != nil || !res.OK || !isHex64(res.SHA256) {
		err = errors.New("chunking failed")
		return
	}
	cb, err := os.ReadFile(chunksTmp)
	if err != nil {
		return
	}
	if err = os.Rename(path, s.blobPath(res.SHA256)); err != nil {
		return
	}
	if err = os.Rename(chunksTmp, s.blobPath(res.SHA256)+".chunks"); err != nil {
		return
	}
	return res.SHA256, res.Size, sha256hex(cb), nil
}

// ----------------------------------------------------------------------------
// 3. ПУБЛИКАЦИЯ
// ----------------------------------------------------------------------------

func (s *Server) devAuth(w http.ResponseWriter, r *http.Request) (string, bool) {
	if a := r.Header.Get("Authorization"); strings.HasPrefix(a, "Bearer ") {
		if p, err := s.parseToken(strings.TrimPrefix(a, "Bearer ")); err == nil && p.JKT == "studio" && p.Exp > time.Now().Unix() {
			return p.DID, true
		}
	}
	if dev, ok := s.cfg.DevKeys[r.Header.Get("X-Dev-Key")]; ok {
		return dev, true
	}
	httpErr(w, http.StatusUnauthorized, "invalid_dev_key")
	return "", false
}

func (s *Server) adminAuth(w http.ResponseWriter, r *http.Request) bool {
	k := r.Header.Get("X-Admin-Key")
	if s.cfg.AdminKey == "" || !hmac.Equal([]byte(k), []byte(s.cfg.AdminKey)) {
		httpErr(w, http.StatusUnauthorized, "invalid_admin_key")
		return false
	}
	return true
}

func (s *Server) getUpload(id string) *Upload {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.uploads[id]
}

func (s *Server) setState(up *Upload, state string, issues []Issue) {
	s.mu.Lock()
	up.State, up.Errors = state, issues
	s.mu.Unlock()
}

// POST /v1/dev/uploads {"pkg": "com.acme.game"}
func (s *Server) handleUploadInit(w http.ResponseWriter, r *http.Request) {
	dev, ok := s.devAuth(w, r)
	if !ok {
		return
	}
	var req struct {
		Pkg string `json:"pkg"`
	}
	if !readJSON(w, r, &req, 4<<10) || req.Pkg == "" || len(req.Pkg) > 200 {
		return
	}
	up := &Upload{ID: "u_" + randHex(8), Dev: dev, Pkg: req.Pkg, State: "INIT"}
	up.Path = filepath.Join(s.cfg.DataDir, "quarantine", up.ID+".apk")
	s.mu.Lock()
	s.uploads[up.ID] = up
	s.mu.Unlock()
	writeJSON(w, http.StatusCreated, map[string]any{"upload_id": up.ID, "put_url": s.cfg.PublicURL + "/v1/dev/uploads/" + up.ID, "max_bytes": s.cfg.MaxUploadBytes})
}

// PUT /v1/dev/uploads/{id}: потоковый приём в карантин с жёстким лимитом размера, без буферизации в памяти.
// В проде файл льётся напрямую в S3 по presigned multipart URL, минуя Go.
func (s *Server) handleUploadPut(w http.ResponseWriter, r *http.Request) {
	dev, ok := s.devAuth(w, r)
	if !ok {
		return
	}
	up := s.getUpload(r.PathValue("id"))
	if up == nil || up.Dev != dev {
		httpErr(w, http.StatusNotFound, "not_found")
		return
	}
	s.mu.Lock()
	if up.State != "INIT" {
		s.mu.Unlock()
		httpErr(w, http.StatusConflict, "bad_state")
		return
	}
	up.State = "UPLOADING"
	s.mu.Unlock()

	f, err := os.OpenFile(up.Path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o640)
	if err != nil {
		s.setState(up, "FAILED", []Issue{{"IO_ERROR", "cannot create file"}})
		httpErr(w, http.StatusInternalServerError, "io_error")
		return
	}
	n, err := io.Copy(f, http.MaxBytesReader(w, r.Body, s.cfg.MaxUploadBytes))
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		_ = os.Remove(up.Path)
		s.setState(up, "FAILED", []Issue{{"UPLOAD_FAILED", err.Error()}})
		httpErr(w, http.StatusRequestEntityTooLarge, "upload_failed")
		return
	}
	s.mu.Lock()
	up.State, up.Size = "UPLOADED", n
	s.mu.Unlock()
	writeJSON(w, http.StatusOK, up)
}

// POST /v1/dev/uploads/{id}/complete: запускает асинхронную валидацию
func (s *Server) handleUploadComplete(w http.ResponseWriter, r *http.Request) {
	dev, ok := s.devAuth(w, r)
	if !ok {
		return
	}
	up := s.getUpload(r.PathValue("id"))
	if up == nil || up.Dev != dev {
		httpErr(w, http.StatusNotFound, "not_found")
		return
	}
	s.mu.Lock()
	if up.State != "UPLOADED" {
		s.mu.Unlock()
		httpErr(w, http.StatusConflict, "bad_state")
		return
	}
	up.State = "VALIDATING"
	s.mu.Unlock()
	go s.processUpload(up)
	writeJSON(w, http.StatusAccepted, up)
}

func (s *Server) handleUploadStatus(w http.ResponseWriter, r *http.Request) {
	dev, ok := s.devAuth(w, r)
	if !ok {
		return
	}
	up := s.getUpload(r.PathValue("id"))
	if up == nil || up.Dev != dev {
		httpErr(w, http.StatusNotFound, "not_found")
		return
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	writeJSON(w, http.StatusOK, up)
}

var dangerousPerms = map[string]bool{
	"android.permission.READ_SMS": true, "android.permission.SEND_SMS": true, "android.permission.RECORD_AUDIO": true,
	"android.permission.READ_CONTACTS": true, "android.permission.ACCESS_BACKGROUND_LOCATION": true,
	"android.permission.REQUEST_INSTALL_PACKAGES": true, "android.permission.BIND_ACCESSIBILITY_SERVICE": true,
	"android.permission.MANAGE_EXTERNAL_STORAGE": true,
}

// applyPolicy — бизнес-правила поверх технического отчёта C++.
func (s *Server) applyPolicy(up *Upload, rep *ValidationReport) (issues []Issue, review bool) {
	if !rep.OK {
		return rep.Errors, false
	}
	m := rep.Manifest
	if m.Package != up.Pkg {
		issues = append(issues, Issue{"PACKAGE_MISMATCH", m.Package + " != " + up.Pkg})
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	if app := s.apps[m.Package]; app != nil {
		if app.Owner != up.Dev {
			issues = append(issues, Issue{"PACKAGE_NOT_OWNED", m.Package})
		}
		// Пиннинг подписи. TODO(prod): допускать цепочку ротации ключей APK Signature Scheme v3 (lineage)
		if !strings.EqualFold(app.PinnedSigner, rep.Signature.SignerSHA256) {
			issues = append(issues, Issue{"SIGNER_MISMATCH", "signing certificate differs from the first release"})
		}
	}
	var prev *Release
	if rels := s.releases[m.Package]; len(rels) > 0 {
		prev = rels[0]
		if m.VersionCode <= prev.VersionCode {
			issues = append(issues, Issue{"VERSION_NOT_INCREASING", fmt.Sprintf("%d <= %d", m.VersionCode, prev.VersionCode)})
		}
	}
	if m.Debuggable {
		issues = append(issues, Issue{"MANIFEST_DEBUGGABLE", ""})
	}
	if m.TargetSDK < s.cfg.MinTargetSDK {
		issues = append(issues, Issue{"TARGET_SDK_TOO_LOW", fmt.Sprintf("%d < %d", m.TargetSDK, s.cfg.MinTargetSDK)})
	}
	if s.cfg.RequireVerifiedSig && !rep.Signature.SignatureVerified {
		issues = append(issues, Issue{"SIGNATURE_NOT_VERIFIED", "validator built without crypto backend"})
	}
	// Новые опасные разрешения относительно прошлого релиза -> ручная проверка
	had := map[string]bool{}
	if prev != nil {
		for _, p := range prev.Permissions {
			had[p] = true
		}
	}
	for _, p := range m.Permissions {
		if dangerousPerms[p] && !had[p] {
			review = true
		}
	}
	return issues, review
}

func (s *Server) processUpload(up *Upload) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Minute)
	defer cancel()
	rep, err := s.runValidator(ctx, up.Path)
	if err != nil {
		// Падение/таймаут валидатора = отказ + алерт; файл остаётся в карантине для разбора
		log.Printf("validator failure upload=%s: %v", up.ID, err)
		s.setState(up, "FAILED", []Issue{{"VALIDATOR_CRASH", "validation could not be completed"}})
		return
	}
	issues, review := s.applyPolicy(up, rep)
	if len(issues) > 0 {
		s.setState(up, "REJECTED", issues)
		return
	}
	s.mu.Lock()
	up.Report, up.Summary = rep, summaryOf(rep)
	consented := up.Consented
	s.mu.Unlock()
	if review {
		s.setState(up, "REVIEW", nil)
		return
	}
	if up.NeedConsent && !consented {
		s.setState(up, "AWAITING_CONSENT", nil) // ждём «Да» от разработчика
		return
	}
	if err := s.publish(ctx, up); err != nil {
		log.Printf("publish failure upload=%s: %v", up.ID, err)
		s.setState(up, "FAILED", []Issue{{"PUBLISH_FAILED", err.Error()}})
		return
	}
	s.save()
	s.translateAsync(up.Pkg)
}

// publish: карантин -> blob-хранилище -> Release -> очередь дельт. Каталог меняется атомарно под одной блокировкой.
func (s *Server) publish(ctx context.Context, up *Upload) error {
	rep := up.Report
	sha, size, chunksSHA, err := s.ingestBlob(ctx, up.Path) // тяжёлое: вне блокировки
	if err != nil {
		return err
	}
	if sha != rep.SHA256 {
		return errors.New("hash mismatch between validator and chunker")
	}
	m := rep.Manifest
	s.mu.Lock()
	defer s.mu.Unlock()
	app := s.apps[m.Package]
	if app == nil {
		app = &App{Pkg: m.Package, Owner: up.Dev, PinnedSigner: strings.ToLower(rep.Signature.SignerSHA256)} // первый релиз закрепляет владельца и подпись
		s.apps[m.Package] = app
	} else if app.Owner != up.Dev || !strings.EqualFold(app.PinnedSigner, rep.Signature.SignerSHA256) {
		return errors.New("package claimed by another developer meanwhile")
	}
	s.seq++
	rel := &Release{
		ID: "r_" + sha[:12], Pkg: m.Package, VersionCode: m.VersionCode, VersionName: m.VersionName,
		MinSDK: m.MinSDK, TargetSDK: m.TargetSDK, ABIs: rep.ABIs, SignerSHA256: strings.ToLower(rep.Signature.SignerSHA256),
		SHA256: sha, Size: size, ChunksSHA256: chunksSHA, Permissions: m.Permissions,
		RolloutBP: 100, // старт с 1%; увеличивается через /v1/admin/releases/{id}/rollout
		Seq:       s.seq,
		Notes:     up.Notes,
	}
	s.releases[m.Package] = append([]*Release{rel}, s.releases[m.Package]...)
	s.artifacts[sha] = ArtifactMeta{Size: size, ChunksSHA256: chunksSHA}
	up.State, up.ReleaseID, up.Errors = "PUBLISHED", rel.ID, nil

	s.applyListingLocked(up)

	// Дельты с последних K версий на новую (остальные пары строятся лениво по спросу)
	for i, old := range s.releases[m.Package][1:] {
		if i >= s.cfg.PatchBaseVersions {
			break
		}
		if s.patches[patchKey{m.Package, old.VersionCode, rel.ID}] == nil {
			s.orch.Enqueue(*old, *rel)
		}
	}
	return nil
}

// POST /v1/admin/uploads/{id}/approve
func (s *Server) handleApprove(w http.ResponseWriter, r *http.Request) {
	if !s.adminAuth(w, r) {
		return
	}
	up := s.getUpload(r.PathValue("id"))
	s.mu.Lock()
	if up == nil || up.State != "REVIEW" || up.Report == nil {
		s.mu.Unlock()
		httpErr(w, http.StatusConflict, "not_in_review")
		return
	}
	if up.NeedConsent && !up.Consented {
		s.mu.Unlock()
		httpErr(w, http.StatusConflict, "no_developer_consent")
		return
	}
	up.State = "VALIDATING"
	s.mu.Unlock()
	if err := s.publish(r.Context(), up); err != nil {
		s.setState(up, "FAILED", []Issue{{"PUBLISH_FAILED", err.Error()}})
		httpErr(w, http.StatusInternalServerError, "publish_failed")
		return
	}
	s.save()
	s.translateAsync(up.Pkg)
	writeJSON(w, http.StatusOK, up)
}

// POST /v1/admin/releases/{id}/rollout {"bp": 1000, "revoked": false}
func (s *Server) handleRollout(w http.ResponseWriter, r *http.Request) {
	if !s.adminAuth(w, r) {
		return
	}
	var req struct {
		BP      int  `json:"bp"`
		Revoked bool `json:"revoked"`
	}
	if !readJSON(w, r, &req, 1<<10) || req.BP < 0 || req.BP > 10000 {
		httpErr(w, http.StatusBadRequest, "bad_request")
		return
	}
	id := r.PathValue("id")
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, rels := range s.releases {
		for _, rel := range rels {
			if rel.ID == id {
				rel.RolloutBP, rel.Revoked = req.BP, req.Revoked
				s.seq++ // любое изменение видимости обновлений меняет cursor каталога
				rel.Seq = s.seq
				go s.save() // ждёт снятия блокировки и пишет состояние на диск
				writeJSON(w, http.StatusOK, map[string]any{"release": id, "bp": rel.RolloutBP, "revoked": rel.Revoked, "cursor": s.seq})
				return
			}
		}
	}
	httpErr(w, http.StatusNotFound, "not_found")
}

// ----------------------------------------------------------------------------
// Оркестратор сборки дельт: дедупликация задач, лимит параллелизма, ретраи не бесконечные
// ----------------------------------------------------------------------------

type Orchestrator struct {
	s        *Server
	sem      chan struct{} // не больше N одновременных build-patch (память!)
	mu       sync.Mutex
	inflight map[patchKey]bool
}

// Enqueue идемпотентна (singleflight по ключу). Не берёт s.mu, поэтому её можно звать под блокировкой сервера.
func (o *Orchestrator) Enqueue(from, to Release) {
	key := patchKey{to.Pkg, from.VersionCode, to.ID}
	o.mu.Lock()
	if o.inflight[key] {
		o.mu.Unlock()
		return
	}
	o.inflight[key] = true
	o.mu.Unlock()
	go o.run(from, to, key)
}

func (o *Orchestrator) run(from, to Release, key patchKey) {
	o.sem <- struct{}{}
	defer func() {
		<-o.sem
		o.mu.Lock()
		delete(o.inflight, key)
		o.mu.Unlock()
	}()
	s := o.s
	ctx := context.Background()
	fail := func(why string, err error) {
		log.Printf("patch %v failed (%s): %v", key, why, err)
		s.mu.Lock()
		s.patches[key] = &PatchEntry{State: "FAILED"} // помечаем, чтобы не пересобирать бесконечно; клиентам идёт FULL
		s.mu.Unlock()
	}
	tmp := filepath.Join(s.cfg.DataDir, "tmp", "patch_"+randHex(6)+".mkp")
	out, err := s.runCore(ctx, 15*time.Minute, "build-patch", s.blobPath(from.SHA256), s.blobPath(to.SHA256), tmp)
	if err != nil {
		_ = os.Remove(tmp)
		fail("build", err)
		return
	}
	var res struct {
		OK    bool   `json:"ok"`
		Error string `json:"error"`
	}
	if json.Unmarshal(out, &res) != nil || !res.OK {
		_ = os.Remove(tmp)
		fail("build", errors.New(res.Error))
		return
	}
	sha, size, chunksSHA, err := s.ingestBlob(ctx, tmp)
	if err != nil {
		_ = os.Remove(tmp)
		fail("ingest", err)
		return
	}
	s.mu.Lock()
	s.patches[key] = &PatchEntry{State: "READY", SHA256: sha, Size: size, ChunksSHA256: chunksSHA}
	s.artifacts[sha] = ArtifactMeta{Size: size, ChunksSHA256: chunksSHA}
	s.mu.Unlock()
	log.Printf("patch ready %v size=%d (full=%d)", key, size, to.Size)
}

// ----------------------------------------------------------------------------
// main
// ----------------------------------------------------------------------------

func (s *Server) routes() *http.ServeMux {
	mux := http.NewServeMux()
	// авторизация и сессии
	mux.HandleFunc("POST /v1/devices/enroll", s.handleEnroll)
	mux.HandleFunc("POST /v1/token", s.handleToken)
	// пользовательские ручки (DPoP)
	mux.HandleFunc("POST /v1/updates/check", s.authed(s.handleCheck))
	mux.HandleFunc("POST /v1/downloads/authorize", s.authed(s.handleAuthorize))
	mux.HandleFunc("POST /v1/events", s.authed(s.handleEvent))
	mux.HandleFunc("GET /blob/{name}", s.handleBlob)
	// Studio (кабинет разработчика) и витрина
	mux.HandleFunc("POST /v1/studio/register", s.handleStudioRegister)
	mux.HandleFunc("POST /v1/studio/login", s.handleStudioLogin)
	mux.HandleFunc("PUT /v1/studio/assets", s.handleAssetPut)
	mux.HandleFunc("GET /assets/{name}", s.handleAssetGet)
	mux.HandleFunc("POST /v1/studio/uploads", s.handleStudioUploadInit)
	mux.HandleFunc("POST /v1/studio/uploads/{id}/consent", s.handleConsent)
	mux.HandleFunc("GET /v1/studio/apps", s.handleStudioApps)
	mux.HandleFunc("PUT /v1/studio/apps/{pkg}/listing", s.handleListingEdit)
	mux.HandleFunc("GET /v1/catalog/apps", s.handleCatalogList)
	// публикация
	mux.HandleFunc("POST /v1/dev/uploads", s.handleUploadInit)
	mux.HandleFunc("PUT /v1/dev/uploads/{id}", s.handleUploadPut)
	mux.HandleFunc("POST /v1/dev/uploads/{id}/complete", s.handleUploadComplete)
	mux.HandleFunc("GET /v1/dev/uploads/{id}", s.handleUploadStatus)
	mux.HandleFunc("POST /v1/admin/uploads/{id}/approve", s.handleApprove)
	mux.HandleFunc("POST /v1/admin/releases/{id}/rollout", s.handleRollout)
	return mux
}

func main() {
	cfg := loadConfig()
	s := NewServer(cfg)

	srvMux := s.routes()
	srv := &http.Server{
		Addr:              cfg.Addr,
		Handler:           srvMux,
		ReadHeaderTimeout: 10 * time.Second,
		IdleTimeout:       2 * time.Minute,
		// WriteTimeout/ReadTimeout намеренно не заданы: большие загрузки и раздача blob идут по таймерам на уровне хэндлеров/LB.
	}
	log.Printf("listening on %s (public %s)", cfg.Addr, cfg.PublicURL)
	log.Fatal(srv.ListenAndServe())
}
