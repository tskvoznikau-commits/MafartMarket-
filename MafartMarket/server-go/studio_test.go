package main

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"image"
	"image/png"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

type tc struct {
	t  *testing.T
	s  *Server
	ts *httptest.Server
}

func (c *tc) do(method, path, bearer string, body any, hdr ...string) (int, []byte) {
	var rd io.Reader
	switch b := body.(type) {
	case nil:
	case []byte:
		rd = bytes.NewReader(b)
	default:
		j, _ := json.Marshal(b)
		rd = bytes.NewReader(j)
	}
	req, _ := http.NewRequest(method, c.ts.URL+path, rd)
	if bearer != "" {
		req.Header.Set("Authorization", "Bearer "+bearer)
	}
	for i := 0; i+1 < len(hdr); i += 2 {
		req.Header.Set(hdr[i], hdr[i+1])
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		c.t.Fatal(err)
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, b
}

func (c *tc) must(code int, method, path, bearer string, body any, out any, hdr ...string) {
	c.t.Helper()
	got, b := c.do(method, path, bearer, body, hdr...)
	if got != code {
		c.t.Fatalf("%s %s: want %d got %d: %s", method, path, code, got, b)
	}
	if out != nil {
		if err := json.Unmarshal(b, out); err != nil {
			c.t.Fatalf("%s %s: bad json: %v: %s", method, path, err, b)
		}
	}
}

func newTC(t *testing.T) *tc {
	core := os.Getenv("MKCORE")
	if core == "" {
		core = "/tmp/cpt/mkcore"
	}
	if _, err := os.Stat(core); err != nil {
		t.Skip("mkcore не собран: " + core)
	}
	ts := httptest.NewUnstartedServer(nil)
	cfg := Config{DataDir: t.TempDir(), CorePath: core, PublicURL: "http://" + ts.Listener.Addr().String(), MinTargetSDK: 30,
		PatchBaseVersions: 3, MaxUploadBytes: 1 << 26, DevKeys: map[string]string{}, AdminKey: "adm"}
	s := NewServer(cfg)
	ts.Config.Handler = s.routes()
	ts.Start()
	t.Cleanup(ts.Close)
	return &tc{t, s, ts}
}

func pngBytes() []byte {
	var b bytes.Buffer
	png.Encode(&b, image.NewRGBA(image.Rect(0, 0, 8, 8)))
	return b.Bytes()
}

// ---- клиент DPoP (то же самое делает Kotlin-приложение) ----
type dpopClient struct{ key *ecdsa.PrivateKey }

func (d dpopClient) jwk() jwk {
	return jwk{Kty: "EC", Crv: "P-256", X: b64.EncodeToString(d.key.X.FillBytes(make([]byte, 32))), Y: b64.EncodeToString(d.key.Y.FillBytes(make([]byte, 32)))}
}

func (d dpopClient) proof(method, url, access string) string {
	h, _ := json.Marshal(map[string]any{"typ": "dpop+jwt", "alg": "ES256", "jwk": d.jwk()})
	c := map[string]any{"htm": method, "htu": url, "iat": time.Now().Unix(), "jti": randHex(12)}
	if access != "" {
		a := sha256.Sum256([]byte(access))
		c["ath"] = b64.EncodeToString(a[:])
	}
	cj, _ := json.Marshal(c)
	in := b64.EncodeToString(h) + "." + b64.EncodeToString(cj)
	dg := sha256.Sum256([]byte(in))
	r, sg, _ := ecdsa.Sign(rand.Reader, d.key, dg[:])
	sig := append(r.FillBytes(make([]byte, 32)), sg.FillBytes(make([]byte, 32))...)
	return in + "." + b64.EncodeToString(sig)
}

func TestStudioEndToEnd(t *testing.T) {
	c := newTC(t)

	// 1. аккаунты: ключи выдаёт сервер, они разные, вход только по своему ключу
	var a, b struct{ Key, Token string }
	c.must(201, "POST", "/v1/studio/register", "", nil, &a)
	c.must(201, "POST", "/v1/studio/register", "", nil, &b)
	if a.Key == b.Key || len(a.Key) != 29 {
		t.Fatalf("keys: %q %q", a.Key, b.Key)
	}
	var login struct{ Token string }
	c.must(200, "POST", "/v1/studio/login", "", map[string]string{"key": strings.ToLower(strings.ReplaceAll(a.Key, "-", " "))}, &login) // ввод в другом регистре/с пробелами
	c.must(401, "POST", "/v1/studio/login", "", map[string]string{"key": "AAAAA-AAAAA-AAAAA-AAAAA-AAAAA"}, nil)
	c.must(401, "GET", "/v1/studio/apps", "bad.token", nil, nil)

	// 2. иконка: png принимается, не-картинка — нет
	var as struct{ Asset string }
	c.must(201, "PUT", "/v1/studio/assets", login.Token, pngBytes(), &as)
	c.must(415, "PUT", "/v1/studio/assets", login.Token, []byte("<svg onload=alert(1)>................"), nil)
	if code, _ := c.do("GET", "/assets/"+as.Asset, "", nil); code != 200 {
		t.Fatalf("asset get %d", code)
	}

	// 3. публикация настоящим конвейером: фальшивый APK должен быть отвергнут C++-валидатором
	li := map[string]any{"title": "Моя игра", "kind": "game", "lang": "ru", "description": "Очень весёлая игра", "icon": as.Asset}
	var init struct {
		UploadID string `json:"upload_id"`
	}
	c.must(201, "POST", "/v1/studio/uploads", login.Token, map[string]any{"pkg": "com.test.game", "listing": li}, &init)
	c.must(400, "POST", "/v1/studio/uploads", login.Token, map[string]any{"pkg": "x", "listing": map[string]any{"title": "", "lang": "ru"}}, nil)
	c.must(400, "POST", "/v1/studio/uploads", login.Token, map[string]any{"pkg": "com.test.game", "notes": strings.Repeat("я", 1001), "listing": li}, nil)
	apk := bytes.Repeat([]byte("PK-not-a-real-apk"), 5000)
	c.must(200, "PUT", "/v1/dev/uploads/"+init.UploadID, login.Token, apk, nil)
	c.must(202, "POST", "/v1/dev/uploads/"+init.UploadID+"/complete", login.Token, nil, nil)
	var st Upload
	for i := 0; i < 50 && st.State != "REJECTED"; i++ {
		time.Sleep(100 * time.Millisecond)
		c.must(200, "GET", "/v1/dev/uploads/"+init.UploadID, login.Token, nil, &st)
	}
	if st.State != "REJECTED" || len(st.Errors) == 0 {
		t.Fatalf("fake apk must be rejected, got %s %v", st.State, st.Errors)
	}
	t.Logf("валидатор отверг фальшивый APK: %v", st.Errors)

	// 4. согласие. Подкладываем загрузку, уже прошедшую проверку (настоящего подписанного APK в тесте нет)
	path := filepath.Join(c.s.cfg.DataDir, "quarantine", "u_ok.apk")
	os.WriteFile(path, apk, 0o640)
	rep := &ValidationReport{OK: true, SHA256: sha256hex(apk), Size: int64(len(apk))}
	rep.Manifest.Package, rep.Manifest.VersionCode, rep.Manifest.VersionName = "com.test.game", 1, "1.0"
	rep.Signature.SignerSHA256 = strings.Repeat("ab", 32)
	mk := func(id, dev string) *Upload {
		l := &Listing{Title: "Моя игра", Kind: "game", Lang: "ru", Source: "Очень весёлая игра", Icon: as.Asset}
		up := &Upload{ID: id, Dev: dev, Pkg: "com.test.game", State: "AWAITING_CONSENT", Path: path, NeedConsent: true, Listing: l, Report: rep, Summary: summaryOf(rep), Notes: "Исправил вылеты, добавил уровни"}
		c.s.mu.Lock()
		c.s.uploads[id] = up
		c.s.mu.Unlock()
		return up
	}
	mk("u_ok", c.s.accounts[c.s.keyHash(a.Key)])
	c.must(404, "POST", "/v1/studio/uploads/u_ok/consent", b.Token, map[string]bool{"accepted": true}, nil) // чужой аккаунт
	if got := len(c.s.releases["com.test.game"]); got != 0 {
		t.Fatalf("published before consent")
	}
	var cat []CatalogItem
	c.must(200, "GET", "/v1/catalog/apps", "", nil, &cat)
	if len(cat) != 0 {
		t.Fatalf("catalog must be empty before consent")
	}

	// ИИ-перевод (имитация C#-сервиса)
	ai := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, `{"ai":true,"sub":"Fun game","desc":{"ru":"НЕ ДОЛЖНО перезаписать оригинал","en":"A very fun game","fr":"Un jeu très amusant"}}`)
	}))
	defer ai.Close()
	*catalogURL = ai.URL

	var done Upload
	c.must(200, "POST", "/v1/studio/uploads/u_ok/consent", login.Token, map[string]bool{"accepted": true}, &done)
	if done.State != "PUBLISHED" {
		t.Fatalf("state %s %v", done.State, done.Errors)
	}
	c.must(200, "GET", "/v1/catalog/apps", "", nil, &cat)
	if len(cat) != 1 || cat[0].SHA256 != sha256hex(apk) || cat[0].Slot0() != 0 {
		t.Fatalf("catalog: %+v", cat)
	}
	for i := 0; i < 50 && cat[0].Desc["fr"] == ""; i++ {
		time.Sleep(100 * time.Millisecond)
		c.must(200, "GET", "/v1/catalog/apps", "", nil, &cat)
		time.Sleep(0)
	}
	if cat[0].Desc["fr"] == "" || cat[0].Desc["ru"] != "Очень весёлая игра" {
		t.Fatalf("translations/orig: %v", cat[0].Desc)
	}
	t.Logf("в витрине: %s, переводов: %d, место #%d", cat[0].Name, len(cat[0].Desc), 0)

	if cat[0].WhatsNew != "Исправил вылеты, добавил уровни" {
		t.Fatalf("whatsNew: %q", cat[0].WhatsNew)
	}

	// 5. редактирование описания и история версий
	var mine []struct {
		Pkg     string `json:"pkg"`
		History []Ver  `json:"history"`
	}
	c.must(200, "GET", "/v1/studio/apps", login.Token, nil, &mine)
	if len(mine) != 1 || len(mine[0].History) != 1 || mine[0].History[0].Notes == "" {
		t.Fatalf("history: %+v", mine)
	}
	c.must(200, "GET", "/v1/studio/apps", b.Token, nil, nil)
	li["description"] = "Новое описание"
	c.must(404, "PUT", "/v1/studio/apps/com.test.game/listing", b.Token, li, nil)
	c.must(204, "PUT", "/v1/studio/apps/com.test.game/listing", login.Token, li, nil)
	c.must(200, "GET", "/v1/catalog/apps", "", nil, &cat)
	if cat[0].Desc["ru"] != "Новое описание" {
		t.Fatalf("edit not applied: %v", cat[0].Desc)
	}

	// 6. пользователь маркета: устройство -> authorize -> скачивание с Range -> хеш совпал
	dc := dpopClient{key: must1(ecdsa.GenerateKey(elliptic.P256(), rand.Reader))}
	base := c.s.cfg.PublicURL
	var tok tokenResponse
	c.must(200, "POST", "/v1/devices/enroll", "", map[string]any{"jwk": dc.jwk()}, &tok)
	authz := func(withProof bool) (int, []byte) {
		req, _ := http.NewRequest("POST", base+"/v1/downloads/authorize", strings.NewReader(`{"artifact_sha256":"`+cat[0].SHA256+`"}`))
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Authorization", "DPoP "+tok.AccessToken)
		if withProof {
			req.Header.Set("DPoP", dc.proof("POST", base+"/v1/downloads/authorize", tok.AccessToken))
		}
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		b, _ := io.ReadAll(resp.Body)
		return resp.StatusCode, b
	}
	if code, _ := authz(false); code != 401 {
		t.Fatalf("authorize without DPoP proof must be 401, got %d", code)
	}
	code, body := authz(true)
	if code != 200 {
		t.Fatalf("authorize: %d %s", code, body)
	}
	var au struct{ URL string }
	json.Unmarshal(body, &au)

	rq, _ := http.NewRequest("GET", au.URL, nil)
	rq.Header.Set("Range", "bytes=10-99")
	rs, err := http.DefaultClient.Do(rq)
	if err != nil {
		t.Fatal(err)
	}
	part, _ := io.ReadAll(rs.Body)
	rs.Body.Close()
	if rs.StatusCode != 206 || !bytes.Equal(part, apk[10:100]) {
		t.Fatalf("range: %d len=%d", rs.StatusCode, len(part))
	}
	rs, _ = http.Get(au.URL)
	full, _ := io.ReadAll(rs.Body)
	rs.Body.Close()
	if sha256hex(full) != cat[0].SHA256 {
		t.Fatalf("downloaded file hash mismatch")
	}
	if rs2, _ := http.Get(strings.Replace(au.URL, "sig=", "sig=0", 1)); rs2.StatusCode != 403 {
		t.Fatalf("tampered ticket must be 403, got %d", rs2.StatusCode)
	}
	t.Logf("скачано %d байт, SHA-256 совпал; поддельная ссылка отклонена", len(full))

	// 7. состояние переживает перезапуск сервера
	c.s.save()
	s2 := NewServer(c.s.cfg)
	if _, ok := s2.accounts[s2.keyHash(a.Key)]; !ok || s2.listings["com.test.game"] == nil || len(s2.releases["com.test.game"]) != 1 {
		t.Fatalf("state not restored after restart")
	}
}

// отказ от публикации: ничего не попадает в витрину
func TestConsentDeclined(t *testing.T) {
	c := newTC(t)
	var a struct{ Key, Token string }
	c.must(201, "POST", "/v1/studio/register", "", nil, &a)
	dev := c.s.accounts[c.s.keyHash(a.Key)]
	path := filepath.Join(c.s.cfg.DataDir, "quarantine", "u_no.apk")
	os.WriteFile(path, []byte("x"), 0o640)
	c.s.uploads["u_no"] = &Upload{ID: "u_no", Dev: dev, Pkg: "com.no", State: "AWAITING_CONSENT", Path: path, NeedConsent: true}
	var up Upload
	c.must(200, "POST", "/v1/studio/uploads/u_no/consent", a.Token, map[string]bool{"accepted": false}, &up)
	if up.State != "REJECTED" || len(c.s.releases["com.no"]) != 0 {
		t.Fatalf("declined consent must reject: %s", up.State)
	}
	if _, err := os.Stat(path); err == nil {
		t.Fatalf("file must be deleted after decline")
	}
	// повторно согласиться уже нельзя
	c.must(409, "POST", "/v1/studio/uploads/u_no/consent", a.Token, map[string]bool{"accepted": true}, nil)
}

func (CatalogItem) dummy() {}
func (c CatalogItem) Slot0() int { return c.slot }
func must1[T any](v T, err error) T {
	if err != nil {
		panic(err)
	}
	return v
}
