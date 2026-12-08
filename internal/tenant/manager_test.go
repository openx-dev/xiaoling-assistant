package tenant

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"musegrok-local-linux/internal/web"
)

func TestPBKDF2HMACSHA256Vector(t *testing.T) {
	// Standard PBKDF2-HMAC-SHA256 test vector (password="password", salt="salt", c=4096, dkLen=32)
	dk := pbkdf2HMACSHA256([]byte("password"), []byte("salt"), 4096, 32)
	got := hex.EncodeToString(dk)
	want := "c5e478d59288c841aa530db6845c4c8d962893a001ce4e11a4963873aa98134a"
	if got != want {
		t.Fatalf("PBKDF2-HMAC-SHA256 mismatch:\n got: %s\nwant: %s", got, want)
	}
}

func TestManagerAuthLifecycleAndPersistence(t *testing.T) {
	root := t.TempDir()
	ctx := context.Background()

	mgr, err := NewManager(ctx, root, "127.0.0.1:0", "*")
	if err != nil {
		t.Fatalf("NewManager failed: %v", err)
	}

	// Input validation checks
	if _, _, err := mgr.Register("ab", "validPass123", ""); !errors.Is(err, ErrInvalidUsername) {
		t.Fatalf("expected ErrInvalidUsername for short username, got %v", err)
	}
	if _, _, err := mgr.Register("../baduser", "validPass123", ""); !errors.Is(err, ErrInvalidUsername) {
		t.Fatalf("expected ErrInvalidUsername for traversal chars, got %v", err)
	}
	if _, _, err := mgr.Register("alice", "12345", ""); !errors.Is(err, ErrWeakPassword) {
		t.Fatalf("expected ErrWeakPassword, got %v", err)
	}

	// Register Alice
	alice, regTok, err := mgr.Register("Alice.01", "S3cr3tAlice!", "Alice Chen")
	if err != nil {
		t.Fatalf("Register Alice failed: %v", err)
	}
	if !strings.HasPrefix(alice.UserID, "usr_") || !strings.HasPrefix(regTok, "xl_tok_") || len(regTok) != 71 {
		t.Fatalf("unexpected user_id=%q or token=%q", alice.UserID, regTok)
	}
	if alice.DisplayName != "Alice Chen" {
		t.Fatalf("expected display_name 'Alice Chen', got %q", alice.DisplayName)
	}

	// Verify 0600 file permissions on cloud_users.json
	info, err := os.Stat(mgr.UsersFilePath())
	if err != nil {
		t.Fatalf("stat cloud_users.json: %v", err)
	}
	if perm := info.Mode().Perm(); perm != 0o600 {
		t.Fatalf("expected cloud_users.json mode 0600, got %04o", perm)
	}
	// Ensure raw token is not stored in plaintext on disk
	rawUsersJSON, _ := os.ReadFile(mgr.UsersFilePath())
	if bytes.Contains(rawUsersJSON, []byte(regTok)) {
		t.Fatalf("raw session token must not appear in plaintext in cloud_users.json")
	}

	// Case-insensitive duplicate rejection
	if _, _, err := mgr.Register("alice.01", "AnotherPass123", "Dup"); !errors.Is(err, ErrUserExists) {
		t.Fatalf("expected ErrUserExists on case-insensitive duplicate, got %v", err)
	}

	// Wrong password & unknown username rejection
	if _, _, err := mgr.Login("Alice.01", "WrongPassword!"); !errors.Is(err, ErrInvalidCredentials) {
		t.Fatalf("expected ErrInvalidCredentials on wrong password, got %v", err)
	}
	if _, _, err := mgr.Login("nonexistent_user", "S3cr3tAlice!"); !errors.Is(err, ErrInvalidCredentials) {
		t.Fatalf("expected ErrInvalidCredentials on unknown user, got %v", err)
	}

	// Case-insensitive login issues second independent session token
	loginUser, loginTok, err := mgr.Login("ALICE.01", "S3cr3tAlice!")
	if err != nil {
		t.Fatalf("Login failed: %v", err)
	}
	if loginUser.UserID != alice.UserID || loginTok == regTok {
		t.Fatalf("unexpected login result: user=%+v tok=%s", loginUser, loginTok)
	}

	// Stop and restart Manager from disk to verify persistence across restarts
	mgr.StopAll()

	mgr2, err := NewManager(ctx, root, "127.0.0.1:0", "*")
	if err != nil {
		t.Fatalf("NewManager restart failed: %v", err)
	}
	defer mgr2.StopAll()

	if u, err := mgr2.Authenticate(regTok); err != nil || u.UserID != alice.UserID {
		t.Fatalf("regTok should survive restart: user=%+v err=%v", u, err)
	}
	if u, err := mgr2.Authenticate(loginTok); err != nil || u.UserID != alice.UserID {
		t.Fatalf("loginTok should survive restart: user=%+v err=%v", u, err)
	}

	// Logout revokes regTok immediately and persists revocation across restart
	if err := mgr2.Logout(regTok); err != nil {
		t.Fatalf("Logout failed: %v", err)
	}
	if _, err := mgr2.Authenticate(regTok); !errors.Is(err, ErrSessionInvalid) {
		t.Fatalf("expected revoked regTok to fail with ErrSessionInvalid, got %v", err)
	}
	if _, err := mgr2.Authenticate(loginTok); err != nil {
		t.Fatalf("loginTok should remain valid after revoking regTok: %v", err)
	}

	mgr2.StopAll()
	mgr3, err := NewManager(ctx, root, "127.0.0.1:0", "*")
	if err != nil {
		t.Fatalf("NewManager third start failed: %v", err)
	}
	defer mgr3.StopAll()

	if _, err := mgr3.Authenticate(regTok); !errors.Is(err, ErrSessionInvalid) {
		t.Fatalf("revoked regTok must stay revoked after restart, got %v", err)
	}
	if _, err := mgr3.Authenticate(loginTok); err != nil {
		t.Fatalf("loginTok must stay active after restart: %v", err)
	}
}

func TestCloudDispatcherCrossTenantIsolationAndAuthFlows(t *testing.T) {
	root := t.TempDir()
	mgr, err := NewManager(context.Background(), root, "127.0.0.1:0", "*")
	if err != nil {
		t.Fatalf("NewManager: %v", err)
	}
	defer mgr.StopAll()

	srv := httptest.NewServer(web.NewCloudDispatcher(mgr, "*"))
	defer srv.Close()

	client := srv.Client()

	doJSON := func(method, path, token string, body any, extraHeaders map[string]string) (int, map[string]any, http.Header, []byte) {
		t.Helper()
		var rdr io.Reader
		if body != nil {
			b, err := json.Marshal(body)
			if err != nil {
				t.Fatalf("marshal body: %v", err)
			}
			rdr = bytes.NewReader(b)
		}
		req, err := http.NewRequest(method, srv.URL+path, rdr)
		if err != nil {
			t.Fatalf("new request: %v", err)
		}
		if body != nil {
			req.Header.Set("Content-Type", "application/json")
		}
		if token != "" {
			req.Header.Set("Authorization", "Bearer "+token)
		}
		for k, v := range extraHeaders {
			req.Header.Set(k, v)
		}
		resp, err := client.Do(req)
		if err != nil {
			t.Fatalf("%s %s failed: %v", method, path, err)
		}
		defer resp.Body.Close()
		raw, _ := io.ReadAll(resp.Body)
		var parsed map[string]any
		_ = json.Unmarshal(raw, &parsed)
		return resp.StatusCode, parsed, resp.Header, raw
	}

	// 1. Public unauthenticated endpoints & PWA assets
	for _, pub := range []string{"/healthz", "/manifest.json", "/sw.js", "/icon.svg", "/apple-touch-icon.png", "/api/v1/auth/status"} {
		code, data, _, raw := doJSON(http.MethodGet, pub, "", nil, nil)
		if code != http.StatusOK || len(raw) == 0 {
			t.Fatalf("public endpoint %s returned %d (len=%d)", pub, code, len(raw))
		}
		if pub == "/api/v1/auth/status" {
			if data["deploy_mode"] != "cloud" || data["auth_required"] != true || data["authenticated"] != false {
				t.Fatalf("unexpected unauthenticated /api/v1/auth/status: %+v", data)
			}
		}
		if pub == "/healthz" {
			if data["build_id"] != "v7.1.0-hybrid-cloud-verified" || data["deploy_mode"] != "cloud" {
				t.Fatalf("unexpected /healthz payload: %+v", data)
			}
		}
	}

	// 2. CORS OPTIONS preflight
	optCode, _, optHdr, _ := doJSON(http.MethodOptions, "/api/v1/today", "", nil, map[string]string{
		"Origin":                        "https://app.xiaoling.ai",
		"Access-Control-Request-Method": "GET",
	})
	if optCode != http.StatusNoContent {
		t.Fatalf("expected 204 on OPTIONS preflight, got %d", optCode)
	}
	if gotOrigin := optHdr.Get("Access-Control-Allow-Origin"); gotOrigin != "https://app.xiaoling.ai" {
		t.Fatalf("expected echoed CORS origin, got %q", gotOrigin)
	}
	if optHdr.Get("Access-Control-Allow-Credentials") != "true" {
		t.Fatalf("expected Access-Control-Allow-Credentials: true")
	}

	// 3. Unauthenticated API calls must return 401 AUTH_REQUIRED
	for _, protected := range []string{"/api/v1/today", "/api/v1/memories", "/api/v1/runs", "/api/v1/artifacts"} {
		code, data, _, _ := doJSON(http.MethodGet, protected, "", nil, nil)
		if code != http.StatusUnauthorized {
			t.Fatalf("expected 401 on %s without auth, got %d", protected, code)
		}
		errObj, _ := data["error"].(map[string]any)
		if errObj["code"] != "AUTH_REQUIRED" {
			t.Fatalf("expected AUTH_REQUIRED on %s, got %+v", protected, data)
		}
	}

	// 4. Register Alice & Bob concurrently/independently
	codeA, regA, hdrA, _ := doJSON(http.MethodPost, "/api/v1/auth/register", "", map[string]any{
		"username":     "alice",
		"password":     "AlicePass99!",
		"display_name": "Alice",
	}, nil)
	if codeA != http.StatusCreated {
		t.Fatalf("register alice expected 201, got %d: %+v", codeA, regA)
	}
	aliceTok, _ := regA["token"].(string)
	if !strings.Contains(strings.Join(hdrA.Values("Set-Cookie"), ";"), "xl_session="+aliceTok) {
		t.Fatalf("expected Set-Cookie xl_session for Alice, got %v", hdrA.Values("Set-Cookie"))
	}

	codeB, regB, _, _ := doJSON(http.MethodPost, "/api/v1/auth/register", "", map[string]any{
		"username":     "bob",
		"password":     "BobPass99!",
		"display_name": "Bob",
	}, nil)
	if codeB != http.StatusCreated {
		t.Fatalf("register bob expected 201, got %d: %+v", codeB, regB)
	}
	bobTok, _ := regB["token"].(string)

	// Verify physical tenant directories exist separately
	aliceUserMap, _ := regA["user"].(map[string]any)
	bobUserMap, _ := regB["user"].(map[string]any)
	aliceUID, _ := aliceUserMap["user_id"].(string)
	bobUID, _ := bobUserMap["user_id"].(string)
	if aliceUID == "" || bobUID == "" || aliceUID == bobUID {
		t.Fatalf("expected distinct user IDs: alice=%q bob=%q", aliceUID, bobUID)
	}
	if _, err := os.Stat(filepath.Join(root, "tenants", aliceUID, "data", "musegrok_state.json")); err != nil {
		t.Fatalf("expected Alice isolated state file: %v", err)
	}
	if _, err := os.Stat(filepath.Join(root, "tenants", bobUID, "data", "musegrok_state.json")); err != nil {
		t.Fatalf("expected Bob isolated state file: %v", err)
	}

	// 5. Alice creates Memory, Run, Goal, and .docx Artifact
	mCode, mRes, _, _ := doJSON(http.MethodPost, "/api/v1/memories", aliceTok, map[string]any{
		"kind":       "preference",
		"key":        "alice_secret_pref",
		"title":      "Alice 专属私密偏好",
		"content":    "Alice 只喝云南铁皮卡手冲咖啡",
		"confidence": "confirmed",
	}, nil)
	if mCode != http.StatusCreated && mCode != http.StatusOK {
		t.Fatalf("Alice create memory failed (%d): %+v", mCode, mRes)
	}

	rCode, rRes, _, _ := doJSON(http.MethodPost, "/api/v1/runs", aliceTok, map[string]any{
		"goal": "整理 Alice 的 Q4 绝密战略复盘",
		"mode": "quick",
	}, nil)
	if rCode != http.StatusCreated && rCode != http.StatusOK {
		t.Fatalf("Alice create run failed (%d): %+v", rCode, rRes)
	}

	gCode, gRes, _, _ := doJSON(http.MethodPost, "/api/v1/goals", aliceTok, map[string]any{
		"title":   "Alice 2027 家庭北海道滑雪计划",
		"summary": "仅限 Alice 可见的长期目标",
	}, nil)
	if gCode != http.StatusCreated && gCode != http.StatusOK {
		t.Fatalf("Alice create goal failed (%d): %+v", gCode, gRes)
	}

	aCode, aRes, _, _ := doJSON(http.MethodPost, "/api/v1/artifacts", aliceTok, map[string]any{
		"filename": "Alice_Private_Board_Memo.docx",
		"format":   "docx",
		"title":    "Alice 董事会绝密备忘录",
		"summary":  "严禁跨租户访问的核心材料",
		"sections": []map[string]any{
			{"heading": "核心机密", "body": "仅供 Alice 本人查阅的交付文档"},
		},
	}, nil)
	if aCode != http.StatusCreated {
		t.Fatalf("Alice create docx artifact failed (%d): %+v", aCode, aRes)
	}
	aliceArtID, _ := aRes["artifact_id"].(string)
	aliceTicket, _ := aRes["download_ticket"].(string)
	if aliceArtID == "" {
		t.Fatalf("missing artifact_id from Alice artifact creation: %+v", aRes)
	}

	// 6. Strict Cross-Tenant Audit: Bob MUST see 0 of Alice's Memories, Runs, Goals, or Artifacts!
	_, bobMems, _, rawBobMems := doJSON(http.MethodGet, "/api/v1/memories", bobTok, nil, nil)
	if strings.Contains(string(rawBobMems), "云南铁皮卡") || strings.Contains(string(rawBobMems), "alice_secret_pref") {
		t.Fatalf("CRITICAL CROSS-TENANT MEMORY LEAK to Bob: %+v", bobMems)
	}

	_, _, _, rawBobRuns := doJSON(http.MethodGet, "/api/v1/runs", bobTok, nil, nil)
	if strings.Contains(string(rawBobRuns), "Q4 绝密战略复盘") {
		t.Fatalf("CRITICAL CROSS-TENANT RUN LEAK to Bob: %s", string(rawBobRuns))
	}

	_, _, _, rawBobGoals := doJSON(http.MethodGet, "/api/v1/goals", bobTok, nil, nil)
	if strings.Contains(string(rawBobGoals), "北海道滑雪计划") {
		t.Fatalf("CRITICAL CROSS-TENANT GOAL LEAK to Bob: %s", string(rawBobGoals))
	}

	_, bobArts, _, rawBobArts := doJSON(http.MethodGet, "/api/v1/artifacts", bobTok, nil, nil)
	if strings.Contains(string(rawBobArts), aliceArtID) || strings.Contains(string(rawBobArts), "Alice_Private_Board_Memo") {
		t.Fatalf("CRITICAL CROSS-TENANT ARTIFACT LIST LEAK to Bob: %+v", bobArts)
	}

	// Bob attempting direct download of Alice's artifact ID (even with Alice's download_ticket!) MUST get 404/403!
	bobDlCode, _, _, _ := doJSON(http.MethodGet, "/api/v1/artifacts/"+aliceArtID+"/download?ticket="+aliceTicket, bobTok, nil, nil)
	if bobDlCode != http.StatusNotFound && bobDlCode != http.StatusForbidden {
		t.Fatalf("expected 404/403 when Bob attempts to download Alice's artifact, got %d", bobDlCode)
	}

	// 7. Verify Cookie & ?access_token= query auth work for Alice (EventSource & Native Downloads!)
	dlQueryCode, _, dlHdr, dlBytes := doJSON(http.MethodGet, "/api/v1/artifacts/"+aliceArtID+"/download?access_token="+aliceTok, "", nil, nil)
	if dlQueryCode != http.StatusOK || len(dlBytes) < 100 || !bytes.HasPrefix(dlBytes, []byte("PK")) {
		t.Fatalf("expected valid DOCX zip download via ?access_token=, got status=%d len=%d ct=%s", dlQueryCode, len(dlBytes), dlHdr.Get("Content-Type"))
	}

	evQueryCode, evData, _, _ := doJSON(http.MethodGet, "/api/v1/events?after_seq=0&access_token="+aliceTok, "", nil, nil)
	if evQueryCode != http.StatusOK || evData["events"] == nil {
		t.Fatalf("expected 200 OK on /api/v1/events?access_token=..., got %d: %+v", evQueryCode, evData)
	}

	cookieStatusCode, cookieStatus, _, _ := doJSON(http.MethodGet, "/api/v1/auth/status", "", nil, map[string]string{
		"Cookie": "xl_session=" + aliceTok,
	})
	if cookieStatusCode != http.StatusOK || cookieStatus["authenticated"] != true {
		t.Fatalf("expected xl_session cookie auth to succeed on /api/v1/auth/status: %+v", cookieStatus)
	}

	// 8. Verify BYOK & deploy_mode fields on /api/v1/models and /api/v1/today
	for _, ep := range []string{"/api/v1/models", "/api/v1/today"} {
		epCode, epData, _, _ := doJSON(http.MethodGet, ep, aliceTok, nil, nil)
		if epCode != http.StatusOK {
			t.Fatalf("GET %s failed (%d): %+v", ep, epCode, epData)
		}
		if epData["deploy_mode"] != "cloud" {
			t.Fatalf("expected deploy_mode='cloud' on %s, got %v", ep, epData["deploy_mode"])
		}
		if _, ok := epData["stepx_gateway_detected"].(bool); !ok {
			t.Fatalf("missing bool stepx_gateway_detected on %s: %+v", ep, epData)
		}
		if _, ok := epData["needs_byok_setup"].(bool); !ok {
			t.Fatalf("missing bool needs_byok_setup on %s: %+v", ep, epData)
		}
	}

	// 9. Logout revokes token; re-login restores access with Alice's persisted data intact!
	loCode, _, _, _ := doJSON(http.MethodPost, "/api/v1/auth/logout", aliceTok, map[string]any{}, nil)
	if loCode != http.StatusOK {
		t.Fatalf("logout expected 200, got %d", loCode)
	}
	postLoCode, _, _, _ := doJSON(http.MethodGet, "/api/v1/memories", aliceTok, nil, nil)
	if postLoCode != http.StatusUnauthorized {
		t.Fatalf("expected 401 with revoked token after logout, got %d", postLoCode)
	}

	liCode, liRes, _, _ := doJSON(http.MethodPost, "/api/v1/auth/login", "", map[string]any{
		"username": "alice",
		"password": "AlicePass99!",
	}, nil)
	if liCode != http.StatusOK {
		t.Fatalf("re-login expected 200, got %d: %+v", liCode, liRes)
	}
	freshAliceTok, _ := liRes["token"].(string)
	_, _, _, rawAliceMemsAfter := doJSON(http.MethodGet, "/api/v1/memories", freshAliceTok, nil, nil)
	if !strings.Contains(string(rawAliceMemsAfter), "云南铁皮卡") {
		t.Fatalf("Alice's persisted memory missing after re-login: %s", string(rawAliceMemsAfter))
	}
}

func TestCloudDefaultLLMEnvInjectionAndConcurrentStackInit(t *testing.T) {
	t.Setenv("XIAOLING_CLOUD_LLM_PROVIDER", "deepseek")
	t.Setenv("XIAOLING_CLOUD_LLM_API_KEY", "sk-cloud-env-injected-998877")

	root := t.TempDir()
	mgr, err := NewManager(context.Background(), root, "127.0.0.1:0", "*")
	if err != nil {
		t.Fatalf("NewManager: %v", err)
	}
	defer mgr.StopAll()

	carol, tok, err := mgr.Register("carol", "CarolPass123!", "Carol")
	if err != nil {
		t.Fatalf("Register Carol: %v", err)
	}

	// Concurrent ResolveSession calls to verify race-free lazy stack caching
	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			u, h, needsBYOK, rErr := mgr.ResolveSession(tok)
			if rErr != nil || u == nil || h == nil {
				t.Errorf("ResolveSession failed: u=%v err=%v", u, rErr)
				return
			}
			if needsBYOK {
				t.Errorf("expected needsBYOK=false when XIAOLING_CLOUD_LLM_API_KEY is injected")
			}
		}()
	}
	wg.Wait()

	stack, err := mgr.GetOrInitStack(carol)
	if err != nil {
		t.Fatalf("GetOrInitStack: %v", err)
	}
	cfg := stack.Store.GetLLMConfig()
	if cfg.BaseURL != "https://api.deepseek.com/v1" || cfg.Model != "deepseek-chat" || cfg.APIKey != "sk-cloud-env-injected-998877" {
		t.Fatalf("unexpected injected LLMConfig: %+v", cfg)
	}
}
