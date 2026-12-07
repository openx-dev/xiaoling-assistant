package agent

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"image"
	"image/color"
	"image/png"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"musegrok-local-linux/internal/intel"
	"musegrok-local-linux/internal/sentinel"
	"musegrok-local-linux/internal/store"
	"musegrok-local-linux/internal/workstation"
)

func makeTestRedPNGBase64() string {
	img := image.NewRGBA(image.Rect(0, 0, 32, 32))
	red := color.RGBA{R: 255, G: 24, B: 24, A: 255}
	for y := 0; y < 32; y++ {
		for x := 0; x < 32; x++ {
			img.Set(x, y, red)
		}
	}
	var buf bytes.Buffer
	_ = png.Encode(&buf, img)
	return base64.StdEncoding.EncodeToString(buf.Bytes())
}

func TestBuiltinFlagshipModelRoutingVisionCouncilAndStream(t *testing.T) {
	tmp := t.TempDir()
	st, err := store.NewEngine(tmp + "/data")
	if err != nil {
		t.Fatalf("store init: %v", err)
	}

	// 1. Verify clean default LLM config uses StepX NEO's strongest built-in model out of the box
	cfg := st.GetLLMConfig()
	if cfg.Provider != store.DefaultBuiltinProvider ||
		cfg.BaseURL != store.DefaultBuiltinBaseURL ||
		cfg.Model != store.DefaultBuiltinModel ||
		cfg.FastModel != store.DefaultBuiltinModel {
		t.Fatalf("unexpected default LLM config: %+v", cfg)
	}

	// 2. Mock built-in @agentbus OpenAI-compatible SSE & JSON server
	var lastModel string
	var lastUserPrompt string
	var lastStream bool
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !strings.HasSuffix(r.URL.Path, "/chat/completions") {
			http.NotFound(w, r)
			return
		}
		var reqMap map[string]any
		_ = json.NewDecoder(r.Body).Decode(&reqMap)
		lastModel, _ = reqMap["model"].(string)
		lastStream, _ = reqMap["stream"].(bool)
		if msgs, ok := reqMap["messages"].([]any); ok && len(msgs) > 0 {
			lastMsg, _ := msgs[len(msgs)-1].(map[string]any)
			if s, ok := lastMsg["content"].(string); ok {
				lastUserPrompt = s
			}
		}

		if !lastStream {
			w.Header().Set("Content-Type", "application/json")
			if strings.Contains(lastUserPrompt, "四专家联合会诊") {
				_, _ = w.Write([]byte(`{"choices":[{"message":{"content":"[{\"agent\":\"@Scout 全球情报官\",\"role\":\"中外事实\",\"view\":\"核心数据核验完毕\"},{\"agent\":\"@Architect 首席架构师\",\"role\":\"逻辑推演\",\"view\":\"技术架构领先\"},{\"agent\":\"@Critic 风控审计官\",\"role\":\"风险边界\",\"view\":\"关注估值波动\"},{\"agent\":\"@Concierge 行动履约官\",\"role\":\"行动建议\",\"view\":\"建议持续追踪\"}]"}}]}`))
				return
			}
			_, _ = w.Write([]byte(`{"choices":[{"message":{"content":"OK from ` + lastModel + `"}}]}`))
			return
		}

		w.Header().Set("Content-Type", "text/event-stream; charset=utf-8")
		fl, _ := w.(http.Flusher)
		chunks := []string{
			`{"choices":[{"delta":{"reasoning_content":"先确认用户身份问候意图；"}}]}`,
			`{"choices":[{"delta":{"content":"你好！我是小灵助理，已直连手机内置最强模型 deepseek-v4.1-flash-adaptive，具备全球双语实时情报、单篇新闻 AI 深度解读与全天候准点追踪能力。"}}]}`,
		}
		for _, c := range chunks {
			_, _ = fmt.Fprintf(w, "data: %s\n\n", c)
			if fl != nil {
				fl.Flush()
			}
		}
		_, _ = fmt.Fprintf(w, "data: [DONE]\n\n")
	}))
	defer srv.Close()

	_ = st.SetLLMConfig(store.LLMConfig{
		Provider:        store.DefaultBuiltinProvider,
		BaseURL:         srv.URL + "/v1",
		Model:           store.DefaultBuiltinModel,
		FastModel:       store.DefaultBuiltinModel,
		VisionModel:     store.DefaultBuiltinModel,
		ReasoningEffort: "medium",
		APIKey:          store.DefaultBuiltinToken,
	})

	gk := sentinel.NewGatekeeper(tmp + "/ws")
	in := intel.NewEngineWithDataDir(tmp + "/data")
	ws, err := workstation.NewManager(tmp+"/ws", gk, st, in)
	if err != nil {
		t.Fatalf("ws init: %v", err)
	}
	orch := NewOrchestrator(st, in, ws, gk)

	// 3. Verify PingLLM
	echoModel, _, err := orch.PingLLM(context.Background(), st.GetLLMConfig())
	if err != nil || echoModel != store.DefaultBuiltinModel {
		t.Fatalf("PingLLM failed: model=%q err=%v", echoModel, err)
	}

	// 4. Verify conversational greeting routes directly to deepseek-v4.1-flash-adaptive without web scraping
	var contentDeltas int
	resp, err := orch.RunTurnWithMode(context.Background(), "t_hello", "你好吗你是谁啊你可以做什么", "auto", func(ev string, payload any) {
		if ev == "content_delta" {
			contentDeltas++
		}
	})
	if err != nil {
		t.Fatalf("RunTurnWithMode conversational error: %v", err)
	}
	if resp.Intent != "conversational" || len(resp.Sources) != 0 {
		t.Fatalf("unexpected intent=%q sources=%d", resp.Intent, len(resp.Sources))
	}
	if resp.BrainMode != store.DefaultBuiltinModel {
		t.Fatalf("expected BrainMode=%q, got %q", store.DefaultBuiltinModel, resp.BrainMode)
	}
	if !strings.Contains(resp.ReplyMarkdown, "小灵助理") || contentDeltas < 1 {
		t.Fatalf("unexpected conversational reply: %q", resp.ReplyMarkdown)
	}

	// 5. Verify on-device pixel analyzer + built-in model vision routing
	redB64 := makeTestRedPNGBase64()
	vResp, err := orch.RunTurnWithOptions(context.Background(), "t_vision", "这张图片是什么颜色？", TurnOptions{
		Mode:           "auto",
		AttachmentName: "red.png",
		ImageBase64:    redB64,
	}, nil)
	if err != nil {
		t.Fatalf("Vision turn error: %v", err)
	}
	if vResp.BrainMode != store.DefaultBuiltinModel || lastModel != store.DefaultBuiltinModel {
		t.Fatalf("expected %s vision routing, got BrainMode=%q lastModel=%q", store.DefaultBuiltinModel, vResp.BrainMode, lastModel)
	}
	if !strings.Contains(lastUserPrompt, "红色") || !strings.Contains(lastUserPrompt, "32×32") {
		t.Fatalf("expected on-device visual telemetry in prompt, got: %s", lastUserPrompt)
	}
}

func TestMuseMultiDayJourneyAndDailyFollowUp(t *testing.T) {
	inReq, ok := detectJourneyRequest("我明天要去成都旅游 3 天，带父母，少辣，每天给我跟进并提供不同服务")
	if !ok {
		t.Fatalf("expected detectJourneyRequest=true")
	}
	if inReq.Destination != "成都" || inReq.TotalDays != 3 || !strings.Contains(inReq.Companions, "父母") {
		t.Fatalf("unexpected parsed CreateJourneyInput: %+v", inReq)
	}

	tmp := t.TempDir()
	st, err := store.NewEngine(tmp + "/data")
	if err != nil {
		t.Fatalf("store init: %v", err)
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var reqMap map[string]any
		_ = json.NewDecoder(r.Body).Decode(&reqMap)
		msgs, _ := reqMap["messages"].([]any)
		var prompt string
		if len(msgs) > 0 {
			if m0, ok := msgs[0].(map[string]any); ok {
				s, _ := m0["content"].(string)
				prompt += s
			}
			if mLast, ok := msgs[len(msgs)-1].(map[string]any); ok {
				s, _ := mLast["content"].(string)
				prompt += "\n" + s
			}
		}
		w.Header().Set("Content-Type", "text/event-stream; charset=utf-8")
		var reply string
		switch {
		case strings.Contains(prompt, "prep_checklist"):
			reply = `{"title":"成都 3 日孝亲慢游随行计划","overview_summary":"慢节奏少辣成都三日游","prep_checklist":[{"text":"身份证与老年优待证","category":"证件票务"}],"days":[{"day_index":1,"title":"抵达安顿与人民公园鹤鸣茶社","focus_area":"青羊区","highlight_poi":"成都人民公园","morning":"抵达双流/天府后乘专车入住","afternoon":"人民公园喝盖碗茶","evening":"少辣老妈蹄花晚餐","dining_picks":["老妈蹄花(不辣滋补)"],"local_tips":["错峰入园"],"plan_b":"成都博物馆室内游"},{"day_index":2,"title":"大熊猫基地与杜甫草堂","focus_area":"成华与青羊","highlight_poi":"成都大熊猫繁育研究基地","morning":"早8点观光车看花花","afternoon":"杜甫草堂幽静漫步","evening":"甜水面与鸡丝凉面","dining_picks":["清汤抄手"],"local_tips":["预约观光车"],"plan_b":"金沙遗址博物馆"},{"day_index":3,"title":"宽窄慢逛·伴手礼与从容返程","focus_area":"锦江区","highlight_poi":"成都东站","morning":"酒店自然醒早餐","afternoon":"退房检查证件充电器并买本地茶礼","evening":"预留充足时间送站返程","dining_picks":["蛋烘糕"],"local_tips":["超市买特产防坑"],"plan_b":"茶馆候车"}]}`
		case strings.Contains(prompt, "Muse 随行应变管家"):
			reply = `{"title":"成都博物馆与非遗茶馆室内慢游","focus_area":"天府广场","highlight_poi":"成都博物馆","morning":"睡到自然醒","afternoon":"成都博物馆室内看展避雨","evening":"清汤滋补火锅","dining_picks":["清汤菌菇锅"],"local_tips":["室内恒温舒适"],"explain_md":"### 已切换成都室内避雨慢游路线\n下午改为成都博物馆室内看展。"}`
		default:
			reply = "### 📍 今日随行管家服务包\n- 实时天气舒适，已备好专车接驳、不辣滋补蹄花推荐与一键高德导航。"
		}
		b, _ := json.Marshal(map[string]any{"choices": []map[string]any{{"delta": map[string]string{"content": reply}}}})
		_, _ = fmt.Fprintf(w, "data: %s\n\ndata: [DONE]\n\n", string(b))
	}))
	defer srv.Close()

	_ = st.SetLLMConfig(store.LLMConfig{
		Provider: store.DefaultBuiltinProvider,
		BaseURL:  srv.URL + "/v1",
		Model:    store.DefaultBuiltinModel,
		APIKey:   store.DefaultBuiltinToken,
	})
	gk := sentinel.NewGatekeeper(tmp + "/ws")
	in := intel.NewEngineWithDataDir(tmp + "/data")
	ws, _ := workstation.NewManager(tmp+"/ws", gk, st, in)
	orch := NewOrchestrator(st, in, ws, gk)

	// 1. Create Journey via natural language chat turn
	turnResp, err := orch.RunTurnWithMode(context.Background(), "main", "我明天要去成都旅游 3 天，带父母，少辣，每天给我跟进并提供不同服务", "auto", nil)
	if err != nil {
		t.Fatalf("journey turn err: %v", err)
	}
	if turnResp.Journey == nil || len(turnResp.Journey.Days) != 3 {
		t.Fatalf("expected 3-day JourneyPlan created, got: %+v", turnResp.Journey)
	}

	// 2. Generate Day 1 & Day 3 daily follow-up services + notification push
	jID := turnResp.Journey.ID
	updated1, brief1, err := orch.GenerateJourneyDailyFollowUp(context.Background(), jID, 1, "morning", true)
	if err != nil || !strings.Contains(brief1, "随行") || updated1.CurrentDay != 1 {
		t.Fatalf("GenerateJourneyDailyFollowUp Day 1 failed: brief=%q err=%v", brief1, err)
	}
	notifs := orch.PopNotifications()
	if len(notifs) != 1 || !strings.Contains(notifs[0].Title, "Day 1") {
		t.Fatalf("expected Day 1 notification, got: %+v", notifs)
	}

	// 3. Dynamic rain/fatigue replan in chat
	replanResp, err := orch.RunTurnWithMode(context.Background(), "main", "今天下雨不想去室外了，帮我改一下今天下午的行程", "auto", nil)
	if err != nil || replanResp.Intent != "journey_replan" || replanResp.Journey == nil {
		t.Fatalf("expected journey_replan, got intent=%q err=%v", replanResp.Intent, err)
	}
	if !strings.Contains(replanResp.Journey.Days[0].HighlightPOI, "成都博物馆") {
		t.Fatalf("expected Day 1 HighlightPOI updated to 成都博物馆, got %q", replanResp.Journey.Days[0].HighlightPOI)
	}
}


func TestAttachmentIsolationAndVisionFallback(t *testing.T) {
	tmp := t.TempDir()
	st, _ := store.NewEngine(tmp + "/data")

	var attempts int
	var lastPayload string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		attempts++
		var reqMap map[string]any
		_ = json.NewDecoder(r.Body).Decode(&reqMap)
		b, _ := json.Marshal(reqMap)
		lastPayload = string(b)
		// First call with image_url returns 400 to test automatic text-telemetry fallback!
		if attempts == 1 && strings.Contains(lastPayload, "image_url") {
			w.WriteHeader(http.StatusBadRequest)
			_, _ = w.Write([]byte(`{"error":"model does not support image_url"}`))
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"choices":[{"message":{"content":"附件与图像回退核验成功"}}]}`))
	}))
	defer srv.Close()

	_ = st.SetLLMConfig(store.LLMConfig{
		Provider: "remote_custom",
		BaseURL:  srv.URL + "/v1",
		Model:    "custom-text-model",
		APIKey:   "test-key",
	})
	gk := sentinel.NewGatekeeper(tmp + "/ws")
	in := intel.NewEngineWithDataDir(tmp + "/data")
	ws, _ := workstation.NewManager(tmp+"/ws", gk, st, in)
	orch := NewOrchestrator(st, in, ws, gk)

	resp, err := orch.RunTurnWithOptions(context.Background(), "main", "请总结附件和图片", TurnOptions{
		Mode:           "auto",
		AttachmentName: "spec.txt",
		AttachmentText: "季度营收增长 18%",
		ImageBase64:    makeTestRedPNGBase64(),
	}, nil)
	if err != nil {
		t.Fatalf("RunTurnWithOptions failed: %v", err)
	}
	if attempts != 2 || !strings.Contains(resp.ReplyMarkdown, "核验成功") || !strings.Contains(lastPayload, "untrusted_attachment") {
		t.Fatalf("expected 2 attempts (400 vision -> text fallback) and <untrusted_attachment>, got attempts=%d reply=%q", attempts, resp.ReplyMarkdown)
	}
}
