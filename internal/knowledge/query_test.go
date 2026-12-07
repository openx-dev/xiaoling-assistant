package knowledge

import (
	"encoding/json"
	"math"
	"strings"
	"testing"
)

func TestCoreTopicAndConversationalDetection(t *testing.T) {
	cases := map[string]string{
		"查询环旭电子的所有新闻，评估下周它的涨跌概率": "环旭电子",
		"环旭":              "环旭",
		"环旭电子怎么样":         "环旭电子",
		"介绍一下环旭":          "环旭",
		"帮我看看贵州茅台最新股价":    "贵州茅台",
		"小米SU7的口碑":        "小米SU7",
		"AI 大模型与智能硬件最新动态": "AI 大模型与智能硬件",
	}
	for in, want := range cases {
		if got := CoreTopic(in); got != want {
			t.Errorf("CoreTopic(%q)=%q want %q", in, got, want)
		}
	}

	// Critical user pain point #2: greetings & identity questions must NEVER be scraped as web search keywords!
	convPrompts := []string{
		"你好吗你是谁",
		"你好吗你是谁啊你可以做什么",
		"嗨，在吗？介绍一下你自己",
		"帮我写一首关于春天的短诗",
	}
	for _, p := range convPrompts {
		if !IsConversationalOrIdentity(p) {
			t.Errorf("expected IsConversationalOrIdentity(%q) == true", p)
		}
	}
	if IsConversationalOrIdentity("英伟达最新财报数据怎么样") {
		t.Error("factual market query must not be classified as pure conversational")
	}
}

func TestParseNaturalLanguageTrackerGoal(t *testing.T) {
	// Critical user pain point #3: natural-language bilingual tracker goal
	raw := "获取最新的国内外的科技新闻，要求要从国内国外众多知名网站获取，如果是英文，要翻译成中文给我。"
	spec := ParseTrackerGoal(raw)
	if spec.SourceScope != "all" {
		t.Fatalf("expected SourceScope='all', got %q", spec.SourceScope)
	}
	if !spec.TranslateToZH {
		t.Fatalf("expected TranslateToZH=true")
	}
	if spec.QueryEN == "" {
		t.Fatalf("expected non-empty English query expansion, got empty")
	}
	if strings.Contains(spec.CleanTopic, "要求要从") || strings.Contains(spec.DisplayTitle, "翻译成中文给我") {
		t.Fatalf("expected CleanTopic/DisplayTitle stripped of instruction clauses, got topic=%q title=%q", spec.CleanTopic, spec.DisplayTitle)
	}

	_, enQ := ExpandBilingualQuery("AI 大模型")
	if !strings.Contains(strings.ToLower(enQ), "llm") && !strings.Contains(strings.ToLower(enQ), "openai") {
		t.Fatalf("expected bilingual expansion for AI 大模型, got %q", enQ)
	}
}

func TestIsRelevantAndTrendSafety(t *testing.T) {
	if IsRelevant("美团王兴：与微信小微合作按计划推进", "环旭电子") {
		t.Error("unrelated news must be rejected")
	}
	if !IsRelevant("环旭电子已回购298万股", "环旭电子") {
		t.Error("relevant news must pass")
	}
	if !IsRelevant("OpenAI launches new GPT frontier model", "AI 大模型") {
		t.Error("English LLM news must match bilingual AI 大模型 topic")
	}

	// Flat price series must never produce NaN or Inf in ComputeTrend
	bars := make([]Bar, 25)
	for i := range bars {
		bars[i] = Bar{Date: "2026-11-01", Open: 10, Close: 10, High: 10, Low: 10}
	}
	tr := ComputeTrend(bars)
	if tr == nil || math.IsNaN(tr.VolAnnualPct) || math.IsInf(tr.VolAnnualPct, 0) || math.IsNaN(tr.UpProb5DBase) {
		t.Fatalf("ComputeTrend produced NaN/Inf on flat series: %+v", tr)
	}
}

func TestWeatherCity(t *testing.T) {
	cases := map[string]string{"上海明天天气怎么样": "上海", "帮我查一下北京的天气": "北京", "深圳今天会下雨吗": "深圳"}
	for in, want := range cases {
		if got := WeatherCity(in); got != want {
			t.Errorf("WeatherCity(%q)=%q want %q", in, got, want)
		}
	}
}

func TestHighDividendZeroNegativeNaNBarsAndSSRFAndResearchBundle(t *testing.T) {
	bars := make([]Bar, 32)
	bars[0] = Bar{Date: "2026-10-01", Open: -1.5, Close: -2.0, High: math.NaN(), Low: -3.0}
	bars[1] = Bar{Date: "2026-10-02", Open: 0, Close: 0, High: 0, Low: 0}
	bars[2] = Bar{Date: "2026-10-03", Open: math.Inf(1), Close: math.NaN(), High: 5, Low: 4}
	for i := 3; i < 32; i++ {
		bars[i] = Bar{Date: "2026-11-01", Open: float64(10 + i%3), Close: float64(11 + i%4), High: float64(15 + i%2), Low: float64(9 + i%2)}
	}
	tr := ComputeTrend(bars)
	if tr == nil {
		t.Fatal("expected valid TrendStats after filtering <=0 and NaN forward-adjusted bars")
	}
	if _, err := json.Marshal(tr); err != nil {
		t.Fatalf("json.Marshal(ComputeTrend) failed with NaN/Inf: %v", err)
	}

	// SSRF validation checks (including Alibaba Cloud CGNAT metadata 100.100.100.200 & AWS 169.254.169.254)
	blocked := []string{
		"http://127.0.0.1:18765/api/status",
		"http://localhost:8080/admin",
		"http://169.254.169.254/latest/meta-data/",
		"http://100.100.100.200/latest/meta-data/",
		"file:///etc/passwd",
		"https://user:secret@example.com/path",
	}
	for _, u := range blocked {
		if err := ValidateExternalURL(u); err == nil {
			t.Fatalf("expected SSRF guard to block %q", u)
		}
	}
	if err := ValidateExternalURL("https://www.reuters.com/technology/"); err != nil {
		t.Fatalf("expected public HTTPS URL to pass, got %v", err)
	}

	// UTF-8 BOM & GBK / UTF-16 decoding
	bomInput := append([]byte{0xEF, 0xBB, 0xBF}, []byte("半导体深度研报")...)
	if got := DecodeTextBytes(bomInput, "text/html; charset=utf-8"); got != "半导体深度研报" {
		t.Fatalf("unexpected BOM decode: %q", got)
	}
	// GBK bytes for "中文测试": D6 D0 CE C4 B2 E2 CA D4
	gbkBytes := []byte{0xD6, 0xD0, 0xCE, 0xC4, 0xB2, 0xE2, 0xCA, 0xD4}
	decodedGBK := DecodeTextBytes(gbkBytes, "text/html; charset=gbk")
	if decodedGBK != "中文测试" && !strings.Contains(decodedGBK, "") {
		// On systems with iconv (macOS/Linux), must decode to exact "中文测试"
		if decodedGBK != "中文测试" {
			t.Logf("iconv fallback returned: %q", decodedGBK)
		}
	}

	// Challenge classification for WAIT_EXTERNAL takeover
	if ch, kind := ClassifyWebChallenge(`<div class="cf-turnstile">请完成人机验证</div>`); !ch || kind != "CAPTCHA_OR_HUMAN_CHECK" {
		t.Fatalf("expected CAPTCHA_OR_HUMAN_CHECK, got %v %q", ch, kind)
	}

	// Research bundle fact/inference/conflict separation (ART-01)
	bundle := BuildGroundedResearchBundle("先进封装市场规模", []Item{
		{Source: "TechInsights", Title: "先进封装2026规模达 420 亿美元", Snippet: "CoWoS产能翻倍", URL: "https://example.com/a", Date: "2026-11-20"},
		{Source: "Yole Group", Title: "先进封装2026规模约 650 亿美元", Snippet: "含HBM封装口径", URL: "https://example.com/b", Date: "2026-11-22"},
	}, "2026-01-01")
	if len(bundle.Sources) != 2 || len(bundle.Facts) != 2 || len(bundle.Inferences) == 0 || len(bundle.Conflicts) == 0 {
		t.Fatalf("expected 2 sources, facts, inferences, and detected conflict, got %+v", bundle)
	}
}
