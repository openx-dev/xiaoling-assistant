package knowledge

import (
	"regexp"
	"sort"
	"strings"
	"unicode"
)

var fillerPhrases = func() []string {
	list := []string{
		"要求要从国内国外众多知名网站获取", "从国内国外众多知名网站获取", "从国内外知名网站获取", "从国内外网站获取",
		"如果是英文，要翻译成中文给我", "如果是英文要翻译成中文给我", "如果是英文翻译成中文", "翻译成中文给我", "翻译成中文",
		"请帮我", "帮我", "帮忙", "麻烦你", "麻烦", "给我", "替我", "我想知道", "我想了解", "想知道", "想了解", "告诉我", "你知道",
		"查询一下", "查询", "查一下", "查查", "查", "搜一下", "搜索一下", "搜索", "搜", "看看", "看一下", "瞧瞧", "获取最新的", "获取最新", "获取",
		"介绍一下", "介绍下", "介绍", "讲讲", "说说", "聊聊", "科普一下", "科普",
		"分析一下", "分析", "评估一下", "评估", "预测一下", "预测", "判断一下", "判断",
		"深度调研一下", "调研一下", "深度调研", "调研", "研究一下", "研究", "整理一下", "整理", "汇总一下", "汇总", "总结一下", "总结",
		"生成一份", "生成", "写一份", "做一份", "出一份", "完整", "深度", "详细", "简报", "报告",
		"国内外的", "国内外", "国内国外的", "国内国外", "全球的", "国际的",
		"一下", "所有的", "所有", "全部的", "全部", "一些", "相关的", "相关", "有关的", "有关", "关于",
		"为什么", "怎么样", "怎么办", "怎么", "如何", "是什么", "是谁", "是啥", "什么情况", "咋样", "多少钱", "有什么", "有没有", "有啥", "有哪些", "哪些", "哪个", "什么",
		"今天", "今日", "明天", "后天", "昨天", "最近", "近期", "最新的", "最新", "目前", "现在", "当前", "下周", "本周", "这周", "下个月", "本月", "未来", "近况",
		"新闻", "消息", "动态", "资讯", "进展", "情况", "股价", "股票", "行情", "走势", "涨跌概率", "涨跌", "概率", "前景", "表现", "评价", "口碑", "怎样",
		"可能性", "可能", "会不会", "能不能", "是否",
		"我周末", "周末", "我计划去", "计划去", "我打算去", "打算去", "我准备去", "准备去", "我想去", "想去", "我要去", "要去",
		"规划一下", "规划", "安排一下", "安排", "攻略", "行程",
		"盯着", "盯住", "盯盘", "监控", "持续关注", "持续追踪", "追踪", "关注", "通知我", "提醒我", "每隔", "有重要消息", "有新消息", "有消息",
	}
	sort.SliceStable(list, func(i, j int) bool { return len([]rune(list[i])) > len([]rune(list[j])) })
	return list
}()

var pronouns = map[string]bool{
	"它": true, "他": true, "她": true, "其": true, "这个": true, "那个": true, "这家": true, "该": true, "它们": true, "我": true, "你": true, "您": true,
	"并": true, "和": true, "与": true, "及": true, "让": true, "在": true, "把": true, "给": true, "跟": true, "对": true, "向": true, "从": true,
	"有": true, "要": true, "会": true, "能": true, "去": true, "来": true, "做": true, "用": true, "再": true, "还": true, "就": true, "也": true,
}

var reClauseSplit = regexp.MustCompile(`[，,。.!！?？；;、\n]+`)
var reTailParticles = regexp.MustCompile(`[的了吗呢啊吧呀嘛么哦哈啦]+$`)
var reHeadParticles = regexp.MustCompile(`^[的了在和与及跟把被对是]+`)

var conversationalPatterns = []*regexp.Regexp{
	regexp.MustCompile(`(?i)^(你好|您好|hi|hello|hey|嗨|哈喽|早上好|早安|下午好|晚上好|晚安|在吗|在不在)`),
	regexp.MustCompile(`(你是谁|你叫什么|介绍一下你自己|你是什么模型|你是哪家|你能做什么|你可以做什么|你会做什么|你有什么功能|你能帮我干嘛|怎么用你|你好吗|最近怎么样|辛苦了|谢谢你|多谢|棒极了|太棒了)`),
	regexp.MustCompile(`(写一首|写一段|写封信|讲个笑话|讲个故事|润色一下|起个名字|出几个点子)`),
}

// IsConversationalOrIdentity detects greetings, self-introduction, capability inquiries, and pure chitchat
// so the assistant responds directly via persona/LLM without scraping random web pages.
func IsConversationalOrIdentity(msg string) bool {
	s := strings.TrimSpace(msg)
	if len([]rune(s)) > 48 {
		return false
	}
	// If it simultaneously contains a concrete research/finance/weather/tracker command, let that run
	if containsAny(s, "天气", "气温", "股票", "股价", "行情", "调研", "报告", "追踪", "盯着", "闹钟", "导航") {
		return false
	}
	for _, pat := range conversationalPatterns {
		if pat.MatchString(s) {
			return true
		}
	}
	return false
}

// TrackerSpec represents structured intent parsed from a natural-language tracker goal.
type TrackerSpec struct {
	DisplayTitle  string
	CleanTopic    string
	QueryZH       string
	QueryEN       string
	SourceScope   string // all | global | cn | paper
	TranslateToZH bool
	IsBroadTech   bool
}

// ParseTrackerGoal parses natural-language tracker instructions (such as
// "获取最新的国内外的科技新闻，要求要从国内国外众多知名网站获取，如果是英文，要翻译成中文给我。")
// into clean bilingual search topics and scope flags.
func ParseTrackerGoal(raw string) TrackerSpec {
	trimmed := strings.TrimSpace(raw)
	spec := TrackerSpec{
		DisplayTitle:  trimmed,
		CleanTopic:    trimmed,
		SourceScope:   "all",
		TranslateToZH: true,
	}
	lower := strings.ToLower(trimmed)
	if containsAny(lower, "论文", "arxiv", "paper", "学术") && !containsAny(lower, "新闻", "国内外") {
		spec.SourceScope = "paper"
	} else if containsAny(lower, "国外", "外媒", "国际", "海外", "global", "english") && !containsAny(lower, "国内") {
		spec.SourceScope = "global"
	} else if containsAny(lower, "仅国内", "只看国内") {
		spec.SourceScope = "cn"
	}

	topic := CoreTopic(trimmed)
	if topic == "" || IsGenericTechTopic(topic) || containsAny(topic, "知名网站", "翻译", "要求") {
		if containsAny(lower, "科技", "ai", "互联网", "tech", "数码") || IsGenericTechTopic(topic) {
			spec.DisplayTitle = "全球与国内科技前沿"
			spec.CleanTopic = "科技前沿"
			spec.QueryZH = "人工智能 科技 芯片 大模型"
			spec.QueryEN = "Artificial Intelligence OpenAI Google Apple NVIDIA Tech"
			spec.IsBroadTech = true
			return spec
		}
		if containsAny(lower, "财经", "金融", "宏观", "美股", "股市") {
			spec.DisplayTitle = "全球与国内财经要闻"
			spec.CleanTopic = "全球财经"
			spec.QueryZH = "全球财经 美股 科技股 宏观经济"
			spec.QueryEN = "Global Markets Federal Reserve Tech Stocks Economy"
			return spec
		}
	}

	if topic != "" {
		spec.CleanTopic = topic
		if len([]rune(trimmed)) > 18 {
			spec.DisplayTitle = topic
		}
	}
	spec.QueryZH, spec.QueryEN = ExpandBilingualQuery(spec.CleanTopic)
	if IsGenericTechTopic(spec.CleanTopic) {
		spec.IsBroadTech = true
	}
	return spec
}

var bilingualConceptMap = []struct {
	zh []string
	en string
}{
	{[]string{"ai大模型", "ai 大模型", "大模型", "大语言模型", "生成式ai", "llm"}, "Large Language Model OpenAI Anthropic Gemini Grok DeepSeek"},
	{[]string{"具身智能", "人形机器人", "机器人"}, "Humanoid Robotics Embodied AI Figure Tesla Optimus Boston Dynamics"},
	{[]string{"固态电池", "动力电池", "宁德时代"}, "Solid-State Battery EV Battery CATL Toyota QuantumScape"},
	{[]string{"半导体", "芯片", "光刻机", "算力芯片", "gpu"}, "Semiconductor AI Chip NVIDIA TSMC ASML AMD"},
	{[]string{"自动驾驶", "无人驾驶", "智能驾驶", "智驾"}, "Autonomous Driving Self-Driving Waymo Tesla FSD Robotaxi"},
	{[]string{"量子计算", "量子芯片"}, "Quantum Computing Qubit Google Willow IBM Quantum"},
	{[]string{"脑机接口"}, "Brain-Computer Interface Neuralink BCI"},
	{[]string{"商业航天", "火箭", "星链", "低轨卫星"}, "SpaceX Starship Commercial Space Satellite"},
	{[]string{"可控核聚变", "核聚变"}, "Nuclear Fusion Clean Energy Tokamak Helion"},
	{[]string{"智能体", "ai agent", "agent"}, "AI Agents Autonomous Agent MCP OpenAI Anthropic"},
	{[]string{"开源", "github"}, "Open Source AI GitHub Trending LLM"},
	{[]string{"苹果", "iphone"}, "Apple iPhone Apple Intelligence AAPL"},
	{[]string{"英伟达", "黄仁勋"}, "NVIDIA Jensen Huang Blackwell GPU NVDA"},
	{[]string{"特斯拉", "马斯克"}, "Tesla Elon Musk xAI Grok TSLA"},
	{[]string{"微软"}, "Microsoft Azure Copilot OpenAI MSFT"},
	{[]string{"谷歌"}, "Google DeepMind Gemini Android GOOGL"},
	{[]string{"环旭电子", "环旭"}, "Universal Scientific Industrial USI 601231 SiP Electronics"},
	{[]string{"腾讯", "腾讯控股"}, "Tencent Holdings WeChat Hunyuan AI 0700.HK"},
	{[]string{"阿里巴巴", "阿里", "通义千问"}, "Alibaba Cloud Qwen AI BABA"},
	{[]string{"字节跳动", "豆包", "tiktok"}, "ByteDance TikTok Doubao AI"},
	{[]string{"阶跃星辰", "stepfun"}, "StepFun Step-5 Multimodal LLM AI"},
	{[]string{"美股", "纳斯达克"}, "US Stock Market Nasdaq S&P 500 Wall Street"},
	{[]string{"美联储", "降息", "加息"}, "Federal Reserve Interest Rate Inflation Powell"},
	{[]string{"黄金", "金价"}, "Gold Price XAU Central Bank Commodities"},
	{[]string{"比特币", "加密货币"}, "Bitcoin Crypto ETF BTC"},
	{[]string{"生物医药", "创新药", "基因编辑"}, "Biotech CRISPR Drug Discovery AI Healthcare"},
	{[]string{"低空经济", "飞行汽车", "evtol"}, "eVTOL Flying Car Urban Air Mobility Drone"},
	{[]string{"ar眼镜", "智能眼镜", "xr", "vision pro"}, "Smart Glasses AR Glasses Meta Orion Apple Vision Pro"},
}

// ExpandBilingualQuery maps a Chinese, English, or mixed topic into paired (zhQuery, enQuery)
// so both domestic and global international channels return rich, on-target results.
func ExpandBilingualQuery(topic string) (string, string) {
	clean := strings.TrimSpace(topic)
	if clean == "" {
		return "人工智能 科技前沿", "Artificial Intelligence Technology Innovation"
	}
	low := strings.ToLower(clean)

	var matchedEN []string
	for _, entry := range bilingualConceptMap {
		for _, k := range entry.zh {
			if strings.Contains(low, k) {
				matchedEN = append(matchedEN, entry.en)
				break
			}
		}
	}
	if len(matchedEN) > 0 {
		return clean, strings.Join(matchedEN, " ")
	}

	// Extract any existing ASCII words in the topic
	var asciiWords []string
	var cur strings.Builder
	for _, r := range clean {
		if (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || r == '-' || r == '.' {
			cur.WriteRune(r)
		} else if cur.Len() > 0 {
			asciiWords = append(asciiWords, cur.String())
			cur.Reset()
		}
	}
	if cur.Len() > 0 {
		asciiWords = append(asciiWords, cur.String())
	}
	if len(asciiWords) > 0 {
		return clean, strings.Join(asciiWords, " ")
	}
	// Fallback: Google News Global RSS also indexes major Chinese proper nouns & global wire stories
	return clean, clean
}

// CoreTopic returns the main entity/topic of a request, e.g.
// "查询环旭电子的所有新闻，评估下周它的涨跌概率" -> "环旭电子".
func CoreTopic(msg string) string {
	if IsConversationalOrIdentity(msg) {
		return ""
	}
	clauses := reClauseSplit.Split(msg, -1)
	for _, cl := range clauses {
		t := stripFillers(cl)
		if t != "" && !pronouns[t] {
			return t
		}
	}
	return ""
}

func stripFillers(s string) string {
	t := strings.TrimSpace(s)
	for _, f := range fillerPhrases {
		t = strings.ReplaceAll(t, f, " ")
	}
	parts := strings.FieldsFunc(t, func(r rune) bool { return unicode.IsSpace(r) || r == '的' })
	var kept []string
	for _, p := range parts {
		p = reTailParticles.ReplaceAllString(p, "")
		p = reHeadParticles.ReplaceAllString(p, "")
		p = strings.TrimSpace(p)
		if p == "" || pronouns[p] {
			continue
		}
		kept = append(kept, p)
	}
	if len(kept) == 0 {
		return ""
	}
	if len(kept) > 3 {
		kept = kept[:3]
	}
	return strings.Join(kept, " ")
}

func SubTerms(topic string) []string {
	raw := strings.FieldsFunc(topic, func(r rune) bool {
		return unicode.IsSpace(r) || r == '与' || r == '和' || r == '及' || r == '、' || r == '/' || r == '+'
	})
	var out []string
	for _, r := range raw {
		r = strings.TrimSpace(r)
		if len([]rune(r)) >= 2 {
			out = append(out, r)
		}
	}
	return out
}

func IsRelevant(text, topic string) bool {
	return relevance(text, topic, 0.72)
}

func IsRelevantLoose(text, topic string) bool {
	return relevance(text, topic, 0.48)
}

func IsRelevantBilingual(text, topicZH, queryEN string) bool {
	if topicZH != "" && IsRelevantLoose(text, topicZH) {
		return true
	}
	if queryEN != "" {
		hay := strings.ToLower(text)
		for _, w := range strings.Fields(strings.ToLower(queryEN)) {
			if len(w) >= 3 && w != "the" && w != "and" && w != "for" && strings.Contains(hay, w) {
				return true
			}
		}
	}
	return false
}

func SharesBigram(a, b string) bool {
	ra := []rune(strings.ToLower(a))
	lb := strings.ToLower(b)
	for i := 0; i+1 < len(ra); i++ {
		bg := string(ra[i : i+2])
		if strings.TrimSpace(bg) == "" || strings.ContainsAny(bg, "，。！？,.!? 的了是我你") {
			continue
		}
		if strings.Contains(lb, bg) {
			return true
		}
	}
	return false
}

func relevance(text, topic string, threshold float64) bool {
	topic = strings.TrimSpace(strings.ToLower(topic))
	if topic == "" {
		return true
	}
	hay := strings.ToLower(text)
	if strings.Contains(hay, topic) {
		return true
	}
	terms := SubTerms(topic)
	if len(terms) == 0 {
		return false
	}
	for _, term := range terms {
		term = strings.ToLower(term)
		if strings.Contains(hay, term) {
			return true
		}
		rs := []rune(term)
		if len(rs) >= 4 || (threshold < 0.72 && len(rs) >= 3) {
			hit, total := 0, 0
			for i := 0; i+1 < len(rs); i++ {
				total++
				if strings.Contains(hay, string(rs[i:i+2])) {
					hit++
				}
			}
			if total > 0 && float64(hit)/float64(total) >= threshold {
				return true
			}
		}
	}
	return false
}

func containsAny(s string, words ...string) bool {
	for _, w := range words {
		if strings.Contains(s, w) {
			return true
		}
	}
	return false
}

// HasFinanceIntent reports genuine stock/market intent without false-firing on generic tech/news words.
func HasFinanceIntent(msg string) bool {
	return containsAny(msg, "股票", "股价", "涨跌", "行情", "市值", "财报", "业绩", "分红", "回购", "走势", "K线", "k线", "估值", "买入", "卖出", "持仓", "市盈率", "市净率", "涨停", "跌停", "利好", "利空", "基本面", "代码")
}

func HasNonFinanceIntent(msg string) bool {
	return containsAny(msg, "怎么吃", "怎么做", "食谱", "天气", "气温", "下雨", "电影", "歌", "小说", "游戏攻略", "旅游", "景点", "路线", "附近", "国内外的科技", "科技新闻")
}

func IsMostlyEnglish(s string) bool {
	asciiLetters, hanRunes := 0, 0
	for _, r := range s {
		if (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') {
			asciiLetters++
		} else if unicode.Is(unicode.Han, r) {
			hanRunes++
		}
	}
	return asciiLetters >= 8 && hanRunes <= 2
}
