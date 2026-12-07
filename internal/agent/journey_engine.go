package agent

import (
	"context"
	"encoding/json"
	"fmt"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"

	"musegrok-local-linux/internal/intel"
	"musegrok-local-linux/internal/knowledge"
	"musegrok-local-linux/internal/store"
)

type CreateJourneyInput struct {
	Prompt      string  `json:"prompt"`
	Destination string  `json:"destination"`
	Kind        string  `json:"kind"` // travel | business_trip | goal_habit | event_plan
	TotalDays   int     `json:"total_days"`
	StartDate   string  `json:"start_date"` // YYYY-MM-DD
	Companions  string  `json:"companions"`
	Preferences string  `json:"preferences"`
	BudgetLimit float64 `json:"budget_limit"`
	ThreadID    string  `json:"thread_id"`
}

var (
	reDaysNum  = regexp.MustCompile(`(\d{1,2})\s*(?:天|日)(?:\s*\d*\s*晚)?`)
	reDaysCN   = regexp.MustCompile(`([一二两三四五六七八九十]{1,2})\s*(?:天|日)(?:\s*[一二两三四五六七八九十\d]*\s*晚)?`)
	reDestGo   = regexp.MustCompile(`(?:去|到|飞|前往|赴)([\p{Han}A-Za-z]{2,12}?)(?:旅游|旅行|度假|游玩|玩|出差|逛逛|散心|呆|待|住|考察|看海|滑雪|赏樱|赏枫|\d|[一二两三四五六七八九十])`)
	reDestTrv  = regexp.MustCompile(`([\p{Han}A-Za-z]{2,10}?)(?:\d{1,2}|[一二两三四五六七八九十])(?:天|日)(?:游|旅游|旅行|行程|攻略|出差)`)
	reMonthDay = regexp.MustCompile(`(\d{1,2})\s*月\s*(\d{1,2})\s*[日号]`)
	reISODate  = regexp.MustCompile(`(20\d{2}-\d{1,2}-\d{1,2})`)
)

func parseChineseDays(s string) int {
	if m := reDaysNum.FindStringSubmatch(s); len(m) == 2 {
		if n, err := strconv.Atoi(m[1]); err == nil && n >= 1 && n <= 30 {
			return n
		}
	}
	if m := reDaysCN.FindStringSubmatch(s); len(m) == 2 {
		cnMap := map[string]int{
			"一": 1, "二": 2, "两": 2, "三": 3, "四": 4, "五": 5,
			"六": 6, "七": 7, "八": 8, "九": 9, "十": 10,
			"十一": 11, "十二": 12, "十四": 14, "十五": 15, "二十": 20,
		}
		if v, ok := cnMap[m[1]]; ok {
			return v
		}
	}
	return 0
}

func cleanDestinationToken(raw string) string {
	d := strings.TrimSpace(raw)
	for _, p := range []string{"我要", "我想", "我们", "准备", "打算", "计划", "明天", "后天", "下周", "周末", "下个月", "今年", "最近", "打算去", "准备去", "想去", "要去"} {
		d = strings.TrimPrefix(d, p)
	}
	for _, suf := range []string{"旅游", "旅行", "玩", "出差", "度假", "逛", "看看", "几天"} {
		d = strings.TrimSuffix(d, suf)
	}
	return strings.TrimSpace(d)
}

func parseStartDateFromText(s string, now time.Time, isTravel bool) string {
	if m := reISODate.FindStringSubmatch(s); len(m) == 2 {
		if t, err := time.Parse("2006-1-2", m[1]); err == nil {
			return t.Format("2006-01-02")
		}
	}
	if m := reMonthDay.FindStringSubmatch(s); len(m) == 3 {
		mon, _ := strconv.Atoi(m[1])
		day, _ := strconv.Atoi(m[2])
		if mon >= 1 && mon <= 12 && day >= 1 && day <= 31 {
			yr := now.Year()
			cand := time.Date(yr, time.Month(mon), day, 0, 0, 0, 0, now.Location())
			if cand.Before(now.AddDate(0, 0, -1)) {
				cand = cand.AddDate(1, 0, 0)
			}
			return cand.Format("2006-01-02")
		}
	}
	switch {
	case strings.Contains(s, "大后天"):
		return now.AddDate(0, 0, 3).Format("2006-01-02")
	case strings.Contains(s, "后天"):
		return now.AddDate(0, 0, 2).Format("2006-01-02")
	case strings.Contains(s, "明天") || strings.Contains(s, "明日"):
		return now.AddDate(0, 0, 1).Format("2006-01-02")
	case strings.Contains(s, "今天") || strings.Contains(s, "今日"):
		return now.Format("2006-01-02")
	case strings.Contains(s, "周末"):
		wd := int(now.Weekday())
		if wd == 0 {
			wd = 7
		}
		delta := 6 - wd
		if delta <= 0 {
			delta += 7
		}
		return now.AddDate(0, 0, delta).Format("2006-01-02")
	case strings.Contains(s, "下周"):
		wd := int(now.Weekday())
		if wd == 0 {
			wd = 7
		}
		daysToNextMon := 8 - wd
		offset := 0
		switch {
		case strings.Contains(s, "下周二"):
			offset = 1
		case strings.Contains(s, "下周三"):
			offset = 2
		case strings.Contains(s, "下周四"):
			offset = 3
		case strings.Contains(s, "下周五"):
			offset = 4
		case strings.Contains(s, "下周六"):
			offset = 5
		case strings.Contains(s, "下周日") || strings.Contains(s, "下周天"):
			offset = 6
		}
		return now.AddDate(0, 0, daysToNextMon+offset).Format("2006-01-02")
	}
	if isTravel {
		return now.AddDate(0, 0, 1).Format("2006-01-02")
	}
	return now.Format("2006-01-02")
}

// detectJourneyRequest checks if a natural-language chat message asks to plan & follow up on a multi-day trip or personal goal.
func detectJourneyRequest(msg string) (CreateJourneyInput, bool) {
	trimmed := strings.TrimSpace(msg)
	if len([]rune(trimmed)) < 4 {
		return CreateJourneyInput{}, false
	}
	// Avoid false-positives on pure day-replan messages when modifying an existing plan
	if containsAny(trimmed, "改一下今天", "调整今天", "把今天行程", "今天下雨不想", "换成室内") && !containsAny(trimmed, "新建", "制定") {
		return CreateJourneyInput{}, false
	}

	days := parseChineseDays(trimmed)
	hasTravelVerb := containsAny(trimmed, "旅游", "旅行", "去玩", "度假", "自由行", "自驾游", "行程", "出差")
	hasFollowUp := containsAny(trimmed, "每天跟进", "每日跟进", "全程跟进", "随行", "每天提醒", "每天安排", "每天给我", "跟进计划", "打卡计划")
	hasGoalPlan := containsAny(trimmed, "减脂", "备考", "冲刺", "健身计划", "学习计划", "康复计划", "习惯打卡") && (days >= 2 || hasFollowUp)

	if !hasTravelVerb && !hasGoalPlan && !(days >= 2 && containsAny(trimmed, "去", "玩", "计划", "规划", "安排")) {
		return CreateJourneyInput{}, false
	}
	// Single quick spot question like "故宫旅游门票多少钱" shouldn't create a multi-day plan unless days/itinerary/followup mentioned
	if containsAny(trimmed, "多少钱", "怎么买票", "几点开门") && days == 0 && !hasFollowUp && !containsAny(trimmed, "规划", "安排", "行程", "攻略", "几天") {
		return CreateJourneyInput{}, false
	}

	dest := ""
	if m := reDestGo.FindStringSubmatch(trimmed); len(m) == 2 {
		dest = cleanDestinationToken(m[1])
	}
	if dest == "" {
		if m := reDestTrv.FindStringSubmatch(trimmed); len(m) == 2 {
			dest = cleanDestinationToken(m[1])
		}
	}
	if dest == "" {
		if wc := knowledge.WeatherCity(trimmed); wc != "" {
			dest = wc
		}
	}
	if dest == "哪" || dest == "哪里" || dest == "哪儿" {
		dest = ""
	}

	kind := "travel"
	if strings.Contains(trimmed, "出差") || strings.Contains(trimmed, "商务") || strings.Contains(trimmed, "拜访客户") {
		kind = "business_trip"
	} else if hasGoalPlan && dest == "" {
		kind = "goal_habit"
	}
	if kind != "goal_habit" && dest == "" {
		return CreateJourneyInput{}, false
	}

	if days <= 0 {
		if strings.Contains(trimmed, "周末") {
			days = 2
		} else if kind == "goal_habit" {
			days = 7
		} else {
			days = 3
		}
	}

	companions := "个人自在出行"
	switch {
	case containsAny(trimmed, "父母", "爸妈", "老人", "长辈"):
		companions = "携父母长辈同行（慢节奏少爬坡）"
	case containsAny(trimmed, "孩子", "宝宝", "小朋友", "带娃", "亲子", "全家"):
		companions = "亲子家庭出行（寓教于乐·轻松不赶路）"
	case containsAny(trimmed, "老婆", "老公", "女友", "男友", "情侣", "对象", "蜜月"):
		companions = "双人品质慢游（重氛围与出片体验）"
	case containsAny(trimmed, "朋友", "闺蜜", "哥们", "同学"):
		companions = "好友结伴出行"
	case kind == "business_trip":
		companions = "高效商务差旅"
	}

	startDate := parseStartDateFromText(trimmed, time.Now(), kind != "goal_habit")
	return CreateJourneyInput{
		Prompt:      trimmed,
		Destination: dest,
		Kind:        kind,
		TotalDays:   days,
		StartDate:   startDate,
		Companions:  companions,
		Preferences: trimmed,
	}, true
}

// detectActiveJourneyReplan checks if the user is asking in chat to modify today's or a specific day's plan on an active JourneyPlan.
func detectActiveJourneyReplan(msg string, active *store.JourneyPlan) (int, bool) {
	if active == nil {
		return 0, false
	}
	trimmed := strings.TrimSpace(msg)
	if !containsAny(trimmed, "改一下", "调整一下", "换一下", "重排", "不想去", "下雨", "太累", "走不动", "改成室内", "换个地方", "临时改") {
		return 0, false
	}
	if !containsAny(trimmed, "今天", "明日", "明天", "下午", "晚上", "行程", "路线", "安排", "第", "Day", "day") {
		return 0, false
	}
	dayIdx := active.CurrentDay
	if dayIdx <= 0 {
		dayIdx = 1
	}
	reSpecDay := regexp.MustCompile(`(?:第\s*(\d{1,2})\s*天|[Dd]ay\s*(\d{1,2}))`)
	if m := reSpecDay.FindStringSubmatch(trimmed); len(m) == 3 {
		s := m[1]
		if s == "" {
			s = m[2]
		}
		if n, err := strconv.Atoi(s); err == nil && n >= 1 && n <= active.TotalDays {
			dayIdx = n
		}
	} else if strings.Contains(trimmed, "明天") && active.CurrentDay >= 1 && active.CurrentDay < active.TotalDays {
		dayIdx = active.CurrentDay + 1
	}
	return dayIdx, true
}

func stageRoleForDay(kind string, dayIdx, totalDays int) string {
	if kind == "goal_habit" {
		switch {
		case dayIdx == 1:
			return "启动建模与基线适应日"
		case dayIdx == totalDays:
			return "阶段收官复盘与巩固日"
		default:
			return fmt.Sprintf("核心推进第 %d 阶段", dayIdx)
		}
	}
	if totalDays == 1 {
		return "全天精华畅游与返程统筹"
	}
	switch {
	case dayIdx == 1:
		return "抵达接驳 · 入住安顿与初探风味"
	case dayIdx == totalDays:
		return "退房核查 · 伴手礼采购与从容返程"
	default:
		return fmt.Sprintf("深度畅游 · 错峰动线与地道体验 (Day %d)", dayIdx)
	}
}

func buildDayServiceActions(planTitle, dest string, day store.JourneyDayPlan, totalDays int) []store.DayServiceAction {
	var acts []store.DayServiceAction
	poi := strings.TrimSpace(day.HighlightPOI)
	if poi == "" && dest != "" {
		poi = dest + " " + day.FocusArea
	}
	if poi != "" && dest != "" && !strings.Contains(poi, dest) {
		poi = dest + poi
	}

	if poi != "" {
		acts = append(acts, store.DayServiceAction{
			ID:       shortID("svc"),
			Kind:     "open_map",
			Label:    "🗺️ 导航去 " + truncateRunes(poi, 9),
			Payload:  poi,
			Location: poi,
		})
	}

	calTitle := fmt.Sprintf("【Day %d】%s · %s", day.DayIndex, destOrTitle(dest, planTitle), day.Title)
	calDesc := fmt.Sprintf("上午：%s\n下午：%s\n晚间：%s", day.Morning, day.Afternoon, day.Evening)
	acts = append(acts, store.DayServiceAction{
		ID:          shortID("svc"),
		Kind:        "add_calendar",
		Label:       fmt.Sprintf("📅 写入 Day %d 系统日历", day.DayIndex),
		Payload:     calTitle + "||" + calDesc,
		Location:    poi,
		StartAtISO:  day.Date + "T09:00:00",
		DurationMin: 480,
	})

	alarmHr := 7
	alarmMin := 30
	alarmLbl := "⏰ 设 07:30 出发闹钟"
	if day.DayIndex == totalDays && dest != "" {
		alarmHr = 8
		alarmMin = 0
		alarmLbl = "⏰ 设 08:00 退房返程提醒"
	}
	acts = append(acts, store.DayServiceAction{
		ID:      shortID("svc"),
		Kind:    "set_alarm",
		Label:   alarmLbl,
		Payload: fmt.Sprintf("小灵随行提醒：Day %d %s", day.DayIndex, day.Title),
		Hour:    alarmHr,
		Minute:  alarmMin,
	})

	if dest != "" {
		var amooPrompt string
		switch {
		case day.DayIndex == 1:
			amooPrompt = fmt.Sprintf("帮我查看从机场/高铁站去%s市区酒店的打车路线与预计时间，并搜索附近评分高的地道晚餐", dest)
		case day.DayIndex == totalDays:
			amooPrompt = fmt.Sprintf("帮我规划%s返程去车站/机场的送站打车路线，并查一下附近方便顺路买伴手礼的店铺", dest)
		default:
			amooPrompt = fmt.Sprintf("帮我查询今天去%s「%s」的实时路况与门票预约须知，并推荐周边不排队的本地口碑餐厅", dest, truncateRunes(day.HighlightPOI, 12))
		}
		acts = append(acts, store.DayServiceAction{
			ID:      shortID("svc"),
			Kind:    "amoo_sheet",
			Label:   "🤖 本机跨应用代办",
			Payload: amooPrompt,
		})
	}

	return acts
}

func destOrTitle(dest, title string) string {
	if strings.TrimSpace(dest) != "" {
		return dest
	}
	return truncateRunes(title, 10)
}

// CreateAndBootstrapJourney builds a rich multi-day proactive companion plan via built-in DeepSeek + live weather & local intel.
func (o *Orchestrator) CreateAndBootstrapJourney(
	ctx context.Context,
	inReq CreateJourneyInput,
	notify ProgressCallback,
) (*store.JourneyPlan, *knowledge.Weather, []store.TrackedFeedItem, error) {
	now := time.Now()
	if inReq.TotalDays <= 0 {
		inReq.TotalDays = 3
	}
	if inReq.TotalDays > 21 {
		inReq.TotalDays = 21
	}
	if inReq.Kind == "" {
		if inReq.Destination != "" {
			inReq.Kind = "travel"
		} else {
			inReq.Kind = "goal_habit"
		}
	}
	if inReq.StartDate == "" {
		inReq.StartDate = parseStartDateFromText(inReq.Prompt, now, inReq.Kind != "goal_habit")
	}
	startT, err := time.ParseInLocation("2006-01-02", inReq.StartDate, now.Location())
	if err != nil {
		startT = now.AddDate(0, 0, 1)
		inReq.StartDate = startT.Format("2006-01-02")
	}

	// Gather live destination weather + local highlights + user Dossiers in parallel!
	var (
		wx       *knowledge.Weather
		rawItems []knowledge.Item
		wg       sync.WaitGroup
	)
	if inReq.Destination != "" {
		if notify != nil {
			notify("stage", fmt.Sprintf("正在并发获取「%s」实时气象预报、在地交通避坑情报与个人偏好档案…", inReq.Destination))
		}
		wg.Add(2)
		go func() {
			defer wg.Done()
			wctx, cancel := context.WithTimeout(ctx, 8*time.Second)
			defer cancel()
			wx, _ = o.kb.GetWeather(wctx, inReq.Destination)
		}()
		go func() {
			defer wg.Done()
			sctx, cancel := context.WithTimeout(ctx, 9*time.Second)
			defer cancel()
			q := inReq.Destination + " 旅游攻略 必去景点 地道美食 避坑"
			if inReq.Kind == "business_trip" {
				q = inReq.Destination + " 商务出行 交通 酒店 美食推荐"
			}
			rawItems, _ = o.kb.GlobalUnifiedSearch(sctx, q, "all", 1, 10)
		}()
		wg.Wait()
	}

	feedItems := toTrackedItems(rawItems)
	prefs := o.relevantPreferences(inReq.Prompt+" "+inReq.Destination, parsedIntent{kind: "travel", needsAmoo: true})
	var dossierLines []string
	for _, p := range prefs {
		dossierLines = append(dossierLines, p.Content)
	}
	mergedPrefs := strings.TrimSpace(inReq.Preferences)
	if len(dossierLines) > 0 {
		mergedPrefs = strings.TrimSpace(mergedPrefs + "；机主长期档案：" + strings.Join(dossierLines, "；"))
	}

	var wxSummary string
	if wx != nil {
		var dayStrs []string
		for i, d := range wx.Days {
			if i >= 4 {
				break
			}
			dayStrs = append(dayStrs, fmt.Sprintf("%s %s %.0f~%.0f°C(降水%.0f%%)", d.Date[5:], d.Desc, d.TempMin, d.TempMax, d.RainProb))
		}
		wxSummary = fmt.Sprintf("当前 %.0f°C %s；未来预报：%s", wx.NowTemp, wx.NowDesc, strings.Join(dayStrs, " / "))
	}

	var localIntelBuf strings.Builder
	for i, it := range feedItems {
		if i >= 6 {
			break
		}
		localIntelBuf.WriteString(fmt.Sprintf("- %s：%s\n", it.Title, truncateRunes(it.Summary, 70)))
	}

	type llmDaySpec struct {
		DayIndex     int      `json:"day_index"`
		Title        string   `json:"title"`
		FocusArea    string   `json:"focus_area"`
		HighlightPOI string   `json:"highlight_poi"`
		Morning      string   `json:"morning"`
		Afternoon    string   `json:"afternoon"`
		Evening      string   `json:"evening"`
		DiningPicks  []string `json:"dining_picks"`
		LocalTips    []string `json:"local_tips"`
		PlanB        string   `json:"plan_b"`
	}
	type llmJourneySchema struct {
		Title           string `json:"title"`
		OverviewSummary string `json:"overview_summary"`
		PrepChecklist   []struct {
			Text     string `json:"text"`
			Category string `json:"category"`
		} `json:"prep_checklist"`
		Days []llmDaySpec `json:"days"`
	}

	var parsedLLM llmJourneySchema
	llmCfg := o.store.GetLLMConfig()
	if canInvokeLLM(llmCfg) {
		if notify != nil {
			notify("stage", fmt.Sprintf("正在由手机内置 DeepSeek 为您定制 %d 天分阶段随行计划与每日服务清单…", inReq.TotalDays))
		}
		sysPrompt := `你是「小灵助理 · Muse 首席随行管家」。请根据用户的出行/目标需求、实时天气与个人偏好档案，定制一份高可执行性、顺路不折腾、每天提供差异化管家服务的多日随行计划。
严格只输出合法 JSON 对象（绝不要输出 Markdown 代码块标记或多余文字），JSON 结构如下：
{
  "title": "简明计划标题（如：京都 4 日人文慢游随行计划）",
  "overview_summary": "120字以内的核心行程亮点、天气穿衣总提醒与节奏说明",
  "prep_checklist": [
    {"text": "具体行前准备项（结合天气与同行人，共6~8项）", "category": "证件票务|衣物天气|数码常备|专属偏好"}
  ],
  "days": [
    {
      "day_index": 1,
      "title": "当日主题（如：抵达接驳 · 老城漫步与首顿地道风味）",
      "focus_area": "当日核心片区（顺路不走回头路）",
      "highlight_poi": "当日最具代表性的1个具体地标名称（用于地图一键导航）",
      "morning": "上午具体安排与交通衔接（60字内）",
      "afternoon": "下午具体安排与错峰体验（70字内）",
      "evening": "晚间休闲/夜景与休息安排（50字内）",
      "dining_picks": ["早/午/晚餐地道店型或菜品推荐（严格避开机主忌口，2~3条）"],
      "local_tips": ["门票预约/防坑提醒/最佳拍照点或交通贴士（2条）"],
      "plan_b": "若遇降雨或体力疲惫时的轻松室内替代方案（45字内）"
    }
  ]
}
注意：days 数组必须严格包含从 1 到 total_days 的每一天：Day 1 侧重抵达交通接驳与轻松安顿，中间天数侧重核心深度体验与错峰预约，最后一天侧重退房检查、伴手礼顺路选购与返程去机场/车站预留时间！`

		userPrompt := fmt.Sprintf(
			"用户需求：%s\n目的地/主题：%s\n计划类型：%s\n总天数：%d 天（出发/开始日期：%s）\n同行情况：%s\n个人偏好与长期档案：%s\n实时气象数据：%s\n当地参考资讯：\n%s",
			inReq.Prompt, destOrTitle(inReq.Destination, inReq.Prompt), inReq.Kind, inReq.TotalDays, inReq.StartDate,
			inReq.Companions, mergedPrefs, wxSummary, localIntelBuf.String(),
		)
		jctx, cancel := context.WithTimeout(ctx, 48*time.Second)
		ans, lErr := o.intel.CallLLMQuick(jctx, llmCfg, intel.FastModelOf(llmCfg), sysPrompt, userPrompt, 4096)
		cancel()
		if lErr == nil && ans != "" {
			clean := extractJSONObject(ans)
			_ = json.Unmarshal([]byte(clean), &parsedLLM)
		}
	}

	plan := store.JourneyPlan{
		ID:                  "jrn_" + shortID("p")[2:],
		Title:               strings.TrimSpace(parsedLLM.Title),
		Kind:                inReq.Kind,
		Destination:         inReq.Destination,
		StartDate:           inReq.StartDate,
		TotalDays:           inReq.TotalDays,
		CurrentDay:          computeInitialCurrentDay(startT, now, inReq.TotalDays),
		Companions:          inReq.Companions,
		Preferences:         mergedPrefs,
		BudgetLimit:         inReq.BudgetLimit,
		Currency:            "CNY",
		Status:              "active",
		MorningFollowUpHour: 8,
		EveningFollowUpHour: 20,
		ThreadID:            inReq.ThreadID,
		OverviewSummary:     strings.TrimSpace(parsedLLM.OverviewSummary),
		CreatedAt:           now,
		UpdatedAt:           now,
	}

	if plan.Title == "" {
		if inReq.Destination != "" {
			suffix := "随行计划"
			if inReq.Kind == "business_trip" {
				suffix = "差旅随行管家"
			}
			plan.Title = fmt.Sprintf("%s %d 日%s", inReq.Destination, inReq.TotalDays, suffix)
		} else {
			plan.Title = fmt.Sprintf("%d 日目标随行跟进计划", inReq.TotalDays)
		}
	}
	if plan.OverviewSummary == "" {
		if wxSummary != "" {
			plan.OverviewSummary = fmt.Sprintf("已结合「%s」实时天气（%s）与您的偏好定制 %d 天分阶段随行方案，每天早上 08:00 与晚间 20:00 自动为您推送当日专属路线、餐饮推荐与出行服务。", inReq.Destination, wxSummary, inReq.TotalDays)
		} else {
			plan.OverviewSummary = fmt.Sprintf("已为您生成 %d 天分阶段随行跟进方案，每天自动为您推送当日任务重点、避坑贴士与一键手机协同服务。", inReq.TotalDays)
		}
	}

	// Populate PrepChecklist
	if len(parsedLLM.PrepChecklist) > 0 {
		for _, item := range parsedLLM.PrepChecklist {
			if strings.TrimSpace(item.Text) == "" {
				continue
			}
			cat := strings.TrimSpace(item.Category)
			if cat == "" {
				cat = "行前必带"
			}
			plan.PrepChecklist = append(plan.PrepChecklist, store.ChecklistItem{
				ID:       shortID("chk"),
				Text:     strings.TrimSpace(item.Text),
				Category: cat,
				Done:     false,
			})
		}
	}
	if len(plan.PrepChecklist) == 0 {
		plan.PrepChecklist = defaultPrepChecklist(inReq.Destination, inReq.Kind, wx, inReq.Companions)
	}

	// Populate Days 1..TotalDays
	dayMap := map[int]llmDaySpec{}
	for _, d := range parsedLLM.Days {
		if d.DayIndex >= 1 && d.DayIndex <= inReq.TotalDays {
			dayMap[d.DayIndex] = d
		}
	}
	for dIdx := 1; dIdx <= inReq.TotalDays; dIdx++ {
		dateStr := startT.AddDate(0, 0, dIdx-1).Format("2006-01-02")
		role := stageRoleForDay(inReq.Kind, dIdx, inReq.TotalDays)
		var dp store.JourneyDayPlan
		if spec, ok := dayMap[dIdx]; ok && strings.TrimSpace(spec.Morning) != "" {
			dp = store.JourneyDayPlan{
				DayIndex:     dIdx,
				Date:         dateStr,
				StageRole:    role,
				Title:        nonEmptyStr(spec.Title, role),
				FocusArea:    spec.FocusArea,
				HighlightPOI: nonEmptyStr(spec.HighlightPOI, inReq.Destination),
				Morning:      spec.Morning,
				Afternoon:    spec.Afternoon,
				Evening:      spec.Evening,
				DiningPicks:  spec.DiningPicks,
				LocalTips:    spec.LocalTips,
				PlanB:        spec.PlanB,
			}
		} else {
			dp = fallbackDayPlan(inReq.Destination, inReq.Kind, dIdx, inReq.TotalDays, dateStr, role)
		}
		if wx != nil && dIdx-1 < len(wx.Days) {
			wd := wx.Days[dIdx-1]
			dp.WeatherSummary = fmt.Sprintf("%s · %.0f~%.0f°C · 降水概率 %.0f%%", wd.Desc, wd.TempMin, wd.TempMax, wd.RainProb)
		}
		dp.Services = buildDayServiceActions(plan.Title, plan.Destination, dp, inReq.TotalDays)
		plan.Days = append(plan.Days, dp)
	}

	// Archive full structured itinerary handbook to Workstation artifacts!
	handbookMD := FormatJourneyHandbookMarkdown(plan, wx)
	if fi, wErr := o.workstation.WriteFile(fmt.Sprintf("artifacts/journey_%s.md", now.Format("0102_150405")), handbookMD, false); wErr == nil {
		plan.DeliverablePath = fi.Path
	}

	saved, err := o.store.UpsertJourney(plan)
	if err != nil {
		return nil, wx, feedItems, err
	}
	return &saved, wx, feedItems, nil
}

func computeInitialCurrentDay(startT, now time.Time, totalDays int) int {
	todayStart := time.Date(now.Year(), now.Month(), now.Day(), 0, 0, 0, 0, now.Location())
	planStart := time.Date(startT.Year(), startT.Month(), startT.Day(), 0, 0, 0, 0, now.Location())
	diffDays := int(todayStart.Sub(planStart).Hours() / 24)
	if diffDays < 0 {
		return 0 // Pre-departure stage (Day 0)
	}
	if diffDays+1 > totalDays {
		return totalDays
	}
	return diffDays + 1
}

func defaultPrepChecklist(dest, kind string, wx *knowledge.Weather, companions string) []store.ChecklistItem {
	if kind == "goal_habit" {
		return []store.ChecklistItem{
			{ID: shortID("chk"), Text: "设定每日固定执行时段与手机提醒闹钟", Category: "节奏准备"},
			{ID: shortID("chk"), Text: "记录第 1 天初始状态基线，便于每日对比跟进", Category: "数据基线"},
			{ID: shortID("chk"), Text: "清理干扰项并准备好所需装备/食材清单", Category: "环境准备"},
		}
	}
	items := []store.ChecklistItem{
		{ID: shortID("chk"), Text: "身份证 / 护照签注及往返车票航班订单核对", Category: "证件票务"},
		{ID: shortID("chk"), Text: "手机充电宝、快充线及离线地图包/交通乘车码准备", Category: "数码常备"},
		{ID: shortID("chk"), Text: fmt.Sprintf("提前预约「%s」热门景区/博物馆门票，免现场排队", dest), Category: "证件票务"},
		{ID: shortID("chk"), Text: "肠胃药、创可贴及随身晴雨两用伞", Category: "衣物天气"},
	}
	if wx != nil && len(wx.Days) > 0 {
		if wx.Days[0].RainProb >= 30 {
			items = append(items, store.ChecklistItem{ID: shortID("chk"), Text: fmt.Sprintf("%s近期有降水概率(%.0f%%)，必带防水鞋套与折叠伞", dest, wx.Days[0].RainProb), Category: "衣物天气"})
		} else if wx.Days[0].TempMax-wx.Days[0].TempMin >= 9 {
			items = append(items, store.ChecklistItem{ID: shortID("chk"), Text: fmt.Sprintf("%s早晚温差较大(%.0f~%.0f°C)，建议叠穿防风外套", dest, wx.Days[0].TempMin, wx.Days[0].TempMax), Category: "衣物天气"})
		}
	}
	if strings.Contains(companions, "父母") || strings.Contains(companions, "长辈") || strings.Contains(companions, "亲子") {
		items = append(items, store.ChecklistItem{ID: shortID("chk"), Text: "同行家人舒适软底步行鞋、保温杯与常备药品", Category: "专属偏好"})
	}
	return items
}

func fallbackDayPlan(dest, kind string, dayIdx, totalDays int, dateStr, role string) store.JourneyDayPlan {
	if kind == "goal_habit" {
		return store.JourneyDayPlan{
			DayIndex:    dayIdx,
			Date:        dateStr,
			StageRole:   role,
			Title:       fmt.Sprintf("第 %d 天核心执行与打卡复盘", dayIdx),
			Morning:     "晨间状态唤醒与今日核心指标确认，完成首阶段 30 分钟专注动作。",
			Afternoon:   "午间节奏把控与关键补给核查，避免中途疲劳掉线。",
			Evening:     "晚间 15 分钟复盘今日完成度，由小灵助理动态微调明日强度。",
			DiningPicks: []string{"高蛋白清爽均衡正餐，控制精制糖与夜宵摄入"},
			LocalTips:   []string{"完成比完美更重要，若遇突发事务可一键切换 15 分钟轻量保底版"},
			PlanB:       "时间紧张时执行 15 分钟极简核心动作，保持连续不断签。",
		}
	}
	switch {
	case dayIdx == 1:
		return store.JourneyDayPlan{
			DayIndex:     dayIdx,
			Date:         dateStr,
			StageRole:    role,
			Title:        fmt.Sprintf("抵达%s · 入住休整与老城初印象", dest),
			FocusArea:    dest + "核心城区",
			HighlightPOI: dest + "历史文化街区",
			Morning:      fmt.Sprintf("出发前往%s，抵达机场/高铁站后乘地铁或专车前往酒店办理入住/寄存行李。", dest),
			Afternoon:    fmt.Sprintf("轻松漫步%s核心历史街区与地标广场，适应当地气候节奏，不安排高强度暴走。", dest),
			Evening:      "品尝第一顿地道本地代表菜，饭后欣赏城市夜景并早点休息蓄力。",
			DiningPicks:  []string{dest + "老字号地道风味正餐（可按偏好免辣/少油）", "街区手作甜品或特色茶饮"},
			LocalTips:    []string{"首日建议轻装慢游，核对次日核心景点预约码与入园时段"},
			PlanB:        "若航班/列车晚点或遇雨，改为酒店周边精品商场与本地茶馆慢享下午茶。",
		}
	case dayIdx == totalDays:
		return store.JourneyDayPlan{
			DayIndex:     dayIdx,
			Date:         dateStr,
			StageRole:    role,
			Title:        fmt.Sprintf("%s收官慢逛 · 伴手礼与从容返程", dest),
			FocusArea:    dest + "城区及交通枢纽",
			HighlightPOI: dest + "站/机场",
			Morning:      "睡到自然醒，享用当地特色早茶/早餐，在酒店周边公园或文艺街巷补拍美照。",
			Afternoon:    "12:00 前退房（仔细检查身份证、充电器与随身物品），顺路去本地大型超市或老字号采购正宗伴手礼。",
			Evening:      "提前预留充足时间乘车前往高铁站/机场，平安踏上返程。",
			DiningPicks:  []string{dest + "本地人常去的特色早餐铺", "返程前清爽简餐"},
			LocalTips:    []string{"切勿在景区门口高价购买包装特产，优先选择本地连锁商超或老字号门店", "出发去机场/高铁站前一键查询实时路况防堵车"},
			PlanB:        "若返程时间较早，直接在酒店寄存行李后前往枢纽贵宾厅/咖啡厅休息候车。",
		}
	default:
		return store.JourneyDayPlan{
			DayIndex:     dayIdx,
			Date:         dateStr,
			StageRole:    role,
			Title:        fmt.Sprintf("%s深度人文自然精华线 (Day %d)", dest, dayIdx),
			FocusArea:    dest + "经典精华片区",
			HighlightPOI: dest + "博物馆/核心景区",
			Morning:      fmt.Sprintf("08:30 错峰抵达%s核心必游景区，避开旅行团高峰，深度游览核心景观。", dest),
			Afternoon:    "午餐后小憩片刻，前往顺路的特色美术馆、古寺园林或滨水步道慢游拍照。",
			Evening:      "探访当地烟火气十足的美食街区或江畔/海滨散步，体验在地夜生活。",
			DiningPicks:  []string{"景区周边步行 10 分钟内的本地社区口碑馆子", "晚间地道特色小吃与时令鲜果"},
			LocalTips:    []string{"热门场馆务必提前线上实名预约，穿舒适防滑步行鞋"},
			PlanB:        fmt.Sprintf("若遇降雨或暴晒，无缝切换至%s博物院 + 室内非遗体验馆 + 景观咖啡馆路线。", dest),
		}
	}
}

// GenerateJourneyDailyFollowUp produces a rich, stage-specific proactive concierge service briefing for Day K
// (0 = Pre-departure eve, 1..N = Day 1..N), combining live weather + local alerts + personalized services.
func (o *Orchestrator) GenerateJourneyDailyFollowUp(
	ctx context.Context,
	journeyID string,
	dayIndex int, // -1 means use plan.CurrentDay
	slot string, // morning | evening | on_demand
	pushToThreadAndNotify bool,
) (*store.JourneyPlan, string, error) {
	plan := o.store.GetJourney(journeyID)
	if plan == nil {
		return nil, "", fmt.Errorf("未找到对应的随行计划")
	}
	if dayIndex < 0 {
		dayIndex = plan.CurrentDay
	}
	if dayIndex > plan.TotalDays {
		dayIndex = plan.TotalDays
	}

	var (
		wx        *knowledge.Weather
		localNews []knowledge.Item
		wg        sync.WaitGroup
	)
	if plan.Destination != "" {
		wg.Add(2)
		go func() {
			defer wg.Done()
			wctx, cancel := context.WithTimeout(ctx, 7*time.Second)
			defer cancel()
			wx, _ = o.kb.GetWeather(wctx, plan.Destination)
		}()
		go func() {
			defer wg.Done()
			sctx, cancel := context.WithTimeout(ctx, 7*time.Second)
			defer cancel()
			localNews, _ = o.kb.GlobalUnifiedSearch(sctx, plan.Destination+" 最新 天气 交通 景区 活动", "cn", 1, 6)
		}()
		wg.Wait()
	}

	wxLine := ""
	if wx != nil {
		wxLine = fmt.Sprintf("%s当前 %.0f°C %s（湿度%.0f%%，风速%.0fkm/h）", wx.City, wx.NowTemp, wx.NowDesc, wx.Humidity, wx.WindKmh)
		if len(wx.Days) > 0 {
			d0 := wx.Days[0]
			wxLine += fmt.Sprintf("；今日预报 %s %.0f~%.0f°C，降水概率 %.0f%%", d0.Desc, d0.TempMin, d0.TempMax, d0.RainProb)
		}
	}

	var spentTotal float64
	for _, ex := range plan.Expenses {
		spentTotal += ex.Amount
	}
	var undoneChecklist []string
	for _, c := range plan.PrepChecklist {
		if !c.Done {
			undoneChecklist = append(undoneChecklist, c.Text)
		}
	}

	slotLabel := "即时随行管家服务"
	if slot == "morning" {
		slotLabel = "🌅 早间出发随行服务包"
	} else if slot == "evening" {
		slotLabel = "🌙 晚间复盘与明日预告服务"
	}

	var dayObj store.JourneyDayPlan
	if dayIndex >= 1 && dayIndex <= len(plan.Days) {
		dayObj = plan.Days[dayIndex-1]
	}

	var briefing string
	llmCfg := o.store.GetLLMConfig()
	if canInvokeLLM(llmCfg) {
		sysPrompt := `你是「小灵助理 · Muse 专属随行管家」。你正在用户的多日行程/目标期间每天主动跟进，为不同天数阶段提供截然不同、贴心周全的当期专属服务：
- 若当前为【行前筹备 Day 0】：重点核查实时目的地天气穿衣、未勾选的必带证件物品、往返票务酒店确认与明早出发闹钟；
- 若当前为【Day 1 抵达首日】：重点提供机场/车站接驳指引、寄存行李贴士、首日下午不赶路的适应动线与第一顿地道晚餐推荐；
- 若当前为【中间深度游览日】：重点提供今日错峰入园提醒、早中晚顺路导航动线、结合忌口的餐厅推荐、实时天气雨具提示与雨天/疲惫 Plan B；
- 若当前为【最后一天返程收官日】：重点提供退房防遗漏清点（证件/充电器）、正宗伴手礼防坑指南、以及去机场/高铁站的预留出发时间！
请用温暖干练的 Markdown 输出（350~550字干货，含清晰小标题与勾选要点），直接给机主最实用的当日行动指引！`

		var localAlerts strings.Builder
		for i, n := range localNews {
			if i >= 4 {
				break
			}
			localAlerts.WriteString(fmt.Sprintf("- %s (%s)\n", n.Title, n.Source))
		}

		var stageCtx string
		if dayIndex == 0 {
			stageCtx = fmt.Sprintf("当前阶段：Day 0 行前准备（出发日期：%s）\n待核查行前清单：%s",
				plan.StartDate, strings.Join(undoneChecklist, "；"))
		} else {
			stageCtx = fmt.Sprintf("当前阶段：Day %d / 共 %d 天（%s · %s）\n今日主题：%s\n上午：%s\n下午：%s\n晚间：%s\n餐饮候选：%s\n避坑贴士：%s\n备选 Plan B：%s",
				dayIndex, plan.TotalDays, dayObj.Date, dayObj.StageRole, dayObj.Title,
				dayObj.Morning, dayObj.Afternoon, dayObj.Evening,
				strings.Join(dayObj.DiningPicks, "；"), strings.Join(dayObj.LocalTips, "；"), dayObj.PlanB)
		}

		userPrompt := fmt.Sprintf("计划名称：%s（同行：%s）\n跟进时段：%s\n个人偏好：%s\n实时气象：%s\n已记账累计开销：%.0f %s\n%s\n当地最新动态参考：\n%s",
			plan.Title, plan.Companions, slotLabel, plan.Preferences, nonEmptyStr(wxLine, "暂无实时气象"),
			spentTotal, plan.Currency, stageCtx, localAlerts.String())

		bctx, cancel := context.WithTimeout(ctx, 38*time.Second)
		ans, err := o.intel.CallLLMQuick(bctx, llmCfg, intel.FastModelOf(llmCfg), sysPrompt, userPrompt, 2560)
		cancel()
		if err == nil && strings.TrimSpace(ans) != "" {
			briefing = strings.TrimSpace(ans)
		}
	}

	if briefing == "" {
		if dayIndex == 0 {
			briefing = fmt.Sprintf("### 🧳 行前准备跟进 · %s\n- **出发日期**：%s（共 %d 天）\n- **实时气象**：%s\n- **待清点必带项**：%s\n- **管家服务已就绪**：可直接在下方一键设置出发闹钟、写入系统日历或唤起本机代办核对车票酒店。",
				plan.Title, plan.StartDate, plan.TotalDays, nonEmptyStr(wxLine, "建议出发前复核天气"), strings.Join(undoneChecklist, "、"))
		} else {
			briefing = fmt.Sprintf("### 📍 Day %d 随行服务包 · %s\n- **阶段定位**：%s\n- **实时天气**：%s\n- **上午安排**：%s\n- **下午安排**：%s\n- **晚间安排**：%s\n- **地道餐饮**：%s\n- **应急 Plan B**：%s",
				dayIndex, dayObj.Title, dayObj.StageRole, nonEmptyStr(wxLine, nonEmptyStr(dayObj.WeatherSummary, "适宜出行")),
				dayObj.Morning, dayObj.Afternoon, dayObj.Evening, strings.Join(dayObj.DiningPicks, " / "), dayObj.PlanB)
		}
	}

	followKey := fmt.Sprintf("%s:day%d:%s", time.Now().Format("2006-01-02"), dayIndex, slot)
	if dayIndex > 0 && plan.CurrentDay != dayIndex {
		_ = o.store.SetJourneyDay(plan.ID, dayIndex)
	}
	updated := o.store.SaveJourneyDayBriefing(plan.ID, dayIndex, briefing, wxLine, followKey)
	if updated == nil {
		updated = plan
	}

	if pushToThreadAndNotify {
		threadID := updated.ThreadID
		if threadID == "" {
			threadID = "main"
		}
		var acts []ActionButton
		acts = append(acts, ActionButton{
			ID:      shortID("act"),
			Kind:    "view_journey",
			Label:   fmt.Sprintf("🗺️ 打开「%s」随行管家卡", truncateRunes(updated.Title, 9)),
			Payload: updated.ID,
		})
		if dayIndex >= 1 && dayIndex <= len(updated.Days) {
			for _, sv := range updated.Days[dayIndex-1].Services {
				acts = append(acts, ActionButton{
					ID:          sv.ID,
					Kind:        sv.Kind,
					Label:       sv.Label,
					Payload:     sv.Payload,
					Location:    sv.Location,
					StartAtISO:  sv.StartAtISO,
					DurationMin: sv.DurationMin,
					Hour:        sv.Hour,
					Minute:      sv.Minute,
				})
			}
		}
		syntheticTurn := &TurnResponse{
			ThreadID:      threadID,
			PersonaID:     "muse_chief",
			PersonaName:   "全能管家",
			Mode:          "auto",
			Intent:        "journey_followup",
			Topic:         updated.Destination,
			ReplyMarkdown: briefing,
			SpokenSummary: buildSpokenSummary(briefing),
			Steps: []BotStep{
				{Bot: "Muse 随行跟进", Status: "done", Summary: fmt.Sprintf("已主动为您生成 %s（Day %d/%d）专属服务包", slotLabel, dayIndex, updated.TotalDays)},
			},
			Weather:   wx,
			Journey:   updated,
			Actions:   acts,
			FollowUps: buildJourneyFollowUps(updated, dayIndex),
			BrainMode: intel.FastModelOf(llmCfg),
		}
		rawMeta, _ := json.Marshal(syntheticTurn)
		_, _ = o.store.AppendSideChatWithMeta(threadID, "", "assistant", briefing, "focused", "", updated.Destination, rawMeta)

		notifTitle := fmt.Sprintf("📍 Day %d 随行管家 · %s", dayIndex, destOrTitle(updated.Destination, updated.Title))
		if dayIndex == 0 {
			notifTitle = fmt.Sprintf("🧳 行前准备提醒 · %s", destOrTitle(updated.Destination, updated.Title))
		}
		o.PushNotification(notifTitle, truncateRunes(stripMarkdownSymbols(briefing), 78))
	}

	return updated, briefing, nil
}

// ReplanJourneyDay dynamically adjusts a specific day's itinerary & services when weather changes or user requests Plan B.
func (o *Orchestrator) ReplanJourneyDay(
	ctx context.Context,
	journeyID string,
	dayIndex int,
	changeRequest string,
) (*store.JourneyPlan, string, error) {
	plan := o.store.GetJourney(journeyID)
	if plan == nil {
		return nil, "", fmt.Errorf("未找到随行计划")
	}
	if dayIndex < 1 || dayIndex > len(plan.Days) {
		dayIndex = plan.CurrentDay
		if dayIndex < 1 {
			dayIndex = 1
		}
	}
	curDay := plan.Days[dayIndex-1]
	llmCfg := o.store.GetLLMConfig()

	type replanSchema struct {
		Title        string   `json:"title"`
		FocusArea    string   `json:"focus_area"`
		HighlightPOI string   `json:"highlight_poi"`
		Morning      string   `json:"morning"`
		Afternoon    string   `json:"afternoon"`
		Evening      string   `json:"evening"`
		DiningPicks  []string `json:"dining_picks"`
		LocalTips    []string `json:"local_tips"`
		ExplainMD    string   `json:"explain_md"`
	}
	var parsed replanSchema
	if canInvokeLLM(llmCfg) {
		sys := `你是「小灵助理 · Muse 随行应变管家」。机主在旅途/计划执行中提出了临时变更需求（如降雨改室内、体力累了改轻松慢游、或临时更换目的地景点）。
请基于原定当日安排与机主偏好，动态重排这一天的行程，严格只输出纯 JSON 对象（不要包含 Markdown 代码块包裹）：
{
  "title": "调整后的当日主题",
  "focus_area": "调整后的核心片区",
  "highlight_poi": "调整后用于一键地图导航的具体地标名",
  "morning": "调整后的上午安排（60字内）",
  "afternoon": "调整后的下午安排（70字内）",
  "evening": "调整后的晚间安排（50字内）",
  "dining_picks": ["顺路契合偏好的餐厅/美食推荐（2条）"],
  "local_tips": ["针对本次调整的贴心注意事项（2条）"],
  "explain_md": "给机主的贴心调整说明（Markdown 格式，220字左右，说明替换了什么、为什么更省心舒适）"
}`
		uPrompt := fmt.Sprintf("计划：%s（目的地：%s，偏好：%s）\n原定 Day %d（%s）：上午=%s；下午=%s；晚间=%s；原备选PlanB=%s\n机主临时变更需求：%s",
			plan.Title, plan.Destination, plan.Preferences, dayIndex, curDay.Title,
			curDay.Morning, curDay.Afternoon, curDay.Evening, curDay.PlanB, changeRequest)
		rctx, cancel := context.WithTimeout(ctx, 36*time.Second)
		ans, err := o.intel.CallLLMQuick(rctx, llmCfg, intel.FastModelOf(llmCfg), sys, uPrompt, 2560)
		cancel()
		if err == nil && ans != "" {
			_ = json.Unmarshal([]byte(extractJSONObject(ans)), &parsed)
		}
	}

	if strings.TrimSpace(parsed.Afternoon) != "" {
		curDay.Title = nonEmptyStr(parsed.Title, curDay.Title+"（已动态调整）")
		curDay.FocusArea = nonEmptyStr(parsed.FocusArea, curDay.FocusArea)
		curDay.HighlightPOI = nonEmptyStr(parsed.HighlightPOI, curDay.HighlightPOI)
		curDay.Morning = nonEmptyStr(parsed.Morning, curDay.Morning)
		curDay.Afternoon = parsed.Afternoon
		curDay.Evening = nonEmptyStr(parsed.Evening, curDay.Evening)
		if len(parsed.DiningPicks) > 0 {
			curDay.DiningPicks = parsed.DiningPicks
		}
		if len(parsed.LocalTips) > 0 {
			curDay.LocalTips = parsed.LocalTips
		}
	} else {
		curDay.Title = curDay.Title + "（已切换轻松应变方案）"
		if curDay.PlanB != "" {
			curDay.Afternoon = curDay.PlanB
		} else {
			curDay.Afternoon = "已按「" + changeRequest + "」调整为室内休闲体验与地道下午茶慢游路线。"
		}
		parsed.ExplainMD = fmt.Sprintf("### 🔄 已为您动态调整 Day %d 行程\n- **变更原因**：%s\n- **最新下午安排**：%s\n- **晚间衔接**：%s",
			dayIndex, changeRequest, curDay.Afternoon, curDay.Evening)
	}

	now := time.Now()
	curDay.Services = buildDayServiceActions(plan.Title, plan.Destination, curDay, plan.TotalDays)
	curDay.LatestBriefing = parsed.ExplainMD
	curDay.BriefingGeneratedAt = &now

	updated := o.store.UpdateJourneyDayPlan(plan.ID, curDay)
	if updated == nil {
		updated = plan
	}
	return updated, parsed.ExplainMD, nil
}

// RunDueJourneys is invoked periodically by the Doze-resilient scheduler to auto-advance day index
// and push daily morning (08:00+) and evening (20:00+) follow-up service briefings!
func (o *Orchestrator) RunDueJourneys(ctx context.Context) int {
	journeys := o.store.ListJourneys()
	if len(journeys) == 0 {
		return 0
	}
	now := time.Now()
	todayStr := now.Format("2006-01-02")
	hr := now.Hour()
	pushed := 0

	for _, j := range journeys {
		if j.Status != "active" {
			continue
		}
		startT, err := time.ParseInLocation("2006-01-02", j.StartDate, now.Location())
		if err == nil {
			autoDay := computeInitialCurrentDay(startT, now, j.TotalDays)
			todayStart := time.Date(now.Year(), now.Month(), now.Day(), 0, 0, 0, 0, now.Location())
			planEnd := time.Date(startT.Year(), startT.Month(), startT.Day(), 0, 0, 0, 0, now.Location()).AddDate(0, 0, j.TotalDays)
			if todayStart.After(planEnd) {
				o.store.SetJourneyStatus(j.ID, "completed")
				continue
			}
			if autoDay > j.CurrentDay {
				if updated := o.store.SetJourneyDay(j.ID, autoDay); updated != nil {
					j = *updated
				}
			}
		}

		slot := ""
		if hr >= j.EveningFollowUpHour {
			slot = "evening"
		} else if hr >= j.MorningFollowUpHour && j.CurrentDay >= 1 {
			slot = "morning"
		} else if hr >= j.EveningFollowUpHour-1 && j.CurrentDay == 0 {
			slot = "evening"
		}
		if slot == "" {
			continue
		}
		wantKey := fmt.Sprintf("%s:day%d:%s", todayStr, j.CurrentDay, slot)
		if j.LastFollowUpKey == wantKey {
			continue
		}
		if _, _, err := o.GenerateJourneyDailyFollowUp(ctx, j.ID, j.CurrentDay, slot, true); err == nil {
			pushed++
		}
	}
	return pushed
}

func FormatJourneyHandbookMarkdown(plan store.JourneyPlan, wx *knowledge.Weather) string {
	var b strings.Builder
	b.WriteString(fmt.Sprintf("# %s\n\n", plan.Title))
	b.WriteString(fmt.Sprintf("> 出发日期：**%s** ｜ 共 **%d 天** ｜ 同行：**%s**\n\n", plan.StartDate, plan.TotalDays, nonEmptyStr(plan.Companions, "个人出行")))
	if plan.OverviewSummary != "" {
		b.WriteString(plan.OverviewSummary + "\n\n")
	}
	if len(plan.PrepChecklist) > 0 {
		b.WriteString("## 🧳 Day 0 行前准备清单\n")
		for _, c := range plan.PrepChecklist {
			b.WriteString(fmt.Sprintf("- [ ] 【%s】%s\n", nonEmptyStr(c.Category, "必带"), c.Text))
		}
		b.WriteString("\n")
	}
	b.WriteString("## 🗓️ 每日随行日程与专属管家服务\n\n")
	for _, d := range plan.Days {
		b.WriteString(fmt.Sprintf("### Day %d（%s）· %s\n", d.DayIndex, d.Date, d.Title))
		if d.WeatherSummary != "" {
			b.WriteString(fmt.Sprintf("- **气象参考**：%s\n", d.WeatherSummary))
		}
		b.WriteString(fmt.Sprintf("- **上午**：%s\n- **下午**：%s\n- **晚间**：%s\n", d.Morning, d.Afternoon, d.Evening))
		if len(d.DiningPicks) > 0 {
			b.WriteString(fmt.Sprintf("- **餐饮推荐**：%s\n", strings.Join(d.DiningPicks, "；")))
		}
		if len(d.LocalTips) > 0 {
			b.WriteString(fmt.Sprintf("- **贴心避坑**：%s\n", strings.Join(d.LocalTips, "；")))
		}
		if d.PlanB != "" {
			b.WriteString(fmt.Sprintf("- **应变 Plan B**：%s\n", d.PlanB))
		}
		b.WriteString("\n")
	}
	return b.String()
}

func buildJourneyFollowUps(plan *store.JourneyPlan, dayIdx int) []string {
	if plan == nil {
		return nil
	}
	dest := destOrTitle(plan.Destination, plan.Title)
	nextDay := dayIdx + 1
	if nextDay > plan.TotalDays {
		nextDay = plan.TotalDays
	}
	return []string{
		fmt.Sprintf("今天如果下雨或走累了，帮我把%s今天的行程动态改成室内轻松路线", dest),
		fmt.Sprintf("结合我的口味偏好，再推荐几家%s本地人常去不踩雷的餐厅", dest),
		fmt.Sprintf("提前看看「%s」第 %d 天的详细跟进服务与注意事项", dest, nextDay),
	}
}

func extractJSONObject(raw string) string {
	s := strings.TrimSpace(raw)
	start := strings.Index(s, "{")
	end := strings.LastIndex(s, "}")
	if start >= 0 && end > start {
		return s[start : end+1]
	}
	return s
}

func nonEmptyStr(a, fallback string) string {
	if strings.TrimSpace(a) != "" {
		return strings.TrimSpace(a)
	}
	return fallback
}
