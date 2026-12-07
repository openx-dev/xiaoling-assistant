package knowledge

import (
	"context"
	"encoding/json"
	"fmt"
	"math"
	"net/url"
	"strconv"
	"strings"
	"sync"
)

type Security struct {
	Code     string `json:"code"`
	Name     string `json:"name"`
	TypeName string `json:"type_name"` // 沪A / 深A / 京A / 港股 / 美股
	Symbol   string `json:"symbol"`    // Tencent symbol, e.g. sh601231, usNVDA, hk00700
	QuoteURL string `json:"quote_url"`
}

type Quote struct {
	Price        float64 `json:"price"`
	PrevClose    float64 `json:"prev_close"`
	Open         float64 `json:"open"`
	High         float64 `json:"high"`
	Low          float64 `json:"low"`
	Change       float64 `json:"change"`
	ChangePct    float64 `json:"change_pct"`
	TurnoverRate float64 `json:"turnover_rate"`
	PE           float64 `json:"pe"`
	PB           float64 `json:"pb"`
	MarketCapYi  float64 `json:"market_cap_yi"`
	Time         string  `json:"time"`
	Currency     string  `json:"currency"`
}

type Bar struct {
	Date  string  `json:"date"`
	Open  float64 `json:"open"`
	Close float64 `json:"close"`
	High  float64 `json:"high"`
	Low   float64 `json:"low"`
}

var globalTickerAliases = map[string]Security{
	"英伟达":    {Code: "NVDA", Name: "英伟达 (NVIDIA)", TypeName: "美股", Symbol: "usNVDA", QuoteURL: "https://gu.qq.com/usNVDA"},
	"nvidia": {Code: "NVDA", Name: "英伟达 (NVIDIA)", TypeName: "美股", Symbol: "usNVDA", QuoteURL: "https://gu.qq.com/usNVDA"},
	"nvda":   {Code: "NVDA", Name: "英伟达 (NVIDIA)", TypeName: "美股", Symbol: "usNVDA", QuoteURL: "https://gu.qq.com/usNVDA"},
	"特斯拉":    {Code: "TSLA", Name: "特斯拉 (Tesla)", TypeName: "美股", Symbol: "usTSLA", QuoteURL: "https://gu.qq.com/usTSLA"},
	"tesla":  {Code: "TSLA", Name: "特斯拉 (Tesla)", TypeName: "美股", Symbol: "usTSLA", QuoteURL: "https://gu.qq.com/usTSLA"},
	"tsla":   {Code: "TSLA", Name: "特斯拉 (Tesla)", TypeName: "美股", Symbol: "usTSLA", QuoteURL: "https://gu.qq.com/usTSLA"},
	"苹果":     {Code: "AAPL", Name: "苹果 (Apple)", TypeName: "美股", Symbol: "usAAPL", QuoteURL: "https://gu.qq.com/usAAPL"},
	"aapl":   {Code: "AAPL", Name: "苹果 (Apple)", TypeName: "美股", Symbol: "usAAPL", QuoteURL: "https://gu.qq.com/usAAPL"},
	"微软":     {Code: "MSFT", Name: "微软 (Microsoft)", TypeName: "美股", Symbol: "usMSFT", QuoteURL: "https://gu.qq.com/usMSFT"},
	"msft":   {Code: "MSFT", Name: "微软 (Microsoft)", TypeName: "美股", Symbol: "usMSFT", QuoteURL: "https://gu.qq.com/usMSFT"},
	"谷歌":     {Code: "GOOGL", Name: "谷歌 (Alphabet)", TypeName: "美股", Symbol: "usGOOGL", QuoteURL: "https://gu.qq.com/usGOOGL"},
	"googl":  {Code: "GOOGL", Name: "谷歌 (Alphabet)", TypeName: "美股", Symbol: "usGOOGL", QuoteURL: "https://gu.qq.com/usGOOGL"},
	"meta":   {Code: "META", Name: "Meta Platforms", TypeName: "美股", Symbol: "usMETA", QuoteURL: "https://gu.qq.com/usMETA"},
	"亚马逊":    {Code: "AMZN", Name: "亚马逊 (Amazon)", TypeName: "美股", Symbol: "usAMZN", QuoteURL: "https://gu.qq.com/usAMZN"},
	"amzn":   {Code: "AMZN", Name: "亚马逊 (Amazon)", TypeName: "美股", Symbol: "usAMZN", QuoteURL: "https://gu.qq.com/usAMZN"},
	"腾讯":     {Code: "00700", Name: "腾讯控股", TypeName: "港股", Symbol: "hk00700", QuoteURL: "https://gu.qq.com/hk00700"},
	"腾讯控股":   {Code: "00700", Name: "腾讯控股", TypeName: "港股", Symbol: "hk00700", QuoteURL: "https://gu.qq.com/hk00700"},
	"阿里巴巴":   {Code: "09988", Name: "阿里巴巴-W", TypeName: "港股", Symbol: "hk09988", QuoteURL: "https://gu.qq.com/hk09988"},
}

var (
	secCacheMu sync.Mutex
	secCache   = map[string]*Security{}
)

func (c *Client) ResolveSecurity(ctx context.Context, term string) (*Security, error) {
	term = strings.TrimSpace(term)
	if term == "" {
		return nil, nil
	}
	lowerTerm := strings.ToLower(term)
	if alias, ok := globalTickerAliases[lowerTerm]; ok {
		cp := alias
		return &cp, nil
	}
	// Check parenthetical ticker or known global/A-share giant alias inside composite phrases like "英伟达(NVDA)与基本面风险"
	for _, k := range []string{
		"nvidia", "英伟达", "nvda", "tesla", "特斯拉", "tsla", "apple", "苹果", "aapl",
		"microsoft", "微软", "msft", "google", "谷歌", "googl", "amazon", "亚马逊", "amzn",
		"腾讯控股", "腾讯", "阿里巴巴", "阿里", "美团", "小米集团", "meta",
	} {
		if strings.Contains(lowerTerm, k) {
			if alias, ok := globalTickerAliases[k]; ok {
				cp := alias
				return &cp, nil
			}
		}
	}
	// Strip parenthetical annotations and trailing finance words for clean A-share Smartbox lookup
	if idx := strings.IndexAny(term, "(（"); idx > 0 {
		term = strings.TrimSpace(term[:idx])
	}
	for _, noise := range []string{"与基本面风险", "基本面风险", "基本面", "风险", "财报", "最新", "近期"} {
		if idx := strings.Index(term, noise); idx >= 4 {
			term = strings.TrimSpace(term[:idx])
		}
	}
	secCacheMu.Lock()
	if s, ok := secCache[term]; ok && s != nil {
		cp := *s
		secCacheMu.Unlock()
		return &cp, nil
	}
	if len(secCache) >= 256 {
		secCache = map[string]*Security{}
	}
	secCacheMu.Unlock()

	sec, err := c.resolveSecurityOnce(ctx, term)
	if sec == nil {
		short := term
		for _, suf := range []string{"股份有限公司", "有限公司", "公司", "集团", "股份"} {
			short = strings.TrimSuffix(short, suf)
		}
		if short != term && len([]rune(short)) >= 2 {
			if alias, ok := globalTickerAliases[strings.ToLower(short)]; ok {
				cp := alias
				return &cp, nil
			}
			sec, err = c.resolveSecurityOnce(ctx, short)
		}
	}
	// Never cache nil so transient network failures don't permanently poison lookup
	if err == nil && sec != nil {
		secCacheMu.Lock()
		cp := *sec
		secCache[term] = &cp
		secCacheMu.Unlock()
	}
	return sec, err
}

func (c *Client) resolveSecurityOnce(ctx context.Context, term string) (*Security, error) {
	if len([]rune(term)) < 2 {
		return nil, nil
	}
	if sec, err := c.resolveViaSmartbox(ctx, term); err == nil && sec != nil {
		return sec, nil
	}
	return c.resolveViaEastmoney(ctx, term)
}

func (c *Client) resolveViaSmartbox(ctx context.Context, term string) (*Security, error) {
	u := "https://smartbox.gtimg.cn/s3/?v=2&t=all&c=1&q=" + url.QueryEscape(term)
	body, err := c.get(ctx, u, nil)
	if err != nil {
		return nil, err
	}
	raw := strings.TrimSpace(string(body))
	q1 := strings.Index(raw, "\"")
	q2 := strings.LastIndex(raw, "\"")
	if q1 < 0 || q2 <= q1 {
		return nil, nil
	}
	unquoted, err := strconv.Unquote(raw[q1 : q2+1])
	if err != nil {
		unquoted = raw[q1+1 : q2]
	}
	if unquoted == "" || unquoted == "N" {
		return nil, nil
	}
	for _, entry := range strings.Split(unquoted, "^") {
		parts := strings.Split(entry, "~")
		if len(parts) < 5 {
			continue
		}
		mkt, code, name, kind := parts[0], parts[1], strings.ReplaceAll(parts[2], " ", ""), parts[4]
		if !strings.HasPrefix(kind, "GP") {
			continue
		}
		if strings.Contains(strings.ToUpper(name), "ETF") || strings.Contains(name, "做多") || strings.Contains(name, "做空") || strings.Contains(name, "期权") {
			continue
		}
		cleanCode := code
		if dot := strings.Index(cleanCode, "."); dot > 0 {
			cleanCode = cleanCode[:dot]
		}
		if !(strings.Contains(strings.ToLower(name), strings.ToLower(term)) || strings.Contains(strings.ToLower(term), strings.ToLower(name)) || strings.EqualFold(cleanCode, term)) {
			continue
		}
		sec := &Security{Code: strings.ToUpper(cleanCode), Name: name}
		switch mkt {
		case "sh":
			sec.TypeName = "沪A"
			sec.Symbol = "sh" + cleanCode
			sec.QuoteURL = "https://quote.eastmoney.com/" + sec.Symbol + ".html"
		case "sz":
			sec.TypeName = "深A"
			sec.Symbol = "sz" + cleanCode
			sec.QuoteURL = "https://quote.eastmoney.com/" + sec.Symbol + ".html"
		case "bj":
			sec.TypeName = "京A"
			sec.Symbol = "bj" + cleanCode
			sec.QuoteURL = "https://quote.eastmoney.com/" + sec.Symbol + ".html"
		case "hk":
			if len(cleanCode) == 5 && strings.HasPrefix(cleanCode, "8") {
				continue
			}
			sec.TypeName = "港股"
			sec.Symbol = "hk" + cleanCode
			sec.QuoteURL = "https://gu.qq.com/" + sec.Symbol
		case "us":
			if strings.Contains(code, ".ps") {
				continue
			}
			sec.TypeName = "美股"
			sec.Symbol = "us" + strings.ToUpper(cleanCode)
			sec.QuoteURL = "https://gu.qq.com/" + sec.Symbol
		default:
			continue
		}
		return sec, nil
	}
	return nil, nil
}

func (c *Client) resolveViaEastmoney(ctx context.Context, term string) (*Security, error) {
	u := "https://searchapi.eastmoney.com/api/suggest/get?type=14&count=5&token=D43BF722C8E33BDC906FB84D85E326E8&input=" + url.QueryEscape(term)
	body, err := c.get(ctx, u, nil)
	if err != nil {
		return nil, err
	}
	var r struct {
		QuotationCodeTable struct {
			Data []struct {
				Code             string `json:"Code"`
				Name             string `json:"Name"`
				Classify         string `json:"Classify"`
				SecurityTypeName string `json:"SecurityTypeName"`
				MktNum           string `json:"MktNum"`
			} `json:"Data"`
		} `json:"QuotationCodeTable"`
	}
	if err := json.Unmarshal(body, &r); err != nil {
		return nil, err
	}
	for _, d := range r.QuotationCodeTable.Data {
		name := strings.ReplaceAll(d.Name, " ", "")
		if !(strings.Contains(strings.ToLower(name), strings.ToLower(term)) || strings.Contains(strings.ToLower(term), strings.ToLower(name)) || strings.EqualFold(d.Code, term)) {
			continue
		}
		sec := &Security{Code: d.Code, Name: d.Name, TypeName: d.SecurityTypeName}
		switch {
		case d.Classify == "AStock" && strings.Contains(d.SecurityTypeName, "沪"):
			sec.Symbol = "sh" + d.Code
		case d.Classify == "AStock" && strings.Contains(d.SecurityTypeName, "深"):
			sec.Symbol = "sz" + d.Code
		case d.Classify == "AStock" && strings.Contains(d.SecurityTypeName, "京"):
			sec.Symbol = "bj" + d.Code
		case d.Classify == "AStock" && d.MktNum == "1":
			sec.Symbol = "sh" + d.Code
		case d.Classify == "AStock" && d.MktNum == "0":
			sec.Symbol = "sz" + d.Code
		case d.Classify == "HK":
			sec.Symbol = "hk" + d.Code
			if sec.TypeName == "" {
				sec.TypeName = "港股"
			}
		case d.Classify == "UsStock":
			sec.Symbol = "us" + strings.ToUpper(d.Code)
			if sec.TypeName == "" {
				sec.TypeName = "美股"
			}
		default:
			continue
		}
		if strings.HasPrefix(sec.Symbol, "sh") || strings.HasPrefix(sec.Symbol, "sz") || strings.HasPrefix(sec.Symbol, "bj") {
			sec.QuoteURL = "https://quote.eastmoney.com/" + sec.Symbol + ".html"
		} else {
			sec.QuoteURL = "https://gu.qq.com/" + sec.Symbol
		}
		return sec, nil
	}
	return nil, nil
}

func safeFloat(v float64) float64 {
	if math.IsNaN(v) || math.IsInf(v, 0) {
		return 0
	}
	return v
}

func pf(fields []string, idx int) float64 {
	if idx >= len(fields) {
		return 0
	}
	v, err := strconv.ParseFloat(strings.TrimSpace(fields[idx]), 64)
	if err != nil {
		return 0
	}
	return safeFloat(v)
}

func (c *Client) GetQuote(ctx context.Context, symbol string) (*Quote, error) {
	body, err := c.get(ctx, "https://qt.gtimg.cn/q="+symbol, nil)
	if err != nil {
		return nil, err
	}
	s := string(body)
	start := strings.Index(s, "\"")
	end := strings.LastIndex(s, "\"")
	if start < 0 || end <= start {
		return nil, fmt.Errorf("quote unavailable")
	}
	f := strings.Split(s[start+1:end], "~")
	if len(f) < 40 {
		return nil, fmt.Errorf("quote unavailable")
	}
	q := &Quote{
		Price:        pf(f, 3),
		PrevClose:    pf(f, 4),
		Open:         pf(f, 5),
		Change:       pf(f, 31),
		ChangePct:    pf(f, 32),
		High:         pf(f, 33),
		Low:          pf(f, 34),
		TurnoverRate: pf(f, 38),
		PE:           pf(f, 39),
		Currency:     "元",
	}
	if strings.HasPrefix(symbol, "hk") {
		q.Currency = "港元"
	} else if strings.HasPrefix(symbol, "us") {
		q.Currency = "美元"
	} else {
		q.MarketCapYi = pf(f, 45)
		q.PB = pf(f, 46)
	}
	if len(f) > 30 {
		ts := strings.TrimSpace(f[30])
		if strings.Contains(ts, "/") || strings.Contains(ts, "-") {
			ts = strings.ReplaceAll(ts, "/", "-")
			if len(ts) > 16 {
				ts = ts[:16]
			}
			q.Time = ts
		} else if len(ts) >= 12 {
			q.Time = fmt.Sprintf("%s-%s-%s %s:%s", ts[0:4], ts[4:6], ts[6:8], ts[8:10], ts[10:12])
		} else {
			q.Time = ts
		}
	}
	if q.Price == 0 {
		return nil, fmt.Errorf("quote unavailable")
	}
	return q, nil
}

func (c *Client) GetDailyBars(ctx context.Context, symbol string, n int) ([]Bar, error) {
	u := fmt.Sprintf("https://web.ifzq.gtimg.cn/appstock/app/fqkline/get?param=%s,day,,,%d,qfq", symbol, n)
	body, err := c.get(ctx, u, nil)
	if err != nil {
		return nil, err
	}
	var r struct {
		Data map[string]map[string]json.RawMessage `json:"data"`
	}
	if err := json.Unmarshal(body, &r); err != nil {
		return nil, err
	}
	node, ok := r.Data[symbol]
	if !ok {
		return nil, fmt.Errorf("no kline")
	}
	var raw json.RawMessage
	for _, k := range []string{"qfqday", "day"} {
		if v, ok := node[k]; ok {
			raw = v
			break
		}
	}
	if raw == nil {
		return nil, fmt.Errorf("no kline")
	}
	var rows [][]any
	if err := json.Unmarshal(raw, &rows); err != nil {
		return nil, err
	}
	toF := func(v any) float64 {
		switch t := v.(type) {
		case string:
			f, _ := strconv.ParseFloat(t, 64)
			return safeFloat(f)
		case float64:
			return safeFloat(t)
		}
		return 0
	}
	var bars []Bar
	for _, row := range rows {
		if len(row) < 5 {
			continue
		}
		d, _ := row[0].(string)
		cl := toF(row[2])
		if cl <= 0 {
			continue // Filter non-positive forward-adjusted bars to prevent NaN/Inf
		}
		bars = append(bars, Bar{Date: d, Open: toF(row[1]), Close: cl, High: toF(row[3]), Low: toF(row[4])})
	}
	return bars, nil
}

type TrendStats struct {
	Return5D     float64 `json:"return_5d"`
	Return20D    float64 `json:"return_20d"`
	MA5          float64 `json:"ma5"`
	MA20         float64 `json:"ma20"`
	VolAnnualPct float64 `json:"vol_annual_pct"`
	UpProb5DBase float64 `json:"up_prob_5d_base"`
	SampleDays   int     `json:"sample_days"`
	High60       float64 `json:"high_60"`
	Low60        float64 `json:"low_60"`
}

func ComputeTrend(bars []Bar) *TrendStats {
	valid := make([]Bar, 0, len(bars))
	for _, b := range bars {
		if math.IsNaN(b.Close) || math.IsInf(b.Close, 0) || b.Close <= 0 {
			continue
		}
		nb := Bar{
			Date:  b.Date,
			Close: b.Close,
			Open:  safePositiveOrFallback(b.Open, b.Close),
			High:  safePositiveOrFallback(b.High, b.Close),
			Low:   safePositiveOrFallback(b.Low, b.Close),
		}
		valid = append(valid, nb)
	}
	n := len(valid)
	if n < 25 {
		return nil
	}
	closes := make([]float64, n)
	for i, b := range valid {
		closes[i] = b.Close
	}
	last := closes[n-1]
	ts := &TrendStats{}
	if closes[n-6] > 0 {
		ts.Return5D = safeFloat((last/closes[n-6] - 1) * 100)
	}
	if closes[n-21] > 0 {
		ts.Return20D = safeFloat((last/closes[n-21] - 1) * 100)
	}
	ts.MA5 = safeFloat(mean(closes[n-5:]))
	ts.MA20 = safeFloat(mean(closes[n-20:]))
	var rets []float64
	for i := n - 20; i < n; i++ {
		if closes[i] > 0 && closes[i-1] > 0 {
			r := math.Log(closes[i] / closes[i-1])
			if !math.IsNaN(r) && !math.IsInf(r, 0) {
				rets = append(rets, r)
			}
		}
	}
	if len(rets) > 1 {
		ts.VolAnnualPct = safeFloat(stddev(rets) * math.Sqrt(250) * 100)
	}
	up, total := 0, 0
	for i := 0; i+5 < n; i++ {
		total++
		if closes[i+5] > closes[i] {
			up++
		}
	}
	if total > 0 {
		ts.UpProb5DBase = safeFloat(float64(up) / float64(total) * 100)
		ts.SampleDays = total
	}
	from := n - 60
	if from < 0 {
		from = 0
	}
	ts.High60, ts.Low60 = valid[from].High, valid[from].Low
	for _, b := range valid[from:] {
		if b.High > ts.High60 {
			ts.High60 = b.High
		}
		if b.Low > 0 && (ts.Low60 <= 0 || b.Low < ts.Low60) {
			ts.Low60 = b.Low
		}
	}
	ts.High60 = safeFloat(ts.High60)
	ts.Low60 = safeFloat(ts.Low60)
	return ts
}

func safePositiveOrFallback(v, fallback float64) float64 {
	if math.IsNaN(v) || math.IsInf(v, 0) || v <= 0 {
		return fallback
	}
	return v
}

func mean(v []float64) float64 {
	if len(v) == 0 {
		return 0
	}
	s := 0.0
	for _, x := range v {
		s += x
	}
	return s / float64(len(v))
}

func stddev(v []float64) float64 {
	if len(v) == 0 {
		return 0
	}
	m := mean(v)
	s := 0.0
	for _, x := range v {
		s += (x - m) * (x - m)
	}
	return math.Sqrt(s / float64(len(v)))
}
