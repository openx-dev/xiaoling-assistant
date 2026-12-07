package knowledge

import (
	"context"
	"encoding/json"
	"encoding/xml"
	"net/url"
	"sort"
	"strings"
	"sync"
	"time"
)

func (c *Client) NewsSearch(ctx context.Context, keyword string, max int) ([]Item, error) {
	return c.NewsSearchPage(ctx, keyword, keyword, 1, max)
}

func (c *Client) NewsSearchFiltered(ctx context.Context, keyword, mustTerm string, max int) ([]Item, error) {
	return c.NewsSearchPage(ctx, keyword, mustTerm, 1, max)
}

// NewsSearchPage queries Eastmoney's article search sorted strictly by TIME ("sort": "time")
// with pagination support so trackers always surface breaking news rather than pinned old articles.
func (c *Client) NewsSearchPage(ctx context.Context, keyword, mustTerm string, pageIndex int, max int) ([]Item, error) {
	if max <= 0 {
		max = 12
	}
	if pageIndex < 1 {
		pageIndex = 1
	}
	pageSize := max * 2
	if pageSize < 24 {
		pageSize = 24
	}
	if pageSize > 50 {
		pageSize = 50
	}
	param := map[string]any{
		"uid":           "",
		"keyword":       keyword,
		"type":          []string{"cmsArticleWebOld"},
		"client":        "web",
		"clientType":    "web",
		"clientVersion": "curr",
		"param": map[string]any{
			"cmsArticleWebOld": map[string]any{
				"searchScope": "default",
				"sort":        "time",
				"pageIndex":   pageIndex,
				"pageSize":    pageSize,
				"preTag":      "",
				"postTag":     "",
			},
		},
	}
	pb, _ := json.Marshal(param)
	u := "https://search-api-web.eastmoney.com/search/jsonp?cb=cb&param=" + url.QueryEscape(string(pb))
	body, err := c.get(ctx, u, map[string]string{"Referer": "https://so.eastmoney.com/"})
	if err != nil {
		return nil, err
	}
	s := strings.TrimSpace(string(body))
	if i := strings.Index(s, "("); i >= 0 {
		s = s[i+1:]
	}
	s = strings.TrimSuffix(strings.TrimSuffix(s, ";"), ")")
	var r struct {
		Result struct {
			Articles []struct {
				Date      string `json:"date"`
				Title     string `json:"title"`
				Content   string `json:"content"`
				MediaName string `json:"mediaName"`
				URL       string `json:"url"`
			} `json:"cmsArticleWebOld"`
		} `json:"result"`
	}
	if err := json.Unmarshal([]byte(s), &r); err != nil {
		return nil, err
	}
	seen := map[string]bool{}
	var out []Item
	for _, a := range r.Result.Articles {
		title := cleanHTMLText(a.Title)
		content := cleanHTMLText(a.Content)
		if title == "" || seen[title] {
			continue
		}
		if mustTerm != "" && !IsRelevantLoose(title+" "+content, mustTerm) {
			continue
		}
		seen[title] = true
		link := strings.Replace(a.URL, "http://", "https://", 1)
		src := a.MediaName
		if src == "" {
			src = "东方财富"
		}
		out = append(out, Item{
			Source:  src,
			Region:  "cn",
			Lang:    "zh",
			Title:   title,
			URL:     link,
			Snippet: truncate(content, 140),
			Date:    a.Date,
		})
	}
	sort.SliceStable(out, func(i, j int) bool { return out[i].Date > out[j].Date })
	if len(out) > max {
		out = out[:max]
	}
	return out, nil
}

// BingCNNewsSearch queries Bing News RSS for broad domestic Chinese journalism beyond finance portals.
func (c *Client) BingCNNewsSearch(ctx context.Context, query string, max int) ([]Item, error) {
	if max <= 0 {
		max = 8
	}
	rctx, cancel := context.WithTimeout(ctx, 4500*time.Millisecond)
	defer cancel()
	u := "https://cn.bing.com/news/search?format=rss&mkt=zh-CN&q=" + url.QueryEscape(query)
	body, err := c.get(rctx, u, nil)
	if err != nil {
		return nil, err
	}
	var doc struct {
		Channel struct {
			Items []struct {
				Title   string `xml:"title"`
				Link    string `xml:"link"`
				Desc    string `xml:"description"`
				PubDate string `xml:"pubDate"`
			} `xml:"item"`
		} `xml:"channel"`
	}
	if err := xml.Unmarshal(body, &doc); err != nil {
		return nil, err
	}
	var out []Item
	for _, it := range doc.Channel.Items {
		t := cleanHTMLText(it.Title)
		if t == "" {
			continue
		}
		if !IsRelevantLoose(t+" "+it.Desc, query) {
			continue
		}
		out = append(out, Item{
			Source:  "Bing 资讯",
			Region:  "cn",
			Lang:    "zh",
			Title:   t,
			URL:     strings.TrimSpace(it.Link),
			Snippet: truncate(cleanHTMLText(it.Desc), 150),
			Date:    formatFeedTime(it.PubDate),
		})
		if len(out) >= max {
			break
		}
	}
	return out, nil
}

func truncate(s string, n int) string {
	r := []rune(s)
	if len(r) <= n {
		return s
	}
	return string(r[:n]) + "…"
}

func IsGenericTechTopic(topic string) bool {
	switch strings.ToLower(strings.TrimSpace(topic)) {
	case "", "科技", "科技圈", "科技前沿", "数码", "互联网", "it", "手机", "科技界", "数码圈", "电子产品", "科技新闻":
		return true
	}
	return false
}

// TechHeadlines aggregates domestic tech headlines from ITHome + 36Kr + Sina Tech concurrently.
func (c *Client) TechHeadlines(ctx context.Context, max int) ([]Item, error) {
	if max <= 0 {
		max = 14
	}
	var (
		mu  sync.Mutex
		all []Item
		wg  sync.WaitGroup
	)
	wg.Add(3)
	go func() {
		defer wg.Done()
		if items := c.fetchDomesticRSS(ctx, "https://www.ithome.com/rss/", "IT之家", 12); len(items) > 0 {
			mu.Lock()
			all = append(all, items...)
			mu.Unlock()
		}
	}()
	go func() {
		defer wg.Done()
		if items := c.fetchDomesticRSS(ctx, "https://36kr.com/feed", "36氪", 10); len(items) > 0 {
			mu.Lock()
			all = append(all, items...)
			mu.Unlock()
		}
	}()
	go func() {
		defer wg.Done()
		if items := c.fetchSinaTechRoll(ctx, 8); len(items) > 0 {
			mu.Lock()
			all = append(all, items...)
			mu.Unlock()
		}
	}()
	wg.Wait()
	sort.SliceStable(all, func(i, j int) bool { return all[i].Date > all[j].Date })
	if len(all) > max {
		all = all[:max]
	}
	return all, nil
}

func (c *Client) fetchDomesticRSS(ctx context.Context, feedURL, src string, max int) []Item {
	rctx, cancel := context.WithTimeout(ctx, 4500*time.Millisecond)
	defer cancel()
	body, err := c.get(rctx, feedURL, nil)
	if err != nil {
		return nil
	}
	var doc struct {
		Channel struct {
			Items []struct {
				Title   string `xml:"title"`
				Link    string `xml:"link"`
				Desc    string `xml:"description"`
				PubDate string `xml:"pubDate"`
			} `xml:"item"`
		} `xml:"channel"`
	}
	if err := xml.Unmarshal(body, &doc); err != nil {
		return nil
	}
	var out []Item
	for _, it := range doc.Channel.Items {
		t := cleanHTMLText(it.Title)
		if t == "" {
			continue
		}
		out = append(out, Item{
			Source:  src,
			Region:  "cn",
			Lang:    "zh",
			Title:   t,
			URL:     strings.TrimSpace(it.Link),
			Snippet: truncate(cleanHTMLText(it.Desc), 140),
			Date:    formatFeedTime(it.PubDate),
		})
		if len(out) >= max {
			break
		}
	}
	return out
}

func (c *Client) fetchSinaTechRoll(ctx context.Context, max int) []Item {
	rctx, cancel := context.WithTimeout(ctx, 4500*time.Millisecond)
	defer cancel()
	body, err := c.get(rctx, "https://feed.mix.sina.com.cn/api/roll/get?pageid=153&lid=2515&num=10", nil)
	if err != nil {
		return nil
	}
	var res struct {
		Result struct {
			Data []struct {
				Title string `json:"title"`
				Intro string `json:"intro"`
				URL   string `json:"url"`
				CTime string `json:"ctime"`
			} `json:"data"`
		} `json:"result"`
	}
	if json.Unmarshal(body, &res) != nil {
		return nil
	}
	cst := time.FixedZone("CST", 8*3600)
	var out []Item
	for _, d := range res.Result.Data {
		t := cleanHTMLText(d.Title)
		if t == "" {
			continue
		}
		dt := ""
		var sec int64
		if json.Unmarshal([]byte(d.CTime), &sec) == nil && sec > 0 {
			dt = time.Unix(sec, 0).In(cst).Format("2006-01-02 15:04")
		}
		out = append(out, Item{
			Source:  "新浪科技",
			Region:  "cn",
			Lang:    "zh",
			Title:   t,
			URL:     strings.Replace(d.URL, "http://", "https://", 1),
			Snippet: truncate(cleanHTMLText(d.Intro), 140),
			Date:    dt,
		})
		if len(out) >= max {
			break
		}
	}
	return out
}

func NewsSentiment(items []Item) (pos, neg int) {
	posW := []string{"增长", "回购", "增持", "中标", "签约", "预增", "新高", "利好", "上调", "突破", "大涨", "涨停", "扭亏", "合作", "获批", "超预期", "surge", "beat", "growth", "record", "upgrade", "breakthrough"}
	negW := []string{"下滑", "减持", "亏损", "预减", "处罚", "诉讼", "利空", "下调", "大跌", "跌停", "风险提示", "问询", "立案", "违规", "不及预期", "drop", "miss", "lawsuit", "downgrade", "plunge"}
	for _, it := range items {
		t := strings.ToLower(it.Title + " " + it.OriginalTitle)
		for _, w := range posW {
			if strings.Contains(t, w) {
				pos++
				break
			}
		}
		for _, w := range negW {
			if strings.Contains(t, w) {
				neg++
				break
			}
		}
	}
	return
}
