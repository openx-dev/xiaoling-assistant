package knowledge

import (
	"context"
	"encoding/json"
	"encoding/xml"
	"fmt"
	"net/url"
	"sort"
	"strings"
	"sync"
	"time"
)

var (
	feedCacheMu sync.Mutex
	feedCache   = map[string]struct {
		at    time.Time
		items []Item
	}{}
)

func getCachedFeed(key string, ttl time.Duration) ([]Item, bool) {
	feedCacheMu.Lock()
	defer feedCacheMu.Unlock()
	if hit, ok := feedCache[key]; ok && time.Since(hit.at) < ttl {
		cp := make([]Item, len(hit.items))
		copy(cp, hit.items)
		return cp, true
	}
	return nil, false
}

func setCachedFeed(key string, items []Item) {
	if len(items) == 0 {
		return
	}
	feedCacheMu.Lock()
	defer feedCacheMu.Unlock()
	if len(feedCache) >= 96 {
		for k, v := range feedCache {
			if time.Since(v.at) > 15*time.Minute {
				delete(feedCache, k)
			}
		}
	}
	cp := make([]Item, len(items))
	copy(cp, items)
	feedCache[key] = struct {
		at    time.Time
		items []Item
	}{at: time.Now(), items: cp}
}

func formatFeedTime(raw string) string {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return ""
	}
	layouts := []string{
		time.RFC1123Z,
		time.RFC1123,
		time.RFC3339,
		"2006-01-02T15:04:05Z",
		"Mon, 2 Jan 2006 15:04:05 -0700",
		"Mon, 2 Jan 2006 15:04:05 MST",
	}
	cst := time.FixedZone("CST", 8*3600)
	for _, ly := range layouts {
		if t, err := time.Parse(ly, raw); err == nil {
			return t.In(cst).Format("2006-01-02 15:04")
		}
	}
	if len(raw) >= 16 && (strings.Contains(raw, "-") || strings.Contains(raw, "/")) {
		return strings.ReplaceAll(raw[:16], "/", "-")
	}
	return raw
}

// GoogleNewsGlobalSearch queries Google News Global English RSS (aggregating Reuters, Bloomberg,
// TechCrunch, The Verge, Financial Times, CNBC, WSJ, BBC, Wired, MIT Tech Review, etc.).
func (c *Client) GoogleNewsGlobalSearch(ctx context.Context, queryEN string, max int) ([]Item, error) {
	if max <= 0 {
		max = 12
	}
	q := strings.TrimSpace(queryEN)
	if q == "" {
		q = "Artificial Intelligence Technology"
	}
	ck := "gnews_en:" + strings.ToLower(q)
	if cached, ok := getCachedFeed(ck, 5*time.Minute); ok {
		return capItems(cached, max), nil
	}

	u := "https://news.google.com/rss/search?q=" + url.QueryEscape(q) + "&hl=en-US&gl=US&ceid=US:en"
	body, err := c.get(ctx, u, nil)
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
				Source  string `xml:"source"`
			} `xml:"item"`
		} `xml:"channel"`
	}
	if err := xml.Unmarshal(body, &doc); err != nil {
		return nil, err
	}
	var out []Item
	seen := map[string]bool{}
	for _, it := range doc.Channel.Items {
		title := cleanHTMLText(it.Title)
		src := strings.TrimSpace(it.Source)
		if src != "" && strings.HasSuffix(title, " - "+src) {
			title = strings.TrimSpace(strings.TrimSuffix(title, " - "+src))
		} else if idx := strings.LastIndex(title, " - "); idx > 15 {
			if src == "" {
				src = strings.TrimSpace(title[idx+3:])
			}
			title = strings.TrimSpace(title[:idx])
		}
		if title == "" || seen[strings.ToLower(title)] {
			continue
		}
		seen[strings.ToLower(title)] = true
		if src == "" {
			src = "Google News Global"
		}
		snip := cleanHTMLText(it.Desc)
		if strings.EqualFold(snip, title) || strings.HasPrefix(snip, title) {
			snip = ""
		}
		out = append(out, Item{
			Source:  src,
			Region:  "global",
			Lang:    "en",
			Title:   title,
			URL:     strings.TrimSpace(it.Link),
			Snippet: truncate(snip, 160),
			Date:    formatFeedTime(it.PubDate),
		})
		if len(out) >= 25 {
			break
		}
	}
	setCachedFeed(ck, out)
	return capItems(out, max), nil
}

// GoogleNewsInternationalZHSearch fetches international Chinese-language media coverage via Google News RSS.
func (c *Client) GoogleNewsInternationalZHSearch(ctx context.Context, queryZH string, max int) ([]Item, error) {
	if max <= 0 {
		max = 8
	}
	q := strings.TrimSpace(queryZH)
	if q == "" {
		return nil, nil
	}
	ck := "gnews_zh:" + strings.ToLower(q)
	if cached, ok := getCachedFeed(ck, 5*time.Minute); ok {
		return capItems(cached, max), nil
	}
	u := "https://news.google.com/rss/search?q=" + url.QueryEscape(q) + "&hl=zh-CN&gl=SG&ceid=SG:zh-Hans"
	body, err := c.get(ctx, u, nil)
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
				Source  string `xml:"source"`
			} `xml:"item"`
		} `xml:"channel"`
	}
	if err := xml.Unmarshal(body, &doc); err != nil {
		return nil, err
	}
	var out []Item
	for _, it := range doc.Channel.Items {
		title := cleanHTMLText(it.Title)
		src := strings.TrimSpace(it.Source)
		if src != "" && strings.HasSuffix(title, " - "+src) {
			title = strings.TrimSpace(strings.TrimSuffix(title, " - "+src))
		}
		if title == "" {
			continue
		}
		if src == "" {
			src = "国际华媒"
		}
		out = append(out, Item{
			Source:  src,
			Region:  "global",
			Lang:    "zh",
			Title:   title,
			URL:     strings.TrimSpace(it.Link),
			Snippet: truncate(cleanHTMLText(it.Desc), 140),
			Date:    formatFeedTime(it.PubDate),
		})
		if len(out) >= 16 {
			break
		}
	}
	setCachedFeed(ck, out)
	return capItems(out, max), nil
}

// HackerNewsSearch queries Silicon Valley's Hacker News real-time stories via Algolia API.
func (c *Client) HackerNewsSearch(ctx context.Context, queryEN string, isBroadTech bool, page int, max int) ([]Item, error) {
	if max <= 0 {
		max = 8
	}
	if page < 0 {
		page = 0
	}
	var u string
	if isBroadTech {
		u = fmt.Sprintf("https://hn.algolia.com/api/v1/search?tags=front_page&hitsPerPage=%d&page=%d", max+4, page)
	} else {
		// Take first 3 keywords so Algolia AND matching isn't over-constrained
		words := strings.Fields(queryEN)
		if len(words) > 3 {
			words = words[:3]
		}
		q := strings.Join(words, " ")
		u = fmt.Sprintf("https://hn.algolia.com/api/v1/search_by_date?tags=story&numericFilters=points>3&hitsPerPage=%d&page=%d&query=%s",
			max+4, page, url.QueryEscape(q))
	}
	body, err := c.get(ctx, u, nil)
	if err != nil {
		return nil, err
	}
	var payload struct {
		Hits []struct {
			Title     string `json:"title"`
			URL       string `json:"url"`
			ObjectID  string `json:"objectID"`
			Points    int    `json:"points"`
			NumComm   int    `json:"num_comments"`
			CreatedAt string `json:"created_at"`
		} `json:"hits"`
	}
	if err := json.Unmarshal(body, &payload); err != nil {
		return nil, err
	}
	var out []Item
	for _, h := range payload.Hits {
		if strings.TrimSpace(h.Title) == "" {
			continue
		}
		link := h.URL
		if link == "" {
			link = "https://news.ycombinator.com/item?id=" + h.ObjectID
		}
		out = append(out, Item{
			Source:  "Hacker News",
			Region:  "global",
			Lang:    "en",
			Title:   strings.TrimSpace(h.Title),
			URL:     link,
			Snippet: fmt.Sprintf("硅谷极客社区热议 · %d points · %d 条技术评论", h.Points, h.NumComm),
			Date:    formatFeedTime(h.CreatedAt),
		})
		if len(out) >= max {
			break
		}
	}
	return out, nil
}

// GlobalTechCuratedFeeds pulls full-summary international tech journalism directly from The Verge & Ars Technica.
func (c *Client) GlobalTechCuratedFeeds(ctx context.Context, queryEN string, isBroadTech bool, max int) ([]Item, error) {
	if max <= 0 {
		max = 8
	}
	ck := "curated_verge_ars"
	all, ok := getCachedFeed(ck, 8*time.Minute)
	if !ok {
		var (
			mu sync.Mutex
			wg sync.WaitGroup
		)
		wg.Add(2)
		go func() {
			defer wg.Done()
			if items := c.fetchAtomOrRSS(ctx, "https://www.theverge.com/rss/index.xml", "The Verge"); len(items) > 0 {
				mu.Lock()
				all = append(all, items...)
				mu.Unlock()
			}
		}()
		go func() {
			defer wg.Done()
			if items := c.fetchAtomOrRSS(ctx, "https://feeds.arstechnica.com/arstechnica/index", "Ars Technica"); len(items) > 0 {
				mu.Lock()
				all = append(all, items...)
				mu.Unlock()
			}
		}()
		wg.Wait()
		sort.SliceStable(all, func(i, j int) bool { return all[i].Date > all[j].Date })
		setCachedFeed(ck, all)
	}

	if isBroadTech || strings.TrimSpace(queryEN) == "" {
		return capItems(all, max), nil
	}
	var filtered []Item
	words := strings.Fields(strings.ToLower(queryEN))
	for _, it := range all {
		hay := strings.ToLower(it.Title + " " + it.Snippet)
		for _, w := range words {
			if len(w) >= 3 && strings.Contains(hay, w) {
				filtered = append(filtered, it)
				break
			}
		}
		if len(filtered) >= max {
			break
		}
	}
	return filtered, nil
}

func (c *Client) fetchAtomOrRSS(ctx context.Context, feedURL, sourceName string) []Item {
	rctx, cancel := context.WithTimeout(ctx, 4500*time.Millisecond)
	defer cancel()
	body, err := c.get(rctx, feedURL, nil)
	if err != nil {
		return nil
	}
	// Try standard RSS 2.0 first
	var rss struct {
		Channel struct {
			Items []struct {
				Title   string `xml:"title"`
				Link    string `xml:"link"`
				Desc    string `xml:"description"`
				PubDate string `xml:"pubDate"`
			} `xml:"item"`
		} `xml:"channel"`
	}
	if xml.Unmarshal(body, &rss) == nil && len(rss.Channel.Items) > 0 {
		var out []Item
		for _, it := range rss.Channel.Items {
			t := cleanHTMLText(it.Title)
			if t == "" || isShoppingDealSpam(t) {
				continue
			}
			out = append(out, Item{
				Source:  sourceName,
				Region:  "global",
				Lang:    "en",
				Title:   t,
				URL:     strings.TrimSpace(it.Link),
				Snippet: truncate(cleanHTMLText(it.Desc), 180),
				Date:    formatFeedTime(it.PubDate),
			})
			if len(out) >= 18 {
				break
			}
		}
		return out
	}

	// Try Atom 1.0 (used by The Verge)
	var atom struct {
		Entries []struct {
			Title   string `xml:"title"`
			Summary string `xml:"summary"`
			Content string `xml:"content"`
			Updated string `xml:"updated"`
			Links   []struct {
				Href string `xml:"href,attr"`
				Rel  string `xml:"rel,attr"`
			} `xml:"link"`
		} `xml:"entry"`
	}
	if xml.Unmarshal(body, &atom) == nil && len(atom.Entries) > 0 {
		var out []Item
		for _, e := range atom.Entries {
			t := cleanHTMLText(e.Title)
			if t == "" || isShoppingDealSpam(t) {
				continue
			}
			href := ""
			for _, lk := range e.Links {
				if lk.Href != "" && (lk.Rel == "" || lk.Rel == "alternate") {
					href = lk.Href
					break
				}
			}
			snip := cleanHTMLText(e.Summary)
			if snip == "" {
				snip = cleanHTMLText(e.Content)
			}
			out = append(out, Item{
				Source:  sourceName,
				Region:  "global",
				Lang:    "en",
				Title:   t,
				URL:     strings.TrimSpace(href),
				Snippet: truncate(snip, 180),
				Date:    formatFeedTime(e.Updated),
			})
			if len(out) >= 18 {
				break
			}
		}
		return out
	}
	return nil
}

func isShoppingDealSpam(title string) bool {
	l := strings.ToLower(title)
	for _, kw := range []string{
		"save $", "% off", "promo code", "best deals", "lowest price", "gift card", "coupon",
		"black friday", "cyber monday", "gift guide", "buying guide", "fabulous nails",
	} {
		if strings.Contains(l, kw) {
			return true
		}
	}
	return false
}

// ArXivSearch queries international AI/CS/Science preprints on ArXiv.org.
func (c *Client) ArXivSearch(ctx context.Context, queryEN string, start int, max int) ([]Item, error) {
	if max <= 0 {
		max = 5
	}
	words := strings.Fields(queryEN)
	if len(words) > 3 {
		words = words[:3]
	}
	q := "cat:cs.AI"
	if len(words) > 0 {
		q = "all:" + strings.Join(words, "+AND+all:")
	}
	u := fmt.Sprintf("https://export.arxiv.org/api/query?search_query=%s&start=%d&max_results=%d&sortBy=submittedDate&sortOrder=descending",
		q, start, max)
	rctx, cancel := context.WithTimeout(ctx, 4500*time.Millisecond)
	defer cancel()
	body, err := c.get(rctx, u, nil)
	if err != nil {
		return nil, err
	}
	var feed struct {
		Entries []struct {
			ID        string `xml:"id"`
			Title     string `xml:"title"`
			Summary   string `xml:"summary"`
			Published string `xml:"published"`
		} `xml:"entry"`
	}
	if err := xml.Unmarshal(body, &feed); err != nil {
		return nil, err
	}
	var out []Item
	for _, e := range feed.Entries {
		t := strings.Join(strings.Fields(e.Title), " ")
		if t == "" {
			continue
		}
		sum := strings.Join(strings.Fields(e.Summary), " ")
		out = append(out, Item{
			Source:  "ArXiv Preprint",
			Region:  "paper",
			Lang:    "en",
			Title:   t,
			URL:     strings.TrimSpace(e.ID),
			Snippet: truncate(sum, 200),
			Date:    formatFeedTime(e.Published),
		})
	}
	return out, nil
}

// GitHubSearch discovers active global open-source repositories matching the topic.
func (c *Client) GitHubSearch(ctx context.Context, queryEN string, max int) ([]Item, error) {
	if max <= 0 {
		max = 4
	}
	words := strings.Fields(queryEN)
	if len(words) > 3 {
		words = words[:3]
	}
	q := strings.Join(words, " ")
	if q == "" {
		q = "llm agent"
	}
	u := fmt.Sprintf("https://api.github.com/search/repositories?q=%s+stars:>50&sort=updated&order=desc&per_page=%d",
		url.QueryEscape(q), max)
	rctx, cancel := context.WithTimeout(ctx, 4*time.Second)
	defer cancel()
	body, err := c.get(rctx, u, map[string]string{"Accept": "application/vnd.github+json"})
	if err != nil {
		return nil, err
	}
	var res struct {
		Items []struct {
			FullName    string `json:"full_name"`
			HTMLURL     string `json:"html_url"`
			Description string `json:"description"`
			Stars       int    `json:"stargazers_count"`
			Language    string `json:"language"`
			PushedAt    string `json:"pushed_at"`
		} `json:"items"`
	}
	if err := json.Unmarshal(body, &res); err != nil {
		return nil, err
	}
	var out []Item
	for _, r := range res.Items {
		if r.FullName == "" {
			continue
		}
		lang := r.Language
		if lang == "" {
			lang = "OpenSource"
		}
		out = append(out, Item{
			Source:  "GitHub",
			Region:  "paper",
			Lang:    "en",
			Title:   fmt.Sprintf("%s (★ %d · %s)", r.FullName, r.Stars, lang),
			URL:     r.HTMLURL,
			Snippet: truncate(r.Description, 180),
			Date:    formatFeedTime(r.PushedAt),
		})
	}
	return out, nil
}

// GlobalUnifiedSearch aggregates International (Google News US, HackerNews, The Verge, Ars Technica,
// ArXiv, GitHub, Google News Intl ZH) AND Domestic (Eastmoney time-sorted, Bing CN, ITHome, 36Kr, Sina Tech)
// concurrently and interleaves them so users always get comprehensive global + domestic intelligence.
func (c *Client) GlobalUnifiedSearch(ctx context.Context, rawTarget string, scope string, page int, limit int) ([]Item, TrackerSpec) {
	if limit <= 0 {
		limit = 24
	}
	if page < 1 {
		page = 1
	}
	spec := ParseTrackerGoal(rawTarget)
	if scope != "" && scope != "auto" {
		spec.SourceScope = scope
	}

	wantGlobal := spec.SourceScope == "all" || spec.SourceScope == "global"
	wantCN := spec.SourceScope == "all" || spec.SourceScope == "cn"
	wantPaper := spec.SourceScope == "all" || spec.SourceScope == "paper" || spec.SourceScope == "global"

	var (
		mu          sync.Mutex
		globalItems []Item
		cnItems     []Item
		paperItems  []Item
		wg          sync.WaitGroup
	)

	if wantGlobal {
		wg.Add(4)
		go func() {
			defer wg.Done()
			if r, err := c.GoogleNewsGlobalSearch(ctx, spec.QueryEN, limit/2+6); err == nil {
				mu.Lock()
				globalItems = append(globalItems, r...)
				mu.Unlock()
			}
		}()
		go func() {
			defer wg.Done()
			if r, err := c.HackerNewsSearch(ctx, spec.QueryEN, spec.IsBroadTech, page-1, 8); err == nil {
				mu.Lock()
				globalItems = append(globalItems, r...)
				mu.Unlock()
			}
		}()
		go func() {
			defer wg.Done()
			if r, err := c.GlobalTechCuratedFeeds(ctx, spec.QueryEN, spec.IsBroadTech, 8); err == nil {
				mu.Lock()
				globalItems = append(globalItems, r...)
				mu.Unlock()
			}
		}()
		go func() {
			defer wg.Done()
			if r, err := c.GoogleNewsInternationalZHSearch(ctx, spec.CleanTopic, 6); err == nil {
				mu.Lock()
				globalItems = append(globalItems, r...)
				mu.Unlock()
			}
		}()
	}

	if wantPaper && isTechOrResearchTopic(spec.CleanTopic, spec.QueryEN) {
		wg.Add(2)
		go func() {
			defer wg.Done()
			if r, err := c.ArXivSearch(ctx, spec.QueryEN, (page-1)*4, 4); err == nil {
				mu.Lock()
				paperItems = append(paperItems, r...)
				mu.Unlock()
			}
		}()
		go func() {
			defer wg.Done()
			if page == 1 {
				if r, err := c.GitHubSearch(ctx, spec.QueryEN, 3); err == nil {
					mu.Lock()
					paperItems = append(paperItems, r...)
					mu.Unlock()
				}
			}
		}()
	}

	if wantCN {
		wg.Add(2)
		go func() {
			defer wg.Done()
			if spec.IsBroadTech {
				if th, err := c.TechHeadlines(ctx, limit/2+8); err == nil {
					mu.Lock()
					cnItems = append(cnItems, th...)
					mu.Unlock()
				}
				return
			}
			if r, err := c.NewsSearchPage(ctx, spec.CleanTopic, spec.CleanTopic, page, limit/2+6); err == nil {
				mu.Lock()
				cnItems = append(cnItems, r...)
				mu.Unlock()
			}
		}()
		go func() {
			defer wg.Done()
			if r, err := c.BingCNNewsSearch(ctx, spec.CleanTopic, 8); err == nil {
				mu.Lock()
				cnItems = append(cnItems, r...)
				mu.Unlock()
			}
		}()
	}

	wg.Wait()

	sortByDate := func(arr []Item) {
		sort.SliceStable(arr, func(i, j int) bool { return arr[i].Date > arr[j].Date })
	}
	sortByDate(globalItems)
	sortByDate(cnItems)
	sortByDate(paperItems)

	// Balanced interleaving: [Global, CN, Global, CN, Paper, ...] so neither region starves the other!
	seen := map[string]bool{}
	var merged []Item
	pushUnique := func(it Item) bool {
		kUrl := strings.ToLower(strings.TrimSpace(it.URL))
		kTit := strings.ToLower(strings.TrimSpace(it.Title))
		if kTit == "" || seen[kTit] || (kUrl != "" && seen[kUrl]) {
			return false
		}
		seen[kTit] = true
		if kUrl != "" {
			seen[kUrl] = true
		}
		if it.Region == "" {
			if IsMostlyEnglish(it.Title) {
				it.Region = "global"
				it.Lang = "en"
			} else {
				it.Region = "cn"
				it.Lang = "zh"
			}
		}
		merged = append(merged, it)
		return true
	}

	gi, ci, pi := 0, 0, 0
	for len(merged) < limit && (gi < len(globalItems) || ci < len(cnItems) || pi < len(paperItems)) {
		for step := 0; step < 2 && gi < len(globalItems) && len(merged) < limit; gi++ {
			if pushUnique(globalItems[gi]) {
				step++
			}
		}
		for step := 0; step < 2 && ci < len(cnItems) && len(merged) < limit; ci++ {
			if pushUnique(cnItems[ci]) {
				step++
			}
		}
		if pi < len(paperItems) && len(merged) < limit {
			pushUnique(paperItems[pi])
			pi++
		}
	}

	return merged, spec
}

func isTechOrResearchTopic(zh, en string) bool {
	s := strings.ToLower(zh + " " + en)
	return containsAny(s, "ai", "model", "llm", "robot", "quantum", "battery", "chip", "semiconductor", "agent", "compute", "科技", "算法", "开源", "模型", "智能", "芯片", "电池", "物理", "生物")
}
