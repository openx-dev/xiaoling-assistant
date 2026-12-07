package knowledge

import (
	"context"
	"errors"
	"html"
	"net/url"
	"regexp"
	"strings"
	"sync"
	"time"
)

var (
	reDDGTitle   = regexp.MustCompile(`(?s)class="result__a"[^>]*href="([^"]+)"[^>]*>(.*?)</a>`)
	reDDGSnippet = regexp.MustCompile(`(?s)class="result__snippet"[^>]*>(.*?)</a>`)
	reSoResult   = regexp.MustCompile(`(?s)<a class=alink\s+href="([^"]+)"[^>]*>\s*<h3 class="res-title">(.*?)</h3>(.*?)</a>`)
	reSoSummary  = regexp.MustCompile(`(?s)class="[^"]*summary[^"]*"[^>]*>(.*?)</p>`)
	reTags       = regexp.MustCompile(`(?s)<[^>]+>`)
)

var errChallenged = errors.New("search provider is rate limiting")

type searchCacheEntry struct {
	at    time.Time
	items []Item
}

var (
	searchMu      sync.Mutex
	searchCache   = map[string]searchCacheEntry{}
	providerPause = map[string]time.Time{}
)

func cleanHTMLText(s string) string {
	s = reTags.ReplaceAllString(s, "")
	s = html.UnescapeString(s)
	return strings.Join(strings.Fields(s), " ")
}

// WebSearch combines global Google News / HackerNews / Wikipedia with domestic 360 search,
// bounded by a 128-entry TTL cache so memory never grows unboundedly.
func (c *Client) WebSearch(ctx context.Context, query string, max int) ([]Item, error) {
	if max <= 0 {
		max = 10
	}
	key := strings.ToLower(strings.TrimSpace(query))
	searchMu.Lock()
	if e, ok := searchCache[key]; ok && time.Since(e.at) < 10*time.Minute {
		cp := make([]Item, len(e.items))
		copy(cp, e.items)
		searchMu.Unlock()
		return capItems(cp, max), nil
	}
	if len(searchCache) >= 128 {
		for k, v := range searchCache {
			if time.Since(v.at) >= 10*time.Minute {
				delete(searchCache, k)
			}
		}
	}
	searchMu.Unlock()

	_, enQ := ExpandBilingualQuery(query)
	var (
		mu      sync.Mutex
		cnRes   []Item
		globRes []Item
		wg      sync.WaitGroup
		lastErr error
	)

	wg.Add(2)
	go func() {
		defer wg.Done()
		searchMu.Lock()
		until := providerPause["so360"]
		searchMu.Unlock()
		if time.Now().Before(until) {
			return
		}
		items, err := c.search360(ctx, query)
		if errors.Is(err, errChallenged) {
			searchMu.Lock()
			providerPause["so360"] = time.Now().Add(10 * time.Minute)
			searchMu.Unlock()
			return
		}
		if err != nil {
			mu.Lock()
			lastErr = err
			mu.Unlock()
			return
		}
		mu.Lock()
		cnRes = items
		mu.Unlock()
	}()
	go func() {
		defer wg.Done()
		if gItems, err := c.GoogleNewsGlobalSearch(ctx, enQ, 8); err == nil && len(gItems) > 0 {
			mu.Lock()
			globRes = append(globRes, gItems...)
			mu.Unlock()
		}
	}()
	wg.Wait()

	var combined []Item
	seen := map[string]bool{}
	gi, ci := 0, 0
	for len(combined) < 24 && (gi < len(globRes) || ci < len(cnRes)) {
		if ci < len(cnRes) {
			u := cnRes[ci].URL
			if u != "" && !seen[u] {
				seen[u] = true
				combined = append(combined, cnRes[ci])
			}
			ci++
		}
		if gi < len(globRes) {
			u := globRes[gi].URL
			if u != "" && !seen[u] {
				seen[u] = true
				combined = append(combined, globRes[gi])
			}
			gi++
		}
	}

	if len(combined) == 0 {
		if wikiItems, err := c.WikiSearch(ctx, query, 6); err == nil && len(wikiItems) > 0 {
			combined = wikiItems
		}
	}
	if len(combined) > 0 {
		searchMu.Lock()
		searchCache[key] = searchCacheEntry{at: time.Now(), items: combined}
		searchMu.Unlock()
		return capItems(combined, max), nil
	}
	return nil, lastErr
}

func capItems(items []Item, max int) []Item {
	if len(items) > max {
		return items[:max]
	}
	return items
}

func looksChallenged(page string) bool {
	ok, _ := ClassifyWebChallenge(page)
	return ok
}

// ClassifyWebChallenge detects anti-bot challenges, CAPTCHAs, MFA prompts, or login walls
// so callers NEVER attempt to bypass them and can instead transition to WAIT_EXTERNAL Human Takeover (VM-03).
func ClassifyWebChallenge(page string) (bool, string) {
	low := strings.ToLower(page)
	switch {
	case strings.Contains(low, "cf-turnstile") || strings.Contains(low, "recaptcha") || strings.Contains(low, "hcaptcha") || strings.Contains(low, "captcha") || strings.Contains(page, "请输入验证码") || strings.Contains(page, "人机验证") || strings.Contains(page, "安全验证"):
		return true, "CAPTCHA_OR_HUMAN_CHECK"
	case strings.Contains(low, "two-factor") || strings.Contains(low, "2fa") || strings.Contains(page, "二次验证") || strings.Contains(page, "动态口令") || strings.Contains(page, "短信验证码"):
		return true, "MFA_REQUIRED"
	case strings.Contains(page, "请先登录") || strings.Contains(page, "扫码登录") || (strings.Contains(low, "sign in to continue") && len(page) < 12000):
		return true, "LOGIN_REQUIRED"
	case strings.Contains(low, "anomaly") || strings.Contains(page, "访问异常") || strings.Contains(low, "rate limit"):
		return true, "RATE_LIMITED_OR_BLOCKED"
	}
	return false, ""
}

func (c *Client) search360(ctx context.Context, query string) ([]Item, error) {
	body, err := c.get(ctx, "https://m.so.com/s?q="+url.QueryEscape(query), nil)
	if err != nil {
		return nil, err
	}
	page := string(body)
	if len(page) < 3000 && looksChallenged(page) {
		return nil, errChallenged
	}
	var out []Item
	seen := map[string]bool{}
	for _, m := range reSoResult.FindAllStringSubmatch(page, 24) {
		link := decodeParam(m[1], "u")
		if link == "" || seen[link] || strings.Contains(link, "so.com/s?") {
			continue
		}
		seen[link] = true
		it := Item{Source: hostOf(link), Region: "cn", Lang: "zh", Title: cleanHTMLText(m[2]), URL: link}
		if sm := reSoSummary.FindStringSubmatch(m[3]); len(sm) == 2 {
			it.Snippet = cleanHTMLText(sm[1])
		}
		if it.Title == "" {
			continue
		}
		out = append(out, it)
	}
	if len(out) == 0 && looksChallenged(page) {
		return nil, errChallenged
	}
	return out, nil
}

func (c *Client) searchDDG(ctx context.Context, query string) ([]Item, error) {
	body, err := c.get(ctx, "https://html.duckduckgo.com/html/?kl=cn-zh&q="+url.QueryEscape(query), nil)
	if err != nil {
		return nil, err
	}
	page := string(body)
	if looksChallenged(page) && !strings.Contains(page, "result__a") {
		return nil, errChallenged
	}
	chunks := strings.Split(page, `class="result results_links`)
	var out []Item
	seen := map[string]bool{}
	for i, ch := range chunks {
		if i == 0 || strings.Contains(ch[:min(len(ch), 200)], "result--ad") {
			continue
		}
		m := reDDGTitle.FindStringSubmatch(ch)
		if len(m) < 3 {
			continue
		}
		link := decodeParam(m[1], "uddg")
		if link == "" || seen[link] || strings.Contains(link, "duckduckgo.com/y.js") {
			continue
		}
		seen[link] = true
		it := Item{Source: hostOf(link), Region: "global", Title: cleanHTMLText(m[2]), URL: link}
		if sm := reDDGSnippet.FindStringSubmatch(ch); len(sm) == 2 {
			it.Snippet = cleanHTMLText(sm[1])
		}
		out = append(out, it)
	}
	return out, nil
}

func decodeParam(raw, param string) string {
	raw = html.UnescapeString(raw)
	if strings.HasPrefix(raw, "//") {
		raw = "https:" + raw
	}
	pu, err := url.Parse(raw)
	if err != nil {
		return ""
	}
	if target := pu.Query().Get(param); target != "" {
		return target
	}
	if pu.Scheme == "http" || pu.Scheme == "https" {
		return raw
	}
	return ""
}

func hostOf(link string) string {
	pu, err := url.Parse(link)
	if err != nil {
		return "Web"
	}
	h := strings.TrimPrefix(pu.Hostname(), "www.")
	if h == "" {
		return "Web"
	}
	return h
}

func min(a, b int) int {
	if a < b {
		return a
	}
	return b
}
