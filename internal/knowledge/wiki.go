package knowledge

import (
	"context"
	"encoding/json"
	"net/url"
	"strconv"
	"strings"
	"time"
)

type WikiSummary struct {
	Title   string `json:"title"`
	Extract string `json:"extract"`
	URL     string `json:"url"`
}

const wikiUA = "XiaolingAssistant/5.0 (StepX NEO Personal Intelligence)"

func (c *Client) WikiSearch(ctx context.Context, q string, max int) ([]Item, error) {
	wctx, cancel := context.WithTimeout(ctx, 2500*time.Millisecond)
	defer cancel()
	host := "zh.wikipedia.org"
	region := "cn"
	lang := "zh"
	extra := "&uselang=zh-cn&variant=zh-cn"
	if IsMostlyEnglish(q) {
		host = "en.wikipedia.org"
		region = "global"
		lang = "en"
		extra = ""
	}
	su := "https://" + host + "/w/api.php?action=query&list=search&format=json&utf8=1" + extra + "&srlimit=" + strconv.Itoa(max) + "&srsearch=" + url.QueryEscape(q)
	body, err := c.get(wctx, su, map[string]string{"User-Agent": wikiUA})
	if err != nil {
		return nil, err
	}
	var sr struct {
		Query struct {
			Search []struct {
				Title   string `json:"title"`
				Snippet string `json:"snippet"`
			} `json:"search"`
		} `json:"query"`
	}
	if err := json.Unmarshal(body, &sr); err != nil {
		return nil, err
	}
	var out []Item
	for i, s := range sr.Query.Search {
		snip := cleanHTMLText(s.Snippet)
		if i < 2 {
			if sum, err := c.wikiSummaryHost(wctx, host, s.Title); err == nil && sum != nil && sum.Extract != "" {
				snip = sum.Extract
			}
		}
		out = append(out, Item{
			Source:  "Wikipedia",
			Region:  region,
			Lang:    lang,
			Title:   s.Title,
			URL:     "https://" + strings.Replace(host, ".wikipedia", ".m.wikipedia", 1) + "/wiki/" + url.PathEscape(s.Title),
			Snippet: snip,
		})
	}
	return out, nil
}

func (c *Client) WikiLookup(ctx context.Context, term string) (*WikiSummary, error) {
	return c.WikiLookupWith(ctx, term, nil)
}

// WikiLookupWith bounds Wikipedia network wait to 2.2s so slow international links never stall fast turns.
func (c *Client) WikiLookupWith(ctx context.Context, term string, cues []string) (*WikiSummary, error) {
	term = strings.TrimSpace(term)
	if term == "" {
		return nil, nil
	}
	wctx, cancel := context.WithTimeout(ctx, 2200*time.Millisecond)
	defer cancel()

	host := "zh.wikipedia.org"
	if IsMostlyEnglish(term) {
		host = "en.wikipedia.org"
	}
	su := "https://" + host + "/w/api.php?action=query&list=search&format=json&utf8=1&srlimit=3&srsearch=" + url.QueryEscape(term)
	body, err := c.get(wctx, su, map[string]string{"User-Agent": wikiUA})
	if err != nil {
		return nil, err
	}
	var sr struct {
		Query struct {
			Search []struct {
				Title string `json:"title"`
			} `json:"search"`
		} `json:"query"`
	}
	if err := json.Unmarshal(body, &sr); err != nil {
		return nil, err
	}
	for i, s := range sr.Query.Search {
		if i >= 2 {
			break
		}
		sum, err := c.wikiSummaryHost(wctx, host, s.Title)
		if err != nil || sum == nil || sum.Extract == "" {
			continue
		}
		if IsRelevantLoose(sum.Title+" "+sum.Extract, term) {
			if len(cues) > 0 && !containsAny(sum.Extract, cues...) {
				continue
			}
			return sum, nil
		}
	}
	return nil, nil
}

func (c *Client) wikiSummaryHost(ctx context.Context, host, title string) (*WikiSummary, error) {
	u := "https://" + host + "/api/rest_v1/page/summary/" + url.PathEscape(title)
	body, err := c.get(ctx, u, map[string]string{"Accept-Language": "zh-CN,zh;q=0.9,en;q=0.8", "User-Agent": wikiUA})
	if err != nil {
		return nil, err
	}
	var r struct {
		Type        string `json:"type"`
		Title       string `json:"title"`
		Extract     string `json:"extract"`
		ContentURLs struct {
			Mobile struct {
				Page string `json:"page"`
			} `json:"mobile"`
		} `json:"content_urls"`
	}
	if err := json.Unmarshal(body, &r); err != nil {
		return nil, err
	}
	if r.Type == "disambiguation" {
		return nil, nil
	}
	return &WikiSummary{Title: r.Title, Extract: strings.TrimSpace(r.Extract), URL: r.ContentURLs.Mobile.Page}, nil
}
