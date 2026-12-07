package knowledge

import (
	"context"
	"html"
	"regexp"
	"strings"
	"sync"
	"time"
)

type Article struct {
	SourceID    string   `json:"source_id,omitempty"`
	URL         string   `json:"url"`
	Title       string   `json:"title"`
	Source      string   `json:"source"`
	Lang        string   `json:"lang,omitempty"`
	PublishedAt string   `json:"published_at,omitempty"`
	FetchedAt   string   `json:"fetched_at,omitempty"`
	Summary     string   `json:"summary"`
	KeyPoints   []string `json:"key_points,omitempty"`
	Paragraphs  []string `json:"paragraphs"`
	Markdown    string   `json:"markdown"`
	WordCount   int      `json:"word_count"`
}

var (
	reStripNoise  = regexp.MustCompile(`(?is)<(script|style|noscript|svg|iframe|header|footer|nav|aside|form)[^>]*>.*?</(script|style|noscript|svg|iframe|header|footer|nav|aside|form)>`)
	reArtTitle    = regexp.MustCompile(`(?is)<title[^>]*>(.*?)</title>`)
	reH1          = regexp.MustCompile(`(?is)<h1[^>]*>(.*?)</h1>`)
	reParagraphs  = regexp.MustCompile(`(?is)<p[^>]*>(.*?)</p>`)
	rePublishTime = regexp.MustCompile(`(202\d[-年/]\d{1,2}[-月/]\d{1,2}日?(?:\s+\d{1,2}:\d{2})?)`)
	reMetricCue   = regexp.MustCompile(`(?i)(\d+(?:\.\d+)?(?:\s*%|\s*亿|\s*万|\s*倍|\s*元|\s*美元|\s*港元|B|K|M|\s*billion|\s*million)|发布|推出|突破|增长|回购|营收|净利|量产|开源|首发|预计|launch|release|announce|report|benchmark|model|revenue)`)

	artMu    sync.Mutex
	artCache = map[string]struct {
		at  time.Time
		art *Article
	}{}
)

func cloneArticle(a *Article) *Article {
	if a == nil {
		return nil
	}
	cp := *a
	if a.KeyPoints != nil {
		cp.KeyPoints = append([]string(nil), a.KeyPoints...)
	}
	if a.Paragraphs != nil {
		cp.Paragraphs = append([]string(nil), a.Paragraphs...)
	}
	return &cp
}

// ReadArticle fetches an external URL via SSRF-safe HTTP client and extracts clean bilingual
// paragraphs, summary, and key quantitative facts, returning a race-safe deep copy.
func (c *Client) ReadArticle(ctx context.Context, rawURL string) (*Article, error) {
	u := strings.TrimSpace(rawURL)
	artMu.Lock()
	if hit, ok := artCache[u]; ok && time.Since(hit.at) < 20*time.Minute {
		cp := cloneArticle(hit.art)
		artMu.Unlock()
		return cp, nil
	}
	if len(artCache) >= 128 {
		for k, v := range artCache {
			if time.Since(v.at) >= 20*time.Minute {
				delete(artCache, k)
			}
		}
	}
	artMu.Unlock()

	body, err := c.getSafeExternal(ctx, u, nil)
	if err != nil {
		return nil, err
	}
	raw := SanitizeUTF8(body)

	title := ""
	if m := reH1.FindStringSubmatch(raw); len(m) == 2 {
		t := cleanHTMLText(m[1])
		if len([]rune(t)) >= 4 && len([]rune(t)) <= 140 {
			title = t
		}
	}
	if title == "" {
		if m := reArtTitle.FindStringSubmatch(raw); len(m) == 2 {
			title = cleanHTMLText(m[1])
			for _, sep := range []string{" _ ", " - ", " | ", "_"} {
				if idx := strings.LastIndex(title, sep); idx > 10 {
					title = strings.TrimSpace(title[:idx])
					break
				}
			}
		}
	}

	pubTime := ""
	if m := rePublishTime.FindStringSubmatch(raw); len(m) >= 2 {
		pubTime = m[1]
	}

	cleaned := reStripNoise.ReplaceAllString(raw, "\n")
	pMatches := reParagraphs.FindAllStringSubmatch(cleaned, 120)

	var paras []string
	seen := map[string]bool{}
	boilerplate := []string{
		"版权所有", "免责声明", "未经授权", "打开APP", "扫码关注", "责任编辑", "股市有风险",
		"入市需谨慎", "违法和不良信息举报", "ICP备", "下载客户端", "延伸阅读", "特别声明",
		"All Rights Reserved", "Cookie Policy", "Terms of Service", "Subscribe to our newsletter",
	}

	for _, pm := range pMatches {
		txt := cleanHTMLText(html.UnescapeString(pm[1]))
		rLen := len([]rune(txt))
		wLen := len(strings.Fields(txt))
		if rLen < 18 && wLen < 8 {
			continue
		}
		skip := false
		for _, bp := range boilerplate {
			if strings.Contains(txt, bp) && rLen < 110 {
				skip = true
				break
			}
		}
		if skip || seen[txt] {
			continue
		}
		seen[txt] = true
		paras = append(paras, txt)
		if len(paras) >= 32 {
			break
		}
	}

	var keyPoints []string
	for _, p := range paras {
		for _, sent := range splitBilingualSentences(p) {
			rs := []rune(sent)
			if len(rs) < 20 || len(rs) > 220 {
				continue
			}
			if reMetricCue.MatchString(sent) {
				keyPoints = append(keyPoints, sent)
				if len(keyPoints) >= 4 {
					break
				}
			}
		}
		if len(keyPoints) >= 4 {
			break
		}
	}

	var mdBuf strings.Builder
	totalRunes := 0
	for _, p := range paras {
		totalRunes += len([]rune(p))
		mdBuf.WriteString(p + "\n\n")
	}
	mdText := strings.TrimSpace(mdBuf.String())

	summary := ""
	if len(paras) > 0 {
		summary = truncate(paras[0], 180)
		if len([]rune(summary)) < 65 && len(paras) > 1 {
			summary = truncate(paras[0]+" "+paras[1], 190)
		}
	}

	lang := "zh"
	if IsMostlyEnglish(title + " " + summary) {
		lang = "en"
	}

	art := &Article{
		SourceID:    StableSourceID(u),
		URL:         u,
		Title:       title,
		Source:      hostOf(u),
		Lang:        lang,
		PublishedAt: pubTime,
		FetchedAt:   time.Now().UTC().Format(time.RFC3339),
		Summary:     summary,
		KeyPoints:   keyPoints,
		Paragraphs:  paras,
		Markdown:    mdText,
		WordCount:   totalRunes,
	}

	if len(paras) > 0 {
		artMu.Lock()
		artCache[u] = struct {
			at  time.Time
			art *Article
		}{at: time.Now(), art: cloneArticle(art)}
		artMu.Unlock()
	}
	return art, nil
}

func splitBilingualSentences(p string) []string {
	var out []string
	var cur strings.Builder
	runes := []rune(p)
	for i, r := range runes {
		cur.WriteRune(r)
		isCjkEnd := r == '。' || r == '！' || r == '？' || r == '；'
		isEnEnd := (r == '.' || r == '!' || r == '?') && i+1 < len(runes) && runes[i+1] == ' ' && cur.Len() > 28
		if isCjkEnd || isEnEnd {
			s := strings.TrimSpace(cur.String())
			if s != "" {
				out = append(out, s)
			}
			cur.Reset()
		}
	}
	if s := strings.TrimSpace(cur.String()); s != "" {
		out = append(out, s)
	}
	return out
}
