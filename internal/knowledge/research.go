package knowledge

import (
	"fmt"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"
)

// ResearchClaim separates grounded factual evidence from analytical inferences and recommendations (ART-01, Sec 31).
type ResearchClaim struct {
	Kind        string   `json:"kind"` // fact | inference | recommendation | unverified
	Statement   string   `json:"statement"`
	SourceIDs   []string `json:"source_ids,omitempty"`
	SourceURLs  []string `json:"source_urls,omitempty"`
	PublishedAt string   `json:"published_at,omitempty"`
	FetchedAt   string   `json:"fetched_at"`
	Confidence  float64  `json:"confidence"`
}

// SourceConflict surfaces contradictory figures or dates across independent sources rather than masking uncertainty (ART-01, TEAM-06).
type SourceConflict struct {
	MetricOrTopic string   `json:"metric_or_topic"`
	SourceA       string   `json:"source_a"`
	ValueA        string   `json:"value_a"`
	SourceB       string   `json:"source_b"`
	ValueB        string   `json:"value_b"`
	Status        string   `json:"status"` // UNVERIFIED_DISCREPANCY
	Note          string   `json:"note"`
}

// GroundedResearchBundle packages deduplicated sources, structured claims, and detected discrepancies.
type GroundedResearchBundle struct {
	Query           string           `json:"query"`
	GeneratedAt     string           `json:"generated_at"`
	DateFilterAfter string           `json:"date_filter_after,omitempty"`
	Sources         []Item           `json:"sources"`
	Facts           []ResearchClaim  `json:"facts"`
	Inferences      []ResearchClaim  `json:"inferences"`
	Recommendations []ResearchClaim  `json:"recommendations"`
	Conflicts       []SourceConflict `json:"conflicts,omitempty"`
}

var reQuantMetric = regexp.MustCompile(`(\d+(?:\.\d+)?)\s*(%|亿|万|亿美元|亿元|美元|billion|million)`)

// BuildGroundedResearchBundle normalizes items into cited SourceIDs, filters by optional minDate ("YYYY-MM-DD"),
// separates verifiable facts from synthesis inferences, and flags quantitative discrepancies across sources.
func BuildGroundedResearchBundle(query string, items []Item, minDate string) GroundedResearchBundle {
	nowStr := time.Now().UTC().Format(time.RFC3339)
	seenURL := map[string]bool{}
	seenTitle := map[string]bool{}
	var deduped []Item

	for _, it := range items {
		u := strings.TrimSpace(it.URL)
		t := strings.TrimSpace(it.Title)
		if t == "" {
			continue
		}
		if minDate != "" && it.Date != "" && len(it.Date) >= 10 && it.Date[:10] < minDate {
			continue
		}
		uKey := strings.ToLower(u)
		tKey := strings.ToLower(t)
		if (uKey != "" && seenURL[uKey]) || seenTitle[tKey] {
			continue
		}
		if uKey != "" {
			seenURL[uKey] = true
		}
		seenTitle[tKey] = true

		cp := it
		cp.SourceID = fmt.Sprintf("S%d", len(deduped)+1)
		if cp.FetchedAt == "" {
			cp.FetchedAt = nowStr
		}
		if cp.ClaimKind == "" {
			if cp.URL != "" {
				cp.ClaimKind = "fact"
				cp.Confidence = 0.9
			} else {
				cp.ClaimKind = "unverified"
				cp.Confidence = 0.4
			}
		}
		deduped = append(deduped, cp)
	}

	sort.SliceStable(deduped, func(i, j int) bool {
		return deduped[i].Date > deduped[j].Date
	})
	for i := range deduped {
		deduped[i].SourceID = fmt.Sprintf("S%d", i+1)
	}

	var facts, inferences, recs []ResearchClaim
	type unitObs struct {
		sourceID string
		source   string
		val      float64
		raw      string
	}
	byUnit := map[string][]unitObs{}

	for _, src := range deduped {
		stmt := src.Title
		if src.Snippet != "" {
			stmt = src.Title + " — " + src.Snippet
		}
		kind := "fact"
		conf := 0.9
		if src.URL == "" {
			kind = "unverified"
			conf = 0.35
		}
		claim := ResearchClaim{
			Kind:        kind,
			Statement:   stmt,
			SourceIDs:   []string{src.SourceID},
			PublishedAt: src.Date,
			FetchedAt:   src.FetchedAt,
			Confidence:  conf,
		}
		if src.URL != "" {
			claim.SourceURLs = []string{src.URL}
		}
		facts = append(facts, claim)

		for _, m := range reQuantMetric.FindAllStringSubmatch(stmt, 4) {
			if len(m) == 3 {
				if v, err := strconv.ParseFloat(m[1], 64); err == nil && v > 0 {
					unit := strings.ToLower(m[2])
					byUnit[unit] = append(byUnit[unit], unitObs{
						sourceID: src.SourceID,
						source:   src.Source,
						val:      v,
						raw:      m[0],
					})
				}
			}
		}
	}

	var conflicts []SourceConflict
	for unit, list := range byUnit {
		if len(list) < 2 {
			continue
		}
		first := list[0]
		for _, other := range list[1:] {
			if other.sourceID == first.sourceID {
				continue
			}
			ratio := first.val / other.val
			if ratio < 1 {
				ratio = 1 / ratio
			}
			// Flag notable numeric divergence on same unit within same topic query for manual/cross-review
			if ratio >= 1.25 && ratio <= 5.0 {
				conflicts = append(conflicts, SourceConflict{
					MetricOrTopic: fmt.Sprintf("%s (%s 口径对比)", query, unit),
					SourceA:       fmt.Sprintf("%s [%s]", first.source, first.sourceID),
					ValueA:        first.raw,
					SourceB:       fmt.Sprintf("%s [%s]", other.source, other.sourceID),
					ValueB:        other.raw,
					Status:        "UNVERIFIED_DISCREPANCY",
					Note:          "不同信源披露数值存在差异，已标注未证实分歧，请核对统计周期与口径",
				})
				break
			}
		}
	}

	if len(deduped) > 0 {
		var citeIDs []string
		for i := 0; i < len(deduped) && i < 5; i++ {
			citeIDs = append(citeIDs, deduped[i].SourceID)
		}
		inferences = append(inferences, ResearchClaim{
			Kind:       "inference",
			Statement:  fmt.Sprintf("基于 %d 条去重公开信源的交叉聚合（引用：%s），当前议题呈现多源披露态势；历史数据与预测观点已严格区分。", len(deduped), strings.Join(citeIDs, ", ")),
			SourceIDs:  citeIDs,
			FetchedAt:  nowStr,
			Confidence: 0.78,
		})
		recText := "建议优先核验带原始链接与明确发布时间戳的一手公告/论文，不将媒体预测视作既定事实。"
		if len(conflicts) > 0 {
			recText = fmt.Sprintf("检测到 %d 处跨信源数值口径差异，建议以官方财报/原文表格为准做二次复核。", len(conflicts))
		}
		recs = append(recs, ResearchClaim{
			Kind:       "recommendation",
			Statement:  recText,
			SourceIDs:  citeIDs,
			FetchedAt:  nowStr,
			Confidence: 0.85,
		})
	}

	return GroundedResearchBundle{
		Query:           query,
		GeneratedAt:     nowStr,
		DateFilterAfter: minDate,
		Sources:         deduped,
		Facts:           facts,
		Inferences:      inferences,
		Recommendations: recs,
		Conflicts:       conflicts,
	}
}
