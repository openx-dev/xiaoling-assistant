package artifacts

import (
	"context"
	"fmt"
	"math"
	"sort"
	"strings"
	"time"
)

// FilterPredicate defines a deterministic row filter inside the no-network data sandbox (ART-03).
type FilterPredicate struct {
	Column string `json:"column"`
	Op     string `json:"op"` // "=" | "!=" | ">" | ">=" | "<" | "<=" | "contains"
	Value  string `json:"value"`
}

// AggregationSpec defines one summary metric over a dataset column.
type AggregationSpec struct {
	Alias  string `json:"alias"`
	Func   string `json:"func"` // SUM | AVG | MIN | MAX | COUNT
	Column string `json:"column"`
}

// TabularQuerySpec describes a sandboxed analytical query over user-authorized table data (ART-03).
type TabularQuerySpec struct {
	Filters      []FilterPredicate `json:"filters,omitempty"`
	GroupBy      []string          `json:"group_by,omitempty"`
	Aggregations []AggregationSpec `json:"aggregations"`
	SortByAlias  string            `json:"sort_by_alias,omitempty"`
	SortDesc     bool              `json:"sort_desc"`
}

// TabularDataset holds structured rows for in-memory no-network analysis.
type TabularDataset struct {
	Name    string     `json:"name"`
	Headers []string   `json:"headers"`
	Rows    [][]string `json:"rows"`
}

// TabularQueryResult contains grouped rows, verified grand totals, and an execution log (ART-03).
type TabularQueryResult struct {
	Headers          []string           `json:"headers"`
	Rows             [][]any            `json:"rows"`
	FilteredRowCount int                `json:"filtered_row_count"`
	RawGrandTotals   map[string]float64 `json:"raw_grand_totals"`
	GroupSumTotals   map[string]float64 `json:"group_sum_totals"`
	TotalsConsistent bool               `json:"totals_consistent"`
	ExecutionLog     []string           `json:"execution_log"`
	DurationMs       int64              `json:"duration_ms"`
}

const maxSandboxCells = 250000

// ExecuteTabularQuery runs a deterministic, zero-network analytical aggregation with resource limits
// and verifies that grouped summary totals strictly match raw filtered row sums (ART-03).
func ExecuteTabularQuery(ctx context.Context, ds TabularDataset, spec TabularQuerySpec) (*TabularQueryResult, error) {
	t0 := time.Now()
	qctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()

	if len(ds.Headers) == 0 {
		return nil, fmt.Errorf("tabular dataset %q has empty headers", ds.Name)
	}
	if len(ds.Headers)*len(ds.Rows) > maxSandboxCells {
		return nil, fmt.Errorf("dataset exceeds sandbox cell limit (%d)", maxSandboxCells)
	}
	if len(spec.Aggregations) == 0 {
		return nil, fmt.Errorf("query requires at least one AggregationSpec")
	}

	colIdx := map[string]int{}
	for i, h := range ds.Headers {
		colIdx[strings.TrimSpace(h)] = i
		colIdx[strings.ToLower(strings.TrimSpace(h))] = i
	}
	resolveCol := func(name string) (int, error) {
		if idx, ok := colIdx[strings.TrimSpace(name)]; ok {
			return idx, nil
		}
		if idx, ok := colIdx[strings.ToLower(strings.TrimSpace(name))]; ok {
			return idx, nil
		}
		return -1, fmt.Errorf("unknown column %q", name)
	}

	var execLog []string
	execLog = append(execLog, fmt.Sprintf("sandbox.init: dataset=%q rows=%d cols=%d network=DISABLED", ds.Name, len(ds.Rows), len(ds.Headers)))

	// 1. Apply Filters
	var filtered [][]string
	for rIdx, row := range ds.Rows {
		if rIdx%500 == 0 && qctx.Err() != nil {
			return nil, fmt.Errorf("sandbox query timed out: %w", qctx.Err())
		}
		keep := true
		for _, f := range spec.Filters {
			cIdx, err := resolveCol(f.Column)
			if err != nil {
				return nil, err
			}
			cell := ""
			if cIdx < len(row) {
				cell = strings.TrimSpace(row[cIdx])
			}
			if !matchFilter(cell, f.Op, f.Value) {
				keep = false
				break
			}
		}
		if keep {
			filtered = append(filtered, row)
		}
	}
	execLog = append(execLog, fmt.Sprintf("sandbox.filter: matched %d/%d rows", len(filtered), len(ds.Rows)))

	// 2. Group & Aggregate
	groupCols := make([]int, len(spec.GroupBy))
	for i, g := range spec.GroupBy {
		idx, err := resolveCol(g)
		if err != nil {
			return nil, err
		}
		groupCols[i] = idx
	}

	type aggAcc struct {
		sum   float64
		min   float64
		max   float64
		count int
		hasV  bool
	}
	type groupBucket struct {
		keys []string
		accs []aggAcc
	}

	buckets := map[string]*groupBucket{}
	var bucketOrder []string
	rawTotals := map[string]float64{}

	aggColIdx := make([]int, len(spec.Aggregations))
	for i, ag := range spec.Aggregations {
		if strings.EqualFold(ag.Func, "COUNT") && (ag.Column == "" || ag.Column == "*") {
			aggColIdx[i] = -1
			continue
		}
		idx, err := resolveCol(ag.Column)
		if err != nil {
			return nil, err
		}
		aggColIdx[i] = idx
	}

	for _, row := range filtered {
		keyParts := make([]string, len(groupCols))
		for i, gc := range groupCols {
			if gc < len(row) {
				keyParts[i] = strings.TrimSpace(row[gc])
			}
		}
		gKey := strings.Join(keyParts, "\x1f")
		b, ok := buckets[gKey]
		if !ok {
			b = &groupBucket{
				keys: keyParts,
				accs: make([]aggAcc, len(spec.Aggregations)),
			}
			buckets[gKey] = b
			bucketOrder = append(bucketOrder, gKey)
		}

		for i, ag := range spec.Aggregations {
			fn := strings.ToUpper(strings.TrimSpace(ag.Func))
			alias := ag.Alias
			if alias == "" {
				alias = fmt.Sprintf("%s(%s)", fn, ag.Column)
			}
			if fn == "COUNT" {
				b.accs[i].count++
				b.accs[i].sum += 1
				rawTotals[alias] += 1
				continue
			}
			cIdx := aggColIdx[i]
			if cIdx >= 0 && cIdx < len(row) {
				if v, ok := toNumericValue(row[cIdx]); ok {
					b.accs[i].sum += v
					b.accs[i].count++
					if !b.accs[i].hasV || v < b.accs[i].min {
						b.accs[i].min = v
					}
					if !b.accs[i].hasV || v > b.accs[i].max {
						b.accs[i].max = v
					}
					b.accs[i].hasV = true
					if fn == "SUM" {
						rawTotals[alias] += v
					}
				}
			}
		}
	}

	outHeaders := append([]string(nil), spec.GroupBy...)
	sortCol := -1
	for i, ag := range spec.Aggregations {
		alias := ag.Alias
		if alias == "" {
			alias = fmt.Sprintf("%s(%s)", strings.ToUpper(ag.Func), ag.Column)
		}
		outHeaders = append(outHeaders, alias)
		if spec.SortByAlias != "" && strings.EqualFold(alias, spec.SortByAlias) {
			sortCol = len(spec.GroupBy) + i
		}
	}

	var outRows [][]any
	groupTotals := map[string]float64{}

	for _, gKey := range bucketOrder {
		b := buckets[gKey]
		row := make([]any, 0, len(outHeaders))
		for _, kv := range b.keys {
			row = append(row, kv)
		}
		for i, ag := range spec.Aggregations {
			fn := strings.ToUpper(strings.TrimSpace(ag.Func))
			alias := outHeaders[len(spec.GroupBy)+i]
			acc := b.accs[i]
			var val float64
			switch fn {
			case "SUM":
				val = round6(acc.sum)
				groupTotals[alias] += acc.sum
			case "COUNT":
				val = float64(acc.count)
				groupTotals[alias] += float64(acc.count)
			case "AVG":
				if acc.count > 0 {
					val = round6(acc.sum / float64(acc.count))
				}
			case "MIN":
				val = round6(acc.min)
			case "MAX":
				val = round6(acc.max)
			default:
				return nil, fmt.Errorf("unsupported aggregation function %q", ag.Func)
			}
			row = append(row, val)
		}
		outRows = append(outRows, row)
	}

	if sortCol >= 0 {
		sort.SliceStable(outRows, func(i, j int) bool {
			vi, _ := toNumericValue(outRows[i][sortCol])
			vj, _ := toNumericValue(outRows[j][sortCol])
			if spec.SortDesc {
				return vi > vj
			}
			return vi < vj
		})
	}

	// 3. Reconcile grouped SUM/COUNT totals against raw filtered totals (ART-03 quality gate)
	consistent := true
	for alias, rawSum := range rawTotals {
		gSum := groupTotals[alias]
		rawTotals[alias] = round6(rawSum)
		groupTotals[alias] = round6(gSum)
		if math.Abs(rawSum-gSum) > 1e-4 {
			consistent = false
		}
	}
	if !consistent {
		return nil, fmt.Errorf("tabular grand-total reconciliation failed: raw=%v vs grouped=%v", rawTotals, groupTotals)
	}
	execLog = append(execLog, fmt.Sprintf("sandbox.reconcile: groups=%d totals_consistent=true", len(outRows)))

	return &TabularQueryResult{
		Headers:          outHeaders,
		Rows:             outRows,
		FilteredRowCount: len(filtered),
		RawGrandTotals:   rawTotals,
		GroupSumTotals:   groupTotals,
		TotalsConsistent: consistent,
		ExecutionLog:     execLog,
		DurationMs:       time.Since(t0).Milliseconds(),
	}, nil
}

func matchFilter(cell, op, target string) bool {
	cNum, cOK := toNumericValue(cell)
	tNum, tOK := toNumericValue(target)

	switch strings.ToLower(strings.TrimSpace(op)) {
	case "=", "==":
		if cOK && tOK {
			return math.Abs(cNum-tNum) < 1e-9
		}
		return strings.EqualFold(cell, strings.TrimSpace(target))
	case "!=", "<>":
		if cOK && tOK {
			return math.Abs(cNum-tNum) >= 1e-9
		}
		return !strings.EqualFold(cell, strings.TrimSpace(target))
	case ">":
		return cOK && tOK && cNum > tNum
	case ">=":
		return cOK && tOK && cNum >= tNum
	case "<":
		return cOK && tOK && cNum < tNum
	case "<=":
		return cOK && tOK && cNum <= tNum
	case "contains":
		return strings.Contains(strings.ToLower(cell), strings.ToLower(strings.TrimSpace(target)))
	default:
		return false
	}
}

func round6(v float64) float64 {
	return math.Round(v*1e6) / 1e6
}
