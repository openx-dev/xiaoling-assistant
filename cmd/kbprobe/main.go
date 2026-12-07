package main

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"time"

	"musegrok-local-linux/internal/knowledge"
)

func dump(label string, v any, err error) {
	b, _ := json.MarshalIndent(v, "", "  ")
	s := string(b)
	if len(s) > 1500 {
		s = s[:1500] + "..."
	}
	fmt.Printf("=== %s err=%v\n%s\n", label, err, s)
}

func main() {
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	c := knowledge.NewClient()
	term := "环旭电子"
	if len(os.Args) > 1 {
		term = os.Args[1]
	}
	sec, err := c.ResolveSecurity(ctx, term)
	dump("security", sec, err)
	if sec != nil {
		q, err := c.GetQuote(ctx, sec.Symbol)
		dump("quote", q, err)
		bars, err := c.GetDailyBars(ctx, sec.Symbol, 250)
		fmt.Println("bars", len(bars), err)
		dump("trend", knowledge.ComputeTrend(bars), nil)
	}
	n, err := c.NewsSearch(ctx, term, 5)
	dump("news", n, err)
	w, err := c.WikiLookup(ctx, term)
	dump("wiki", w, err)
	web, err := c.WebSearch(ctx, term, 5)
	dump("web", web, err)
	wt, err := c.GetWeather(ctx, "上海")
	dump("weather", wt, err)
}
