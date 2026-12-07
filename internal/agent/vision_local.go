package agent

import (
	"bytes"
	"encoding/base64"
	"fmt"
	"image"
	_ "image/gif"
	_ "image/jpeg"
	_ "image/png"
	"math"
	"sort"
	"strings"
)

// AnalyzeImageBase64 decodes an uploaded PNG/JPEG/GIF image purely on-device using Go's stdlib
// and produces a concise structured visual telemetry report (dimensions, aspect ratio, brightness,
// dominant color palette, and 5-zone spatial color layout) so on-device text/reasoning channels
// such as StepX NEO's built-in @agentbus (deepseek-v4.1-flash-adaptive) have accurate pixel facts.
func AnalyzeImageBase64(b64 string) string {
	clean := strings.TrimSpace(b64)
	if clean == "" {
		return ""
	}
	if idx := strings.Index(clean, ","); idx >= 0 && strings.HasPrefix(clean, "data:") {
		clean = clean[idx+1:]
	}
	raw, err := base64.StdEncoding.DecodeString(clean)
	if err != nil || len(raw) == 0 {
		raw, err = base64.RawStdEncoding.DecodeString(clean)
		if err != nil || len(raw) == 0 {
			return ""
		}
	}

	img, format, err := image.Decode(bytes.NewReader(raw))
	if err != nil || img == nil {
		return fmt.Sprintf("【端侧图像数据】大小 %d 字节（非标准 PNG/JPEG/GIF 位图格式）", len(raw))
	}

	b := img.Bounds()
	w, h := b.Dx(), b.Dy()
	if w <= 0 || h <= 0 {
		return ""
	}

	stepX := max(1, w/48)
	stepY := max(1, h/48)

	counts := make(map[string]int)
	hexSample := make(map[string]string)
	var sumLuma float64
	total := 0

	for y := b.Min.Y; y < b.Max.Y; y += stepY {
		for x := b.Min.X; x < b.Max.X; x += stepX {
			r16, g16, b16, a16 := img.At(x, y).RGBA()
			if a16 < 4096 {
				counts["透明"]++
				hexSample["透明"] = "transparent"
				total++
				continue
			}
			r, g, bl := int(r16>>8), int(g16>>8), int(b16>>8)
			name := classifyColorZH(r, g, bl)
			counts[name]++
			if _, ok := hexSample[name]; !ok {
				hexSample[name] = fmt.Sprintf("#%02X%02X%02X", r, g, bl)
			}
			sumLuma += 0.299*float64(r) + 0.587*float64(g) + 0.114*float64(bl)
			total++
		}
	}
	if total == 0 {
		return ""
	}

	type kv struct {
		name string
		cnt  int
	}
	var palette []kv
	for k, v := range counts {
		palette = append(palette, kv{k, v})
	}
	sort.Slice(palette, func(i, j int) bool { return palette[i].cnt > palette[j].cnt })

	var palParts []string
	for i := 0; i < len(palette) && i < 4; i++ {
		pct := float64(palette[i].cnt) * 100.0 / float64(total)
		if pct < 3.0 && i > 0 {
			break
		}
		palParts = append(palParts, fmt.Sprintf("%s (%s, %.0f%%)", palette[i].name, hexSample[palette[i].name], pct))
	}

	zoneColor := func(x0, y0, x1, y1 int) string {
		zc := make(map[string]int)
		sx := max(1, (x1-x0)/12)
		sy := max(1, (y1-y0)/12)
		for y := y0; y < y1; y += sy {
			for x := x0; x < x1; x += sx {
				r16, g16, b16, a16 := img.At(x, y).RGBA()
				if a16 < 4096 {
					zc["透明"]++
					continue
				}
				zc[classifyColorZH(int(r16>>8), int(g16>>8), int(b16>>8))]++
			}
		}
		best, bestN := "未知", 0
		for k, v := range zc {
			if v > bestN {
				best, bestN = k, v
			}
		}
		return best
	}

	topCol := zoneColor(b.Min.X, b.Min.Y, b.Max.X, b.Min.Y+max(1, h/4))
	midCol := zoneColor(b.Min.X+w/4, b.Min.Y+h/4, b.Min.X+max(w/4+1, 3*w/4), b.Min.Y+max(h/4+1, 3*h/4))
	botCol := zoneColor(b.Min.X, b.Min.Y+3*h/4, b.Max.X, b.Max.Y)

	orient := "正方形构图"
	if float64(h) > float64(w)*1.45 {
		orient = "竖屏画面/手机截屏比例"
	} else if float64(w) > float64(h)*1.25 {
		orient = "横屏宽幅构图"
	}
	avgLuma := sumLuma / float64(total)
	tone := "中等明度"
	if avgLuma >= 190 {
		tone = "明亮浅色调"
	} else if avgLuma <= 65 {
		tone = "深色暗调"
	}

	return fmt.Sprintf(
		"【端侧图像实测视觉特征】格式=%s，分辨率=%d×%d（%s，%s），主色调分布=%s；空间区域色彩：顶部=%s、中心主体=%s、底部=%s。",
		strings.ToUpper(format), w, h, orient, tone, strings.Join(palParts, "、"), topCol, midCol, botCol,
	)
}

func classifyColorZH(r, g, b int) string {
	mx := max(r, max(g, b))
	mn := min(r, min(g, b))
	diff := mx - mn
	luma := 0.299*float64(r) + 0.587*float64(g) + 0.114*float64(b)

	if diff < 22 {
		switch {
		case luma >= 232:
			return "白色"
		case luma >= 170:
			return "浅灰色"
		case luma >= 85:
			return "中灰色"
		case luma >= 32:
			return "深灰色"
		default:
			return "黑色"
		}
	}

	rf, gf, bf := float64(r)/255.0, float64(g)/255.0, float64(b)/255.0
	maxF := math.Max(rf, math.Max(gf, bf))
	minF := math.Min(rf, math.Min(gf, bf))
	d := maxF - minF
	var hue float64
	switch maxF {
	case rf:
		hue = 60 * math.Mod((gf-bf)/d, 6)
	case gf:
		hue = 60 * (((bf - rf) / d) + 2)
	default:
		hue = 60 * (((rf - gf) / d) + 4)
	}
	if hue < 0 {
		hue += 360
	}

	switch {
	case hue < 16 || hue >= 342:
		return "红色"
	case hue < 42:
		return "橙色"
	case hue < 68:
		return "黄色"
	case hue < 162:
		return "绿色"
	case hue < 200:
		return "青色"
	case hue < 258:
		return "蓝色"
	case hue < 305:
		return "紫色"
	default:
		return "品红/粉色"
	}
}
