package knowledge

import (
	"context"
	"encoding/json"
	"fmt"
	"net/url"
	"regexp"
	"strings"
)

type DayForecast struct {
	Date     string  `json:"date"`
	Desc     string  `json:"desc"`
	TempMax  float64 `json:"temp_max"`
	TempMin  float64 `json:"temp_min"`
	RainProb float64 `json:"rain_prob"`
}

type Weather struct {
	City     string        `json:"city"`
	NowTemp  float64       `json:"now_temp"`
	NowDesc  string        `json:"now_desc"`
	Humidity float64       `json:"humidity"`
	WindKmh  float64       `json:"wind_kmh"`
	Days     []DayForecast `json:"days"`
}

var reWeatherCity = regexp.MustCompile(`([\p{Han}]{2,8}?)(?:市|区|县)?(?:今天|明天|后天|今日|明日|这周|本周|周末|最近|未来几天|未来三天)?的?(?:会不会|会|要|有没有|有)?(?:天气|气温|温度|下雨|下雪)`)

// WeatherCity extracts a city name from a weather request; empty if none.
func WeatherCity(msg string) string {
	m := reWeatherCity.FindStringSubmatch(msg)
	if len(m) < 2 {
		return ""
	}
	city := m[1]
	for _, p := range []string{"帮我查", "帮我看", "查一下", "看一下", "查询", "请问", "帮我", "一下", "今天", "明天", "后天", "今日", "明日", "周末", "最近", "这周", "本周"} {
		city = strings.ReplaceAll(city, p, "")
	}
	if len([]rune(city)) < 2 {
		return ""
	}
	return city
}

func wmoDesc(code int) string {
	switch {
	case code == 0:
		return "晴"
	case code <= 2:
		return "多云"
	case code == 3:
		return "阴"
	case code == 45 || code == 48:
		return "雾"
	case code >= 51 && code <= 57:
		return "毛毛雨"
	case code >= 61 && code <= 65:
		return "雨"
	case code == 66 || code == 67:
		return "冻雨"
	case code >= 71 && code <= 77:
		return "雪"
	case code >= 80 && code <= 82:
		return "阵雨"
	case code == 85 || code == 86:
		return "阵雪"
	case code >= 95:
		return "雷阵雨"
	}
	return "多云"
}

var cnCityCoords = map[string][2]float64{
	"上海": {31.2304, 121.4737}, "北京": {39.9042, 116.4074}, "深圳": {22.5431, 114.0579},
	"广州": {23.1291, 113.2644}, "杭州": {30.2741, 120.1551}, "成都": {30.5728, 104.0668},
	"武汉": {30.5928, 114.3055}, "南京": {32.0603, 118.7969}, "西安": {34.3416, 108.9398},
	"重庆": {29.5630, 106.5516}, "苏州": {31.2989, 120.5853}, "天津": {39.3434, 117.3616},
	"长沙": {28.2282, 112.9388}, "郑州": {34.7466, 113.6253}, "青岛": {36.0671, 120.3826},
	"厦门": {24.4798, 118.0894}, "宁波": {29.8683, 121.5440}, "无锡": {31.4912, 120.3119},
	"合肥": {31.8206, 117.2272}, "福州": {26.0745, 119.2965}, "济南": {36.6512, 117.1201},
	"大连": {38.9140, 121.6147}, "昆明": {24.8801, 102.8329}, "沈阳": {41.8057, 123.4315},
	"哈尔滨": {45.8038, 126.5349}, "长春": {43.8171, 125.3235}, "石家庄": {38.0428, 114.5149},
	"南昌": {28.6820, 115.8579}, "南宁": {22.8170, 108.3665}, "贵阳": {26.6470, 106.6302},
	"太原": {37.8706, 112.5489}, "兰州": {36.0611, 103.8343}, "海口": {20.0440, 110.1999},
	"三亚": {18.2528, 109.5120}, "香港": {22.3193, 114.1694}, "台北": {25.0330, 121.5654},
}

func (c *Client) GetWeather(ctx context.Context, city string) (*Weather, error) {
	var lat, lon float64
	locName := city
	if coords, ok := cnCityCoords[strings.TrimSuffix(city, "市")]; ok {
		lat, lon = coords[0], coords[1]
		locName = strings.TrimSuffix(city, "市")
	} else {
		gu := "https://geocoding-api.open-meteo.com/v1/search?count=1&language=zh&name=" + url.QueryEscape(city)
		body, err := c.get(ctx, gu, nil)
		if err != nil {
			return nil, err
		}
		var g struct {
			Results []struct {
				Name      string  `json:"name"`
				Latitude  float64 `json:"latitude"`
				Longitude float64 `json:"longitude"`
			} `json:"results"`
		}
		if err := json.Unmarshal(body, &g); err != nil || len(g.Results) == 0 {
			return nil, fmt.Errorf("找不到城市「%s」", city)
		}
		locName = g.Results[0].Name
		lat, lon = g.Results[0].Latitude, g.Results[0].Longitude
	}
	fu := fmt.Sprintf("https://api.open-meteo.com/v1/forecast?latitude=%.4f&longitude=%.4f&timezone=Asia%%2FShanghai&forecast_days=3&current=temperature_2m,relative_humidity_2m,weather_code,wind_speed_10m&daily=weather_code,temperature_2m_max,temperature_2m_min,precipitation_probability_max", lat, lon)
	body, err := c.get(ctx, fu, nil)
	if err != nil {
		return nil, err
	}
	var f struct {
		Current struct {
			Temp     float64 `json:"temperature_2m"`
			Humidity float64 `json:"relative_humidity_2m"`
			Code     int     `json:"weather_code"`
			Wind     float64 `json:"wind_speed_10m"`
		} `json:"current"`
		Daily struct {
			Time []string  `json:"time"`
			Code []int     `json:"weather_code"`
			Max  []float64 `json:"temperature_2m_max"`
			Min  []float64 `json:"temperature_2m_min"`
			Rain []float64 `json:"precipitation_probability_max"`
		} `json:"daily"`
	}
	if err := json.Unmarshal(body, &f); err != nil {
		return nil, err
	}
	w := &Weather{City: locName, NowTemp: f.Current.Temp, NowDesc: wmoDesc(f.Current.Code), Humidity: f.Current.Humidity, WindKmh: f.Current.Wind}
	for i := range f.Daily.Time {
		d := DayForecast{Date: f.Daily.Time[i]}
		if i < len(f.Daily.Code) {
			d.Desc = wmoDesc(f.Daily.Code[i])
		}
		if i < len(f.Daily.Max) {
			d.TempMax = f.Daily.Max[i]
		}
		if i < len(f.Daily.Min) {
			d.TempMin = f.Daily.Min[i]
		}
		if i < len(f.Daily.Rain) {
			d.RainProb = f.Daily.Rain[i]
		}
		w.Days = append(w.Days, d)
	}
	return w, nil
}
