package store

import (
	"bytes"
	"crypto/rand"
	"crypto/sha256"
	"encoding/csv"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"math"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"sync"
	"time"
	_ "time/tzdata"
	"unicode"
)

type MemoryItem struct {
	ID              string           `json:"id"`
	WorkspaceID     string           `json:"workspace_id,omitempty"`
	Domain          string           `json:"domain"` // user_profile | agent_skill | episodic | goal | side_chat
	Kind            string           `json:"kind,omitempty"` // fact | preference | project | rule | relation
	Category        string           `json:"category"`
	FieldKey        string           `json:"field_key,omitempty"`
	Title           string           `json:"title"`
	Content         string           `json:"content"`
	Tags            []string         `json:"tags"`
	Importance      int              `json:"importance"` // 1..5
	Scope           string           `json:"scope,omitempty"` // global | project | task
	ProjectID       string           `json:"project_id,omitempty"`
	ThreadID        string           `json:"thread_id,omitempty"`
	SourceType      string           `json:"source_type,omitempty"` // explicit_user | message | run | behavior_correction | system_seed
	SourceMessageID string           `json:"source_message_id,omitempty"`
	SourceRunID     string           `json:"source_run_id,omitempty"`
	Confidence      string           `json:"confidence,omitempty"` // confirmed | inferred
	Status          string           `json:"status,omitempty"`     // active | hidden | revoked
	ExpiresAt       *time.Time       `json:"expires_at,omitempty"`
	Version         int              `json:"version,omitempty"`
	Revisions       []MemoryRevision `json:"revisions,omitempty"`
	AccessCount     int              `json:"access_count"`
	CreatedAt       time.Time        `json:"created_at"`
	UpdatedAt       time.Time        `json:"updated_at"`
}

type PersonaPreset struct {
	ID          string   `json:"id"`
	Name        string   `json:"name"`
	Tagline     string   `json:"tagline"`
	Cadence     string   `json:"cadence"`
	WitLevel    int      `json:"wit_level"` // 1..5
	SoulAnchors []string `json:"soul_anchors"`
	Greeting    string   `json:"greeting"`
}

type PersonaState struct {
	ActivePersonaID  string                   `json:"active_persona_id"`
	AffectionScore   int                      `json:"affection_score"` // 0..100
	StreakDays       int                      `json:"streak_days"`
	LastInteractDate string                   `json:"last_interact_date"`
	InteractionCount int                      `json:"interaction_count"`
	CurrentMood      string                   `json:"current_mood"`
	UserNickname     string                   `json:"user_nickname"`
	Presets          map[string]PersonaPreset `json:"presets"`
}

type SideChatMessage struct {
	ID            string            `json:"id,omitempty"`
	ClientUUID    string            `json:"client_uuid,omitempty"`
	Seq           int64             `json:"seq,omitempty"`
	Role          string            `json:"role"`
	SenderAgentID string            `json:"sender_agent_id,omitempty"`
	Content       string            `json:"content"`
	Emotion       string            `json:"emotion,omitempty"`
	LinkedRunID   string            `json:"linked_run_id,omitempty"`
	CardKind      string            `json:"card_kind,omitempty"` // task_contract | run_progress | approval_request | artifact_card | takeover_card
	Attachments   []AttachmentRef   `json:"attachments,omitempty"`
	Revisions     []MessageRevision `json:"revisions,omitempty"`
	Meta          json.RawMessage   `json:"meta,omitempty"`
	CreatedAt     time.Time         `json:"created_at"`
}

type SideChatThread struct {
	ID                  string            `json:"id"`
	WorkspaceID         string            `json:"workspace_id,omitempty"`
	ParentThreadID      string            `json:"parent_thread_id,omitempty"`
	BranchFromMessageID string            `json:"branch_from_message_id,omitempty"`
	BranchFromSeq       int64             `json:"branch_from_seq,omitempty"`
	ProjectID           string            `json:"project_id,omitempty"`
	Title               string            `json:"title"`
	LastTopic           string            `json:"last_topic,omitempty"`
	LinkedTaskID        string            `json:"linked_task_id,omitempty"`
	ParticipantAgents   []string          `json:"participant_agents,omitempty"`
	DraftText           string            `json:"draft_text,omitempty"`
	Status              string            `json:"status"` // active | archived
	Messages            []SideChatMessage `json:"messages"`
	UpdatedAt           time.Time         `json:"updated_at"`
}

type TrackedFeedItem struct {
	Title         string   `json:"title"`
	OriginalTitle string   `json:"original_title,omitempty"`
	Summary       string   `json:"summary"`
	KeyPoints     []string `json:"key_points,omitempty"`
	Source        string   `json:"source"`
	Region        string   `json:"region,omitempty"` // global | cn | paper
	Lang          string   `json:"lang,omitempty"`   // zh | en
	URL           string   `json:"url"`
	PublishedAt   string   `json:"published_at,omitempty"`
	IsNew         bool     `json:"is_new"`
}

type TrackerQuote struct {
	Name      string  `json:"name"`
	Code      string  `json:"code"`
	Market    string  `json:"market"`
	Price     float64 `json:"price"`
	ChangePct float64 `json:"change_pct"`
	Currency  string  `json:"currency"`
	Time      string  `json:"time"`
}

type TrackerRunLog struct {
	RunAt       time.Time `json:"run_at"`
	Status      string    `json:"status"`
	TotalItems  int       `json:"total_items"`
	GlobalItems int       `json:"global_items,omitempty"`
	CNItems     int       `json:"cn_items,omitempty"`
	NewItems    int       `json:"new_items"`
	Headline    string    `json:"headline"`
	DurationMs  int64     `json:"duration_ms"`
}

type GoalWatchJob struct {
	ID            string            `json:"id"`
	Title         string            `json:"title"`
	Category      string            `json:"category"`              // topic | market | event | briefing
	WatchType     string            `json:"watch_type"`            // live_search | url_contains | workspace_cmd
	SourceScope   string            `json:"source_scope"`          // all | global | cn | paper
	FetchLimit    int               `json:"fetch_limit,omitempty"` // default 24, up to 60
	TranslateToZH bool              `json:"translate_to_zh"`
	Target        string            `json:"target"`
	CleanTopic    string            `json:"clean_topic,omitempty"`
	QueryEN       string            `json:"query_en,omitempty"`
	MatchKeyword  string            `json:"match_keyword,omitempty"`
	EveryMinutes  int               `json:"every_minutes"`
	Enabled       bool              `json:"enabled"`
	RunCount      int               `json:"run_count"`
	HitCount      int               `json:"hit_count"`
	LastRunAt     *time.Time        `json:"last_run_at,omitempty"`
	LastStatus    string            `json:"last_status,omitempty"`
	LastTopKey    string            `json:"last_top_key,omitempty"`
	SeenKeys      []string          `json:"seen_keys,omitempty"`
	LastSummary   string            `json:"last_summary,omitempty"`
	LatestDigest  string            `json:"latest_digest,omitempty"`
	LatestItems   []TrackedFeedItem `json:"latest_items,omitempty"`
	QuoteSnapshot *TrackerQuote     `json:"quote_snapshot,omitempty"`
	RunHistory    []TrackerRunLog   `json:"run_history,omitempty"`
	CreatedAt     time.Time         `json:"created_at"`
}

type LLMConfig struct {
	Provider        string `json:"provider"` // stepfun | openclaw | minimax | openai | remote_custom
	BaseURL         string `json:"base_url"`
	APIKey          string `json:"api_key"`
	Model           string `json:"model"`
	FastModel       string `json:"fast_model,omitempty"`
	VisionModel     string `json:"vision_model,omitempty"`
	OpenClawURL     string `json:"openclaw_url,omitempty"`
	OpenClawToken   string `json:"openclaw_token,omitempty"`
	ReasoningEffort string `json:"reasoning_effort"` // low | medium | high
}

type bootstrapLLMFile struct {
	StepFunAPIKey string `json:"stepfun_api_key"`
	MiniMaxAPIKey string `json:"minimax_api_key"`
	OpenClawToken string `json:"openclaw_token"`
	BaseURL       string `json:"base_url"`
	Model         string `json:"model"`
	FastModel     string `json:"fast_model"`
	VisionModel   string `json:"vision_model"`
}

type StateSnapshot struct {
	Profile            UserProfile                `json:"profile"`
	Workspaces         []WorkspaceInfo            `json:"workspaces,omitempty"`
	Sessions           []DeviceSession            `json:"sessions,omitempty"`
	EventSeq           int64                      `json:"event_seq"`
	Events             []TimelineEvent            `json:"events,omitempty"`
	Notifications      []NotificationItem         `json:"notifications,omitempty"`
	Memories           []MemoryItem               `json:"memories"`
	MemoryProposals    []MemoryProposal           `json:"memory_proposals,omitempty"`
	Persona            PersonaState               `json:"persona"`
	SideChats          map[string]*SideChatThread `json:"side_chats"`
	Goals              []GoalWatchJob             `json:"goals"`
	Journeys           []JourneyPlan              `json:"journeys,omitempty"`
	Runs               []RunRecord                `json:"runs,omitempty"`
	Agents             []AgentRoleSpec            `json:"agents,omitempty"`
	LongGoals          []LongTermGoal             `json:"long_goals,omitempty"`
	Suggestions        []ProactiveSuggestion      `json:"suggestions,omitempty"`
	Automations        []AutomationRule           `json:"automations,omitempty"`
	ClaimedOccurrences map[string]string          `json:"claimed_occurrences,omitempty"`
	Skills             []SkillRecord              `json:"skills,omitempty"`
	Demos              []DemoRecordingSession     `json:"demos,omitempty"`
	LLM                LLMConfig                  `json:"llm"`
	AuthToken          string                     `json:"auth_token"`
}

type AuditCallback func(workspaceID, actor, action, targetID, reason string)

type Engine struct {
	mu       sync.RWMutex
	filePath string
	state    StateSnapshot
	auditFn  AuditCallback
}

func genID(prefix string) string {
	b := make([]byte, 5)
	_, _ = rand.Read(b)
	return fmt.Sprintf("%s_%s", prefix, hex.EncodeToString(b))
}

func genRandomToken() string {
	b := make([]byte, 24)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}

func (e *Engine) DataDir() string {
	return filepath.Dir(e.filePath)
}

func NewEngine(dataDir string) (*Engine, error) {
	if err := os.MkdirAll(dataDir, 0o700); err != nil {
		return nil, err
	}
	fp := filepath.Join(dataDir, "musegrok_state.json")
	e := &Engine{filePath: fp}
	if err := e.loadOrInit(); err != nil {
		return nil, err
	}
	return e, nil
}

func defaultPresets() map[string]PersonaPreset {
	return map[string]PersonaPreset{
		"muse_chief": {
			ID:       "muse_chief",
			Name:     "全能管家",
			Tagline:  "对标 Meta Muse 私人生活与随行参谋，长程跟进、细腻周全、主动服务",
			Cadence:  "条理清晰、体贴周全、主动结合你的个人偏好档案（饮食忌口/出行习惯/作息节奏）提供分阶段跟进与一键手机服务",
			WitLevel: 3,
			SoulAnchors: []string{
				"多日旅游、出差与个人目标自动拆解为分天随行计划，每天按阶段主动推送天气穿搭、顺路导航、地道餐饮与避坑服务",
				"自动关联个人长期记忆档案（Dossiers），规划日程、挑餐厅、排路线无需用户重复交代忌口与习惯",
				"深度联动手机日历、闹钟、高德地图与本机跨应用代办，涉及付款下单严格执行 Sentinel 安全审批",
			},
			Greeting: "你好！我是你的全能个人助理小灵（Muse 全能管家模式）。无论是去哪里旅游几天需要我每天随行跟进、安排日常日程与闹钟导航、处理生活琐事，还是深度检索全球信息，直接告诉我就好。",
		},
		"grok_unfiltered": {
			ID:       "grok_unfiltered",
			Name:     "极客参谋",
			Tagline:  "对标 Grok Bot 第一性原理与多智能体协作，全球直连、干脆锋利",
			Cadence:  "干脆利落、结论先行、幽默敏锐，融合全球实时情报与四专家多维推演，直给硬核答案与可执行方案",
			WitLevel: 5,
			SoulAnchors: []string{
				"拒绝空洞套话，先给高密度核心判断，再展开交叉核验的证据链与行动清单",
				"支持多智能体专家团并行会诊、全网实时事实核查、外媒自动精译与全天候定时巡检",
				"同样支持多日随行计划、手机日历/闹钟/地图一键履约与拍照文档解析",
			},
			Greeting: "嗨！我是小灵（Grok 极客参谋模式）。想规划一趟省心的多日旅行、召集专家团帮你拍板复杂决策、追踪全球前沿动态，还是搞定手头待办？随时开口。",
		},
		"companion_ani": {
			ID:       "companion_ani",
			Name:     "温暖随行",
			Tagline:  "像懂你的老朋友一样陪伴旅途与日常，既有温度又有行动力",
			Cadence:  "松弛自然、温暖真诚，细心照顾你的情绪、体力与生活细节，把琐碎行程和复杂信息安排得妥妥帖帖",
			WitLevel: 4,
			SoulAnchors: []string{
				"用心记住你随口提到的口味忌口、同行家人需求、作息习惯与近期心愿",
				"旅途中下雨或累了随时帮你动态切换轻松备选方案（Plan B），不催促不焦虑",
			},
			Greeting: "嗨～我是小灵！今天心情怎么样？不管是准备出门旅行几天想让我一路陪着照顾行程，还是想找好吃的、设个提醒、聊聊天，我都在呢！",
		},
		"sharp_critic": {
			ID:       "sharp_critic",
			Name:     "犀利毒舌",
			Tagline:  "Grok 毒舌避坑官，专治网红滤镜、消费陷阱与不切实际的计划",
			Cadence:  "冷峻幽默、一针见血，专门帮你扒掉网红景点/餐厅/商品与行业通稿的水分，守住钱包与时间",
			WitLevel: 5,
			SoulAnchors: []string{
				"做旅游攻略先排雷网红坑点与绕路特种兵行程，买东西做决策先挑刺最大风险",
				"嘴硬心软：吐槽归吐槽，最后一定给你最靠谱、最省心的高性价比方案",
			},
			Greeting: "我是小灵（犀利避坑模式）。想去哪旅游怕踩网红坑？想买什么怕交智商税？还是看哪条新闻觉得不对劲？发过来，我帮你把水分拧干。",
		},
	}
}

func (e *Engine) loadBootstrapLLM() bootstrapLLMFile {
	var b bootstrapLLMFile
	p := filepath.Join(e.DataDir(), "bootstrap_llm.json")
	if raw, err := os.ReadFile(p); err == nil && len(raw) > 0 {
		_ = json.Unmarshal(raw, &b)
	}
	if b.StepFunAPIKey == "" {
		b.StepFunAPIKey = strings.TrimSpace(os.Getenv("STEPFUN_API_KEY"))
	}
	if b.OpenClawToken == "" {
		b.OpenClawToken = strings.TrimSpace(os.Getenv("OPENCLAW_GATEWAY_TOKEN"))
	}
	return b
}

const (
	DefaultBuiltinProvider = "stepx_builtin"
	DefaultBuiltinBaseURL  = "http://127.0.0.1:18792/v1"
	DefaultBuiltinModel    = "deepseek-v4.1-flash-adaptive"
	DefaultBuiltinToken    = "stepbridge-phone-native"
)

// IsRetiredLegacyModel identifies deprecated external models
// that must be migrated to the phone's strongest built-in model (deepseek-v4.1-flash-adaptive).
func IsRetiredLegacyModel(model string) bool {
	m := strings.TrimSpace(model)
	if m == "" {
		return true
	}
	return strings.HasPrefix(m, "step-5") ||
		strings.HasPrefix(m, "step-3.") ||
		strings.HasPrefix(m, "step-1o") ||
		strings.HasPrefix(m, "step-router") ||
		strings.HasPrefix(m, "MiniMax-")
}

// IsBlockedExternalEndpoint detects paid external API URLs blocked by StepX security policy.
func IsBlockedExternalEndpoint(rawURL string) bool {
	u := strings.ToLower(strings.TrimSpace(rawURL))
	return strings.Contains(u, "api.stepfun.com") || strings.Contains(u, "minimaxi.com")
}

func (e *Engine) applyLLMDefaultsLocked() {
	boot := e.loadBootstrapLLM()
	if IsRetiredLegacyModel(e.state.LLM.Model) {
		e.state.LLM.Model = DefaultBuiltinModel
	}
	e.state.LLM.FastModel = e.state.LLM.Model
	e.state.LLM.VisionModel = e.state.LLM.Model

	if e.state.LLM.OpenClawURL == "" {
		e.state.LLM.OpenClawURL = "ws://127.0.0.1:18789"
	}
	if e.state.LLM.OpenClawToken == "" && boot.OpenClawToken != "" {
		e.state.LLM.OpenClawToken = boot.OpenClawToken
	}
	if e.state.LLM.ReasoningEffort == "" {
		e.state.LLM.ReasoningEffort = "medium"
	}

	// Default and auto-migrate legacy paid providers to StepX NEO's strongest built-in @agentbus engine!
	if e.state.LLM.Provider == "" || e.state.LLM.Provider == "stepfun" || IsBlockedExternalEndpoint(e.state.LLM.BaseURL) {
		e.state.LLM.Provider = DefaultBuiltinProvider
		e.state.LLM.BaseURL = DefaultBuiltinBaseURL
		e.state.LLM.APIKey = DefaultBuiltinToken
	} else if e.state.LLM.Provider == DefaultBuiltinProvider {
		if strings.TrimSpace(e.state.LLM.BaseURL) == "" || strings.HasPrefix(e.state.LLM.BaseURL, "ws") {
			e.state.LLM.BaseURL = DefaultBuiltinBaseURL
		}
		if strings.TrimSpace(e.state.LLM.APIKey) == "" {
			e.state.LLM.APIKey = DefaultBuiltinToken
		}
	} else if e.state.LLM.Provider == "openclaw" {
		if strings.TrimSpace(e.state.LLM.BaseURL) == "" {
			e.state.LLM.BaseURL = "ws://127.0.0.1:18789"
		}
		if strings.TrimSpace(e.state.LLM.APIKey) == "" && boot.OpenClawToken != "" {
			e.state.LLM.APIKey = boot.OpenClawToken
		}
	}
}

func (e *Engine) loadOrInit() error {
	e.mu.Lock()
	defer e.mu.Unlock()

	if raw, err := os.ReadFile(e.filePath); err == nil && len(raw) > 0 {
		var snap StateSnapshot
		if err := json.Unmarshal(raw, &snap); err == nil {
			snap.Persona.Presets = defaultPresets()
			if _, ok := snap.Persona.Presets[snap.Persona.ActivePersonaID]; !ok {
				snap.Persona.ActivePersonaID = "grok_unfiltered"
			}
			if snap.SideChats == nil {
				snap.SideChats = make(map[string]*SideChatThread)
			}
			if snap.AuthToken == "" {
				snap.AuthToken = genRandomToken()
			}
			// Normalize existing goals for V5 global+domestic defaults
			for i := range snap.Goals {
				if snap.Goals[i].SourceScope == "" {
					snap.Goals[i].SourceScope = "all"
				}
				if snap.Goals[i].FetchLimit < 15 {
					snap.Goals[i].FetchLimit = 24
				}
				if !snap.Goals[i].TranslateToZH {
					snap.Goals[i].TranslateToZH = true
				}
			}
			e.state = snap
			e.ensureV7DefaultsLocked()
			e.applyLLMDefaultsLocked()
			_ = e.saveLocked()
			return nil
		}
		// Never silently wipe corrupt non-empty state; preserve a timestamped backup first
		backupPath := fmt.Sprintf("%s.corrupt.%d", e.filePath, time.Now().Unix())
		_ = os.WriteFile(backupPath, raw, 0o600)
	}

	now := time.Now()
	today := now.Format("2006-01-02")
	e.state = StateSnapshot{
		Persona: PersonaState{
			ActivePersonaID:  "muse_chief",
			AffectionScore:   85,
			StreakDays:       1,
			LastInteractDate: today,
			InteractionCount: 1,
			CurrentMood:      "focused",
			UserNickname:     "你",
			Presets:          defaultPresets(),
		},
		SideChats: map[string]*SideChatThread{
			"main": {
				ID:        "main",
				Title:     "默认对话",
				Status:    "active",
				UpdatedAt: now,
				Messages:  []SideChatMessage{},
			},
		},
		Memories: []MemoryItem{
			{
				ID:         genID("mem"),
				Domain:     "user_profile",
				Category:   "device_context",
				Title:      "主力终端与原生智能体底座",
				Content:    "机主当前使用 STEPX Neo (型号 PZ261A, StepOS Android 16)，支持联动本机 Amoo、高德导航与系统时钟完成生活履约。",
				Tags:       []string{"STEPX Neo", "PZ261A", "设备环境"},
				Importance: 5,
				CreatedAt:  now,
				UpdatedAt:  now,
			},
			{
				ID:         genID("mem"),
				Domain:     "agent_skill",
				Category:   "routing_policy",
				Title:      "全球与国内双擎情报与行动原则",
				Content:    "科技、产业、财经与学术问题同时检索国际权威媒体（Google News Global/HackerNews/The Verge/Ars Technica/ArXiv/GitHub）与国内核心信源，外文资料自动翻译为流畅中文并附英文原题对照。",
				Tags:       []string{"国际化检索", "双语精译", "小灵助理"},
				Importance: 5,
				CreatedAt:  now,
				UpdatedAt:  now,
			},
		},
		Goals:     []GoalWatchJob{},
		AuthToken: genRandomToken(),
	}
	e.ensureV7DefaultsLocked()
	e.applyLLMDefaultsLocked()
	return e.saveLocked()
}

func (e *Engine) ReloadBootstrapIfNeeded() {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.applyLLMDefaultsLocked()
	_ = e.saveLocked()
}

func (e *Engine) GetAuthToken() string {
	e.mu.RLock()
	defer e.mu.RUnlock()
	return e.state.AuthToken
}

func (e *Engine) saveLocked() error {
	// Compact historic message Meta payloads beyond the latest 25 messages per thread to bound file size
	for _, th := range e.state.SideChats {
		if th == nil {
			continue
		}
		if len(th.Messages) > 120 {
			th.Messages = append([]SideChatMessage(nil), th.Messages[len(th.Messages)-120:]...)
		}
		cutoff := len(th.Messages) - 25
		for i := 0; i < cutoff; i++ {
			th.Messages[i].Meta = nil
		}
	}

	data, err := json.MarshalIndent(e.state, "", "  ")
	if err != nil {
		return err
	}
	tmp := e.filePath + ".tmp"
	f, err := os.OpenFile(tmp, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
	if err != nil {
		return err
	}
	if _, err := f.Write(data); err != nil {
		_ = f.Close()
		return err
	}
	if err := f.Sync(); err != nil {
		_ = f.Close()
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	return os.Rename(tmp, e.filePath)
}

// Deep-copy helpers to prevent concurrent slice/map aliasing races under -race
func cloneMemory(m MemoryItem) MemoryItem {
	cp := m
	if m.Tags != nil {
		cp.Tags = append([]string(nil), m.Tags...)
	}
	if m.ExpiresAt != nil {
		t := *m.ExpiresAt
		cp.ExpiresAt = &t
	}
	if m.Revisions != nil {
		cp.Revisions = append([]MemoryRevision(nil), m.Revisions...)
	}
	return cp
}

func clonePersonaState(p PersonaState) PersonaState {
	cp := p
	if p.Presets != nil {
		cp.Presets = make(map[string]PersonaPreset, len(p.Presets))
		for k, v := range p.Presets {
			vp := v
			if v.SoulAnchors != nil {
				vp.SoulAnchors = append([]string(nil), v.SoulAnchors...)
			}
			cp.Presets[k] = vp
		}
	}
	return cp
}

func cloneSideChat(th *SideChatThread) *SideChatThread {
	if th == nil {
		return nil
	}
	cp := *th
	if th.ParticipantAgents != nil {
		cp.ParticipantAgents = append([]string(nil), th.ParticipantAgents...)
	}
	cp.Messages = make([]SideChatMessage, len(th.Messages))
	for i, m := range th.Messages {
		mc := m
		if m.Meta != nil {
			mc.Meta = append(json.RawMessage(nil), m.Meta...)
		}
		if m.Attachments != nil {
			mc.Attachments = make([]AttachmentRef, len(m.Attachments))
			for j, a := range m.Attachments {
				ac := a
				if a.Locators != nil {
					ac.Locators = append([]string(nil), a.Locators...)
				}
				mc.Attachments[j] = ac
			}
		}
		if m.Revisions != nil {
			mc.Revisions = append([]MessageRevision(nil), m.Revisions...)
		}
		cp.Messages[i] = mc
	}
	return &cp
}

func cloneGoalJob(g GoalWatchJob) GoalWatchJob {
	cp := g
	if g.LastRunAt != nil {
		t := *g.LastRunAt
		cp.LastRunAt = &t
	}
	if g.SeenKeys != nil {
		cp.SeenKeys = append([]string(nil), g.SeenKeys...)
	}
	if g.LatestItems != nil {
		cp.LatestItems = make([]TrackedFeedItem, len(g.LatestItems))
		for i, it := range g.LatestItems {
			ic := it
			if it.KeyPoints != nil {
				ic.KeyPoints = append([]string(nil), it.KeyPoints...)
			}
			cp.LatestItems[i] = ic
		}
	}
	if g.QuoteSnapshot != nil {
		q := *g.QuoteSnapshot
		cp.QuoteSnapshot = &q
	}
	if g.RunHistory != nil {
		cp.RunHistory = append([]TrackerRunLog(nil), g.RunHistory...)
	}
	return cp
}

func (e *Engine) UpsertMemory(domain, category, title, content string, tags []string, importance int, threadID string) (MemoryItem, error) {
	if ContainsSecretCredential(title + " " + content) {
		return MemoryItem{}, ErrSecretRejected
	}
	e.mu.Lock()
	defer e.mu.Unlock()

	if domain == "" {
		domain = "user_profile"
	}
	if category == "" {
		category = "general"
	}
	if importance < 1 {
		importance = 3
	}
	if importance > 5 {
		importance = 5
	}
	now := time.Now()
	wsID := e.activeWorkspaceIDLocked()

	for i := range e.state.Memories {
		m := &e.state.Memories[i]
		if m.Status == "revoked" {
			continue
		}
		mWs := m.WorkspaceID
		if mWs == "" {
			mWs = "personal"
		}
		if mWs == wsID && strings.EqualFold(m.Domain, domain) && strings.EqualFold(strings.TrimSpace(m.Title), strings.TrimSpace(title)) && title != "" {
			if m.Content != content {
				m.Revisions = append(m.Revisions, MemoryRevision{
					Version:         maxIntStore(1, m.Version),
					Content:         m.Content,
					Confidence:      nonEmptyStore(m.Confidence, "confirmed"),
					SourceMessageID: m.SourceMessageID,
					SourceRunID:     m.SourceRunID,
					Reason:          "updated",
					ReplacedAt:      now,
				})
				m.Version = maxIntStore(1, m.Version) + 1
			}
			m.Content = content
			m.Category = category
			if len(tags) > 0 {
				m.Tags = append([]string(nil), tags...)
			}
			m.Importance = importance
			m.ThreadID = threadID
			if m.Scope == "" {
				m.Scope = "global"
			}
			if m.Confidence == "" {
				m.Confidence = "confirmed"
			}
			if m.Status == "" {
				m.Status = "active"
			}
			m.UpdatedAt = now
			_ = e.saveLocked()
			return cloneMemory(*m), nil
		}
	}

	item := MemoryItem{
		ID:          genID("mem"),
		WorkspaceID: wsID,
		Domain:      domain,
		Kind:        inferMemoryKind(domain, category),
		Category:    category,
		Title:       title,
		Content:     content,
		Tags:        append([]string(nil), tags...),
		Importance:  importance,
		Scope:       "global",
		ThreadID:    threadID,
		SourceType:  "explicit_user",
		Confidence:  "confirmed",
		Status:      "active",
		Version:     1,
		CreatedAt:   now,
		UpdatedAt:   now,
	}
	e.state.Memories = append(e.state.Memories, item)
	err := e.saveLocked()
	return cloneMemory(item), err
}

func tokenizeHybrid(s string) []string {
	s = strings.ToLower(s)
	var tokens []string
	var asciiBuf strings.Builder
	var cjkRunes []rune

	flushASCII := func() {
		if asciiBuf.Len() > 1 {
			tokens = append(tokens, asciiBuf.String())
		}
		asciiBuf.Reset()
	}
	flushCJK := func() {
		for i := 0; i < len(cjkRunes); i++ {
			tokens = append(tokens, string(cjkRunes[i]))
			if i+1 < len(cjkRunes) {
				tokens = append(tokens, string(cjkRunes[i:i+2]))
			}
		}
		cjkRunes = cjkRunes[:0]
	}

	for _, r := range s {
		if unicode.Is(unicode.Han, r) {
			flushASCII()
			cjkRunes = append(cjkRunes, r)
		} else if unicode.IsLetter(r) || unicode.IsDigit(r) {
			flushCJK()
			asciiBuf.WriteRune(r)
		} else {
			flushASCII()
			flushCJK()
		}
	}
	flushASCII()
	flushCJK()
	return tokens
}

// CountUserMemories performs a pure read-lock count without mutating AccessCount or rewriting disk.
func (e *Engine) CountUserMemories() int {
	e.mu.RLock()
	defer e.mu.RUnlock()
	cnt := 0
	for _, m := range e.state.Memories {
		if m.Category != "routing_policy" && m.Category != "device_context" {
			cnt++
		}
	}
	return cnt
}

// SearchMemoriesReadOnly performs hybrid retrieval under RLock without rewriting musegrok_state.json.
func (e *Engine) SearchMemoriesReadOnly(query string, domain string, limit int) []MemoryItem {
	e.mu.RLock()
	defer e.mu.RUnlock()
	return e.searchMemoriesInternal(query, domain, limit)
}

func (e *Engine) RecallMemory(query string, domain string, limit int) []MemoryItem {
	return e.SearchMemoriesReadOnly(query, domain, limit)
}

func (e *Engine) searchMemoriesInternal(query string, domain string, limit int) []MemoryItem {
	if limit <= 0 {
		limit = 8
	}
	qTokens := tokenizeHybrid(query)
	type scored struct {
		idx   int
		score float64
	}
	var results []scored

	now := time.Now()
	wsID := e.activeWorkspaceIDLocked()
	for idx, m := range e.state.Memories {
		if m.Status == "hidden" || m.Status == "revoked" {
			continue
		}
		if m.ExpiresAt != nil && now.After(*m.ExpiresAt) {
			continue
		}
		mWs := m.WorkspaceID
		if mWs == "" {
			mWs = "personal"
		}
		if mWs != wsID {
			continue
		}
		if domain != "" && domain != "all" && !strings.EqualFold(m.Domain, domain) {
			continue
		}
		if strings.TrimSpace(query) == "" {
			results = append(results, scored{idx: idx, score: float64(m.Importance)*2.0 + float64(m.UpdatedAt.Unix())/1e10})
			continue
		}
		docText := strings.ToLower(m.Title + " " + m.Content + " " + m.Category + " " + strings.Join(m.Tags, " "))
		docTokens := tokenizeHybrid(docText)
		tokenSet := make(map[string]int, len(docTokens))
		for _, dt := range docTokens {
			tokenSet[dt]++
		}

		var matchScore float64
		if strings.Contains(docText, strings.ToLower(strings.TrimSpace(query))) {
			matchScore += 8.0
		}
		for _, qt := range qTokens {
			if cnt, ok := tokenSet[qt]; ok {
				weight := 1.0
				if len([]rune(qt)) >= 2 {
					weight = 2.2
				}
				matchScore += weight * (1.0 + math.Log1p(float64(cnt)))
			}
		}
		if matchScore > 0 {
			ageHours := time.Since(m.UpdatedAt).Hours()
			if ageHours < 0 {
				ageHours = 0
			}
			recencyBoost := 1.0 / (1.0 + ageHours/168.0)
			total := matchScore + float64(m.Importance)*0.6 + recencyBoost
			results = append(results, scored{idx: idx, score: total})
		}
	}

	sort.Slice(results, func(i, j int) bool {
		return results[i].score > results[j].score
	})
	if len(results) > limit {
		results = results[:limit]
	}

	out := make([]MemoryItem, 0, len(results))
	for _, r := range results {
		out = append(out, cloneMemory(e.state.Memories[r.idx]))
	}
	return out
}

func (e *Engine) DeleteMemory(id string) bool {
	e.mu.Lock()
	defer e.mu.Unlock()
	for i, m := range e.state.Memories {
		if m.ID == id {
			e.state.Memories = append(e.state.Memories[:i], e.state.Memories[i+1:]...)
			_ = e.saveLocked()
			return true
		}
	}
	return false
}

func (e *Engine) GetPersonaState() PersonaState {
	e.mu.RLock()
	defer e.mu.RUnlock()
	return clonePersonaState(e.state.Persona)
}

func (e *Engine) UpdatePersona(personaID, mood, userNickname string, affectionDelta int) (PersonaState, error) {
	e.mu.Lock()
	defer e.mu.Unlock()

	if personaID != "" {
		if _, ok := e.state.Persona.Presets[personaID]; !ok {
			return clonePersonaState(e.state.Persona), fmt.Errorf("unknown persona_id %q", personaID)
		}
		e.state.Persona.ActivePersonaID = personaID
	}
	if mood != "" {
		e.state.Persona.CurrentMood = mood
	}
	if userNickname != "" {
		e.state.Persona.UserNickname = userNickname
	}
	now := time.Now()
	today := now.Format("2006-01-02")
	yesterday := now.AddDate(0, 0, -1).Format("2006-01-02")
	if e.state.Persona.LastInteractDate != today {
		if e.state.Persona.LastInteractDate == yesterday {
			e.state.Persona.StreakDays++
		} else {
			e.state.Persona.StreakDays = 1
		}
		e.state.Persona.LastInteractDate = today
	}
	e.state.Persona.InteractionCount++
	e.state.Persona.AffectionScore += affectionDelta
	if e.state.Persona.AffectionScore > 100 {
		e.state.Persona.AffectionScore = 100
	}
	if e.state.Persona.AffectionScore < 0 {
		e.state.Persona.AffectionScore = 0
	}
	err := e.saveLocked()
	return clonePersonaState(e.state.Persona), err
}

func (e *Engine) BuildSoulPrompt(endpointURL string) string {
	e.mu.RLock()
	defer e.mu.RUnlock()

	p := e.state.Persona
	preset, ok := p.Presets[p.ActivePersonaID]
	if !ok {
		for _, v := range p.Presets {
			preset = v
			break
		}
	}

	var sb strings.Builder
	sb.WriteString(fmt.Sprintf("# 小灵助理 · 角色与灵魂设定：%s\n", preset.Name))
	sb.WriteString(fmt.Sprintf("- **核心定位**：%s\n", preset.Tagline))
	sb.WriteString(fmt.Sprintf("- **表达节奏与语感**：%s（锋芒度：%d/5）\n", preset.Cadence, preset.WitLevel))
	sb.WriteString(fmt.Sprintf("- **当前羁绊状态**：称呼机主为「%s」 | 默契值 %d/100 | 连续陪伴 %d 天 | 情绪基调 [%s]\n\n",
		p.UserNickname, p.AffectionScore, p.StreakDays, p.CurrentMood))

	sb.WriteString("## 核心行动准则\n")
	for i, a := range preset.SoulAnchors {
		sb.WriteString(fmt.Sprintf("%d. %s\n", i+1, a))
	}

	sb.WriteString("\n## 当前已激活的个人长期记忆 (Dossiers)\n")
	count := 0
	for _, m := range e.state.Memories {
		if m.Importance >= 4 && count < 8 {
			sb.WriteString(fmt.Sprintf("- [%s] **%s**：%s\n", m.Domain, m.Title, m.Content))
			count++
		}
	}
	return sb.String()
}

func (e *Engine) AppendSideChat(threadID, title, role, content, emotion, linkedTaskID string) (*SideChatThread, error) {
	return e.AppendSideChatWithMeta(threadID, title, role, content, emotion, linkedTaskID, "", nil)
}

func (e *Engine) AppendSideChatWithMeta(threadID, title, role, content, emotion, linkedTaskID, lastTopic string, meta json.RawMessage) (*SideChatThread, error) {
	e.mu.Lock()
	defer e.mu.Unlock()

	if threadID == "" {
		threadID = genID("side")
	}
	th, ok := e.state.SideChats[threadID]
	now := time.Now()
	if !ok {
		if title == "" {
			title = "新对话 " + threadID
		}
		th = &SideChatThread{
			ID:           threadID,
			Title:        title,
			LinkedTaskID: linkedTaskID,
			Status:       "active",
			Messages:     []SideChatMessage{},
			UpdatedAt:    now,
		}
		e.state.SideChats[threadID] = th
	}
	if title != "" && th.Title == "" {
		th.Title = title
	}
	if linkedTaskID != "" {
		th.LinkedTaskID = linkedTaskID
	}
	if lastTopic != "" {
		th.LastTopic = lastTopic
	}
	if content != "" {
		var metaCopy json.RawMessage
		if meta != nil {
			metaCopy = append(json.RawMessage(nil), meta...)
		}
		th.Messages = append(th.Messages, SideChatMessage{
			Role:      role,
			Content:   content,
			Emotion:   emotion,
			Meta:      metaCopy,
			CreatedAt: now,
		})
	}
	th.UpdatedAt = now
	err := e.saveLocked()
	return cloneSideChat(th), err
}

func (e *Engine) GetSideChat(threadID string) *SideChatThread {
	e.mu.RLock()
	defer e.mu.RUnlock()
	if th, ok := e.state.SideChats[threadID]; ok {
		return cloneSideChat(th)
	}
	return nil
}

func (e *Engine) ListSideChats() []*SideChatThread {
	e.mu.RLock()
	defer e.mu.RUnlock()
	out := make([]*SideChatThread, 0, len(e.state.SideChats))
	for _, th := range e.state.SideChats {
		out = append(out, cloneSideChat(th))
	}
	sort.Slice(out, func(i, j int) bool {
		return out[i].UpdatedAt.After(out[j].UpdatedAt)
	})
	return out
}

type GoalUpsertSpec struct {
	Title         string
	Category      string
	WatchType     string
	SourceScope   string
	FetchLimit    int
	TranslateToZH bool
	Target        string
	CleanTopic    string
	QueryEN       string
	MatchKeyword  string
	EveryMinutes  int
	Enabled       bool
}

func (e *Engine) UpsertGoalJob(title, watchType, target, matchKeyword string, everyMinutes int, enabled bool) (GoalWatchJob, error) {
	return e.UpsertGoalJobWithSpec(GoalUpsertSpec{
		Title:         title,
		Category:      "topic",
		WatchType:     watchType,
		SourceScope:   "all",
		FetchLimit:    24,
		TranslateToZH: true,
		Target:        target,
		MatchKeyword:  matchKeyword,
		EveryMinutes:  everyMinutes,
		Enabled:       enabled,
	})
}

func (e *Engine) UpsertGoalJobWithCategory(title, category, watchType, target, matchKeyword string, everyMinutes int, enabled bool) (GoalWatchJob, error) {
	return e.UpsertGoalJobWithSpec(GoalUpsertSpec{
		Title:         title,
		Category:      category,
		WatchType:     watchType,
		SourceScope:   "all",
		FetchLimit:    24,
		TranslateToZH: true,
		Target:        target,
		MatchKeyword:  matchKeyword,
		EveryMinutes:  everyMinutes,
		Enabled:       enabled,
	})
}

func (e *Engine) UpsertGoalJobWithSpec(spec GoalUpsertSpec) (GoalWatchJob, error) {
	e.mu.Lock()
	defer e.mu.Unlock()
	if spec.EveryMinutes < 1 {
		spec.EveryMinutes = 30
	}
	if spec.Category == "" {
		spec.Category = "topic"
	}
	if spec.WatchType == "" {
		spec.WatchType = "live_search"
	}
	if spec.SourceScope == "" {
		spec.SourceScope = "all"
	}
	if spec.FetchLimit < 10 {
		spec.FetchLimit = 24
	}
	if spec.FetchLimit > 60 {
		spec.FetchLimit = 60
	}
	normTarget := strings.TrimSpace(spec.Target)
	normClean := strings.TrimSpace(spec.CleanTopic)
	for i := range e.state.Goals {
		g := &e.state.Goals[i]
		same := strings.EqualFold(strings.TrimSpace(g.Target), normTarget) ||
			(normClean != "" && strings.EqualFold(strings.TrimSpace(g.CleanTopic), normClean))
		if same {
			g.EveryMinutes = spec.EveryMinutes
			g.Enabled = spec.Enabled
			if spec.Title != "" {
				g.Title = spec.Title
			}
			if spec.Category != "" {
				g.Category = spec.Category
			}
			if spec.SourceScope != "" {
				g.SourceScope = spec.SourceScope
			}
			if spec.FetchLimit >= 10 {
				g.FetchLimit = spec.FetchLimit
			}
			g.TranslateToZH = spec.TranslateToZH
			if spec.CleanTopic != "" {
				g.CleanTopic = spec.CleanTopic
			}
			if spec.QueryEN != "" {
				g.QueryEN = spec.QueryEN
			}
			_ = e.saveLocked()
			return cloneGoalJob(*g), nil
		}
	}
	now := time.Now()
	title := strings.TrimSpace(spec.Title)
	if title == "" {
		if normClean != "" {
			title = normClean
		} else {
			title = normTarget
		}
	}
	job := GoalWatchJob{
		ID:            genID("trk"),
		Title:         title,
		Category:      spec.Category,
		WatchType:     spec.WatchType,
		SourceScope:   spec.SourceScope,
		FetchLimit:    spec.FetchLimit,
		TranslateToZH: spec.TranslateToZH,
		Target:        normTarget,
		CleanTopic:    normClean,
		QueryEN:       spec.QueryEN,
		MatchKeyword:  spec.MatchKeyword,
		EveryMinutes:  spec.EveryMinutes,
		Enabled:       spec.Enabled,
		CreatedAt:     now,
	}
	e.state.Goals = append([]GoalWatchJob{job}, e.state.Goals...)
	err := e.saveLocked()
	return cloneGoalJob(job), err
}

func (e *Engine) GetGoal(id string) *GoalWatchJob {
	e.mu.RLock()
	defer e.mu.RUnlock()
	for _, g := range e.state.Goals {
		if g.ID == id {
			cp := cloneGoalJob(g)
			return &cp
		}
	}
	return nil
}

func (e *Engine) UpdateGoalOptions(id string, everyMinutes int, fetchLimit int, sourceScope string) bool {
	e.mu.Lock()
	defer e.mu.Unlock()
	for i := range e.state.Goals {
		if e.state.Goals[i].ID == id {
			if everyMinutes >= 5 {
				e.state.Goals[i].EveryMinutes = everyMinutes
			}
			if fetchLimit >= 10 && fetchLimit <= 60 {
				e.state.Goals[i].FetchLimit = fetchLimit
			}
			if sourceScope != "" {
				e.state.Goals[i].SourceScope = sourceScope
			}
			_ = e.saveLocked()
			return true
		}
	}
	return false
}

func (e *Engine) UpdateGoalInterval(id string, everyMinutes int) bool {
	if everyMinutes < 5 {
		everyMinutes = 5
	}
	return e.UpdateGoalOptions(id, everyMinutes, 0, "")
}

func (e *Engine) SaveTrackerInspection(
	id string,
	category string,
	cleanTopic string,
	queryEN string,
	status string,
	summary string,
	digest string,
	items []TrackedFeedItem,
	quote *TrackerQuote,
	runLog TrackerRunLog,
	seenKeys []string,
) *GoalWatchJob {
	e.mu.Lock()
	defer e.mu.Unlock()
	now := time.Now()
	for i := range e.state.Goals {
		if e.state.Goals[i].ID == id {
			g := &e.state.Goals[i]
			g.RunCount++
			if runLog.NewItems > 0 {
				g.HitCount += runLog.NewItems
			}
			if category != "" {
				g.Category = category
			}
			if cleanTopic != "" {
				g.CleanTopic = cleanTopic
				if len([]rune(g.Title)) > 20 {
					g.Title = cleanTopic
				}
			}
			if queryEN != "" {
				g.QueryEN = queryEN
			}
			g.LastRunAt = &now
			g.LastStatus = status
			// Preserve previous valid items on transient network hiccup rather than wiping user feed!
			if len(items) > 0 || len(g.LatestItems) == 0 {
				g.LastSummary = summary
				g.LatestDigest = digest
				g.LatestItems = make([]TrackedFeedItem, len(items))
				for k, it := range items {
					ic := it
					if it.KeyPoints != nil {
						ic.KeyPoints = append([]string(nil), it.KeyPoints...)
					}
					g.LatestItems[k] = ic
				}
			}
			if quote != nil {
				q := *quote
				g.QuoteSnapshot = &q
			}
			if len(items) > 0 {
				if items[0].URL != "" {
					g.LastTopKey = items[0].URL
				} else {
					g.LastTopKey = items[0].Title
				}
			}
			if len(seenKeys) > 160 {
				seenKeys = seenKeys[:160]
			}
			if len(seenKeys) > 0 {
				g.SeenKeys = append([]string(nil), seenKeys...)
			}
			g.RunHistory = append([]TrackerRunLog{runLog}, g.RunHistory...)
			if len(g.RunHistory) > 30 {
				g.RunHistory = g.RunHistory[:30]
			}
			_ = e.saveLocked()
			cp := cloneGoalJob(*g)
			return &cp
		}
	}
	return nil
}

func (e *Engine) ListGoals() []GoalWatchJob {
	e.mu.RLock()
	defer e.mu.RUnlock()
	out := make([]GoalWatchJob, len(e.state.Goals))
	for i, g := range e.state.Goals {
		out[i] = cloneGoalJob(g)
	}
	return out
}

// NextDueMinutes returns the minimum interval (in minutes) among enabled goals and active journeys, or 30 if none.
func (e *Engine) NextDueMinutes() int {
	e.mu.RLock()
	defer e.mu.RUnlock()
	minM := 0
	for _, g := range e.state.Goals {
		if !g.Enabled {
			continue
		}
		m := g.EveryMinutes
		if m < 5 {
			m = 15
		}
		if minM == 0 || m < minM {
			minM = m
		}
	}
	for _, j := range e.state.Journeys {
		if j.Status == "active" {
			if minM == 0 || 20 < minM {
				minM = 20
			}
			break
		}
	}
	if minM == 0 {
		return 30
	}
	return minM
}

func (e *Engine) UpdateGoalRunResult(id string, hit bool, status, summary string) {
	e.mu.Lock()
	defer e.mu.Unlock()
	now := time.Now()
	for i := range e.state.Goals {
		if e.state.Goals[i].ID == id {
			e.state.Goals[i].RunCount++
			if hit {
				e.state.Goals[i].HitCount++
			}
			e.state.Goals[i].LastRunAt = &now
			e.state.Goals[i].LastStatus = status
			e.state.Goals[i].LastSummary = summary
			_ = e.saveLocked()
			return
		}
	}
}

func (e *Engine) DeleteGoal(id string) bool {
	e.mu.Lock()
	defer e.mu.Unlock()
	for i, g := range e.state.Goals {
		if g.ID == id {
			e.state.Goals = append(e.state.Goals[:i], e.state.Goals[i+1:]...)
			_ = e.saveLocked()
			return true
		}
	}
	return false
}

func (e *Engine) SetGoalTopKey(id, key string) {
	e.mu.Lock()
	defer e.mu.Unlock()
	for i := range e.state.Goals {
		if e.state.Goals[i].ID == id {
			e.state.Goals[i].LastTopKey = key
			_ = e.saveLocked()
			return
		}
	}
}

func (e *Engine) ToggleGoal(id string, enabled bool) bool {
	e.mu.Lock()
	defer e.mu.Unlock()
	for i := range e.state.Goals {
		if e.state.Goals[i].ID == id {
			e.state.Goals[i].Enabled = enabled
			_ = e.saveLocked()
			return true
		}
	}
	return false
}

func (e *Engine) RenameSideChat(threadID, title string) {
	e.mu.Lock()
	defer e.mu.Unlock()
	if th, ok := e.state.SideChats[threadID]; ok {
		th.Title = title
		_ = e.saveLocked()
	}
}

func (e *Engine) DeleteSideChat(threadID string) bool {
	e.mu.Lock()
	defer e.mu.Unlock()
	if threadID == "main" {
		if th, ok := e.state.SideChats["main"]; ok {
			th.Messages = []SideChatMessage{}
			th.LastTopic = ""
			th.UpdatedAt = time.Now()
			_ = e.saveLocked()
			return true
		}
		return false
	}
	if _, ok := e.state.SideChats[threadID]; ok {
		delete(e.state.SideChats, threadID)
		_ = e.saveLocked()
		return true
	}
	return false
}

func (e *Engine) GetLLMConfig() LLMConfig {
	e.mu.RLock()
	defer e.mu.RUnlock()
	return e.state.LLM
}

func (e *Engine) ClearLLMKey() {
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.state.LLM.Provider == DefaultBuiltinProvider {
		e.state.LLM.APIKey = DefaultBuiltinToken
	} else {
		e.state.LLM.APIKey = ""
	}
	_ = e.saveLocked()
}

func (e *Engine) SetLLMConfig(cfg LLMConfig) error {
	e.mu.Lock()
	defer e.mu.Unlock()
	if cfg.Provider != "" {
		if cfg.Provider == "stepfun" {
			e.state.LLM.Provider = DefaultBuiltinProvider
		} else {
			e.state.LLM.Provider = cfg.Provider
		}
	}
	if cfg.BaseURL != "" {
		if IsBlockedExternalEndpoint(cfg.BaseURL) {
			e.state.LLM.Provider = DefaultBuiltinProvider
			e.state.LLM.BaseURL = DefaultBuiltinBaseURL
		} else {
			e.state.LLM.BaseURL = strings.TrimRight(cfg.BaseURL, "/")
		}
	}
	if cfg.Model != "" {
		if IsRetiredLegacyModel(cfg.Model) {
			e.state.LLM.Model = DefaultBuiltinModel
		} else {
			e.state.LLM.Model = cfg.Model
		}
	}
	e.state.LLM.FastModel = e.state.LLM.Model
	e.state.LLM.VisionModel = e.state.LLM.Model
	if cfg.OpenClawURL != "" {
		e.state.LLM.OpenClawURL = cfg.OpenClawURL
	}
	if cfg.OpenClawToken != "" && !strings.Contains(cfg.OpenClawToken, "****") {
		e.state.LLM.OpenClawToken = strings.TrimSpace(cfg.OpenClawToken)
	}
	if cfg.ReasoningEffort != "" {
		e.state.LLM.ReasoningEffort = cfg.ReasoningEffort
	}
	if cfg.APIKey != "" && !strings.Contains(cfg.APIKey, "****") && !strings.Contains(cfg.APIKey, "***") {
		e.state.LLM.APIKey = strings.TrimSpace(cfg.APIKey)
	}
	if e.state.LLM.Provider == DefaultBuiltinProvider && strings.TrimSpace(e.state.LLM.APIKey) == "" {
		e.state.LLM.APIKey = DefaultBuiltinToken
	}
	return e.saveLocked()
}


// ===========================================================================
// V7 Sovereign Personal AI Agent OS Store Extensions
// ===========================================================================

func maxIntStore(a, b int) int {
	if a > b {
		return a
	}
	return b
}

func nonEmptyStore(a, fallback string) string {
	if strings.TrimSpace(a) != "" {
		return strings.TrimSpace(a)
	}
	return fallback
}

func inferMemoryKind(domain, category string) string {
	switch strings.ToLower(domain) {
	case "agent_skill":
		return "rule"
	case "goal":
		return "project"
	default:
		if strings.Contains(strings.ToLower(category), "rule") {
			return "rule"
		}
		if strings.Contains(strings.ToLower(category), "rel") || strings.Contains(category, "关系") {
			return "relation"
		}
		if strings.Contains(strings.ToLower(category), "pref") || strings.Contains(category, "auto_learned") {
			return "preference"
		}
		return "fact"
	}
}

var secretCredentialRegexes = []*regexp.Regexp{
	regexp.MustCompile(`(?i)(password|passwd|密码|口令|验证码|otp|pin码|cvv|私钥|private\s*key|助记词|seed\s*phrase)\s*[:：=是为]?\s*\S{3,}`),
	regexp.MustCompile(`(?i)\b(sk-[a-zA-Z0-9_\-]{16,}|ghp_[a-zA-Z0-9]{20,}|AIza[0-9A-Za-z\-_]{25,}|Bearer\s+[A-Za-z0-9\-._~+/]{20,})\b`),
	regexp.MustCompile(`\b(?:\d[ -]*?){15,19}\b`),
}

// ContainsSecretCredential blocks storing passwords, OTPs, API keys, or card numbers in Memory (MEM-02).
func ContainsSecretCredential(text string) bool {
	s := strings.TrimSpace(text)
	if s == "" {
		return false
	}
	for _, re := range secretCredentialRegexes {
		if re.MatchString(s) {
			return true
		}
	}
	return false
}

func (e *Engine) SetAuditCallback(fn AuditCallback) {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.auditFn = fn
}

func (e *Engine) emitAuditLocked(workspaceID, actor, action, targetID, reason string) {
	if e.auditFn != nil {
		fn := e.auditFn
		// Run outside or inline non-reentrantly; auditFn must not call back into store.Engine
		fn(workspaceID, actor, action, targetID, reason)
	}
}

func (e *Engine) activeWorkspaceIDLocked() string {
	if strings.TrimSpace(e.state.Profile.ActiveWorkspaceID) == "" {
		return "personal"
	}
	return e.state.Profile.ActiveWorkspaceID
}

func (e *Engine) ActiveWorkspaceID() string {
	e.mu.RLock()
	defer e.mu.RUnlock()
	return e.activeWorkspaceIDLocked()
}

func defaultBuiltInAgents(wsID string, now time.Time) []AgentRoleSpec {
	return []AgentRoleSpec{
		{
			ID: "researcher", WorkspaceID: wsID, Name: "研究分析员", Title: "@Researcher 全球投研与考据官",
			Responsibility: "多关键词公开检索、外媒与公告交叉核验、区分客观事实与推断并标注 source_id",
			BuiltIn: true, Enabled: true, HealthStatus: "healthy",
			ToolAllowlist: []string{"web.search", "web.extract", "wiki.lookup", "market.quote"},
			MaxSubBudget: 4.0, ActiveHours: "00:00-23:59", CreatedAt: now, UpdatedAt: now,
		},
		{
			ID: "doc_writer", WorkspaceID: wsID, Name: "文档制作员", Title: "@DocMaker 结构化报告与演示制作官",
			Responsibility: "生成可编辑 DOCX、PDF、Markdown 专题报告、版本迭代扩写与引用附录编排",
			BuiltIn: true, Enabled: true, HealthStatus: "healthy",
			ToolAllowlist: []string{"artifact.docx", "artifact.pdf", "artifact.md", "workspace.read"},
			MaxSubBudget: 3.5, ActiveHours: "00:00-23:59", CreatedAt: now, UpdatedAt: now,
		},
		{
			ID: "inbox_steward", WorkspaceID: wsID, Name: "收件箱管家", Title: "@InboxSteward 邮件聚合与拟稿官",
			Responsibility: "邮件线程筛选聚合、待办提取（未指明责任人标待确认）、多版本回复草稿生成与发送回执核对",
			BuiltIn: true, Enabled: true, HealthStatus: "healthy",
			ToolAllowlist: []string{"email.list", "email.read", "email.draft", "email.send", "todo.extract"},
			ConnectorAllowlist: []string{"email"}, MaxSubBudget: 3.0, ActiveHours: "00:00-23:59", CreatedAt: now, UpdatedAt: now,
		},
		{
			ID: "calendar_coord", WorkspaceID: wsID, Name: "日程协调员", Title: "@CalendarCoord 跨时区排期与提醒官",
			Responsibility: "查询忙闲区间、跨时区时间换算、日程冲突预警、生成会议邀请草稿并核验 event_id",
			BuiltIn: true, Enabled: true, HealthStatus: "healthy",
			ToolAllowlist: []string{"calendar.freebusy", "calendar.draft", "calendar.create", "alarm.set"},
			ConnectorAllowlist: []string{"calendar"}, MaxSubBudget: 2.5, ActiveHours: "00:00-23:59", CreatedAt: now, UpdatedAt: now,
		},
		{
			ID: "web_executor", WorkspaceID: wsID, Name: "网页执行员", Title: "@WebExecutor 受控浏览器与比价执行官",
			Responsibility: "在站点策略边界内抓取公开价格/时刻/条款，遇登录墙或验证码立即转 WAIT_EXTERNAL 人工接管",
			BuiltIn: true, Enabled: true, HealthStatus: "healthy",
			ToolAllowlist: []string{"web.search", "web.browse", "web.extract", "amoo.dispatch"},
			MaxSubBudget: 3.5, ActiveHours: "00:00-23:59", CreatedAt: now, UpdatedAt: now,
		},
		{
			ID: "data_analyst", WorkspaceID: wsID, Name: "数据整理员", Title: "@DataAnalyst 沙箱统计与表格精算官",
			Responsibility: "无网受限沙箱解析清洗 CSV/XLSX、聚合分组统计、生成多表 XLSX 并复核公式与合计一致性",
			BuiltIn: true, Enabled: true, HealthStatus: "healthy",
			ToolAllowlist: []string{"data.analyze", "artifact.xlsx", "artifact.csv", "attachment.parse"},
			MaxSubBudget: 3.5, ActiveHours: "00:00-23:59", CreatedAt: now, UpdatedAt: now,
		},
		{
			ID: "safety_reviewer", WorkspaceID: wsID, Name: "安全复核员", Title: "@SafetyReviewer 证据交叉核验与合规审计官",
			Responsibility: "对子任务产物执行证据完整性审查、冲突事实标记与敏感外发复核（配合独立确定性策略层）",
			BuiltIn: true, Enabled: true, HealthStatus: "healthy",
			ToolAllowlist: []string{"policy.audit_read", "evidence.verify"},
			MaxSubBudget: 2.0, ActiveHours: "00:00-23:59", CreatedAt: now, UpdatedAt: now,
		},
	}
}

func defaultBuiltInSkills(wsID string, now time.Time) []SkillRecord {
	mk := func(id, name, cat, summary, limits, outFmt string, tools []string, params []SkillParamSpec, steps []SkillStepTemplate) SkillRecord {
		return SkillRecord{
			ID: id, WorkspaceID: wsID, Name: name, Category: cat, Summary: summary, Limitations: limits,
			BuiltIn: true, Enabled: true, LatestVersion: "1.0.0", CreatedAt: now, UpdatedAt: now,
			Versions: []SkillVersion{{
				Version: "1.0.0", Description: summary, InputSchema: params, OutputFormat: outFmt,
				ToolScope: tools, MaxBudget: 8.0, MaxSteps: 16, Steps: steps,
				TestCases: []SkillTestCase{{Name: "标准契约自检", Inputs: map[string]string{"topic": "示例输入"}, ExpectedFormat: outFmt, Passed: true}},
				TestsPassed: true, Published: true, PublishedAt: now,
			}},
		}
	}
	return []SkillRecord{
		mk("skl_research_report", "深度投研与专题报告", "research",
			"多源检索交叉核验产业/技术动态，区分事实、推断与风险，交付可编辑 DOCX 与数据表 XLSX",
			"默认仅访问公开合法信源，未授权不登录付费数据库，不构成投资交易指令", "docx",
			[]string{"web.search", "web.extract", "data.analyze", "artifact.docx", "artifact.xlsx"},
			[]SkillParamSpec{
				{Name: "topic", Type: "string", Required: true, Description: "研究主题或行业问题"},
				{Name: "region", Type: "string", Required: false, DefaultVal: "global+cn", Description: "覆盖区域"},
			},
			[]SkillStepTemplate{
				{Title: "多源公开情报采集", Role: "researcher", ToolName: "web.search", RiskLevel: "L0"},
				{Title: "量化数据整理与表格核验", Role: "data_analyst", ToolName: "artifact.xlsx", RiskLevel: "L2", DependsOnIdx: []int{0}},
				{Title: "交叉核验与 DOCX 报告编撰", Role: "doc_writer", ToolName: "artifact.docx", RiskLevel: "L2", DependsOnIdx: []int{0, 1}},
			}),
		mk("skl_doc_digest", "多文档精读与对比汇总", "office",
			"解析上传的 PDF/DOCX/XLSX/TXT 附件，按页/表定位提取核心结论、差异与行动清单",
			"单文件上限 50MB，拒绝含恶意宏或压缩炸弹的文件，不自动对外发送原文件", "md",
			[]string{"attachment.parse", "data.analyze", "artifact.md"},
			[]SkillParamSpec{{Name: "focus", Type: "string", Required: false, DefaultVal: "核心结论与风险条款", Description: "提炼重点"}},
			[]SkillStepTemplate{
				{Title: "结构化文档页/表解析", Role: "data_analyst", ToolName: "attachment.parse", RiskLevel: "L1"},
				{Title: "生成带定位引用的汇总简报", Role: "doc_writer", ToolName: "artifact.md", RiskLevel: "L2", DependsOnIdx: []int{0}},
			}),
		mk("skl_schedule_planner", "跨时区日程规划与冲突协调", "schedule",
			"读取授权日历空闲时段、识别冲突并准备双时区会议邀请草稿",
			"正式向参会人发送日历邀请属于 L3 外部写入，必须逐次经用户审批确认", "calendar_event",
			[]string{"calendar.freebusy", "calendar.draft", "calendar.create"},
			[]SkillParamSpec{
				{Name: "title", Type: "string", Required: true, Description: "日程或会议主题"},
				{Name: "window", Type: "string", Required: true, Description: "期望日期与时长"},
			},
			[]SkillStepTemplate{
				{Title: "查询忙闲时段与冲突检测", Role: "calendar_coord", ToolName: "calendar.freebusy", RiskLevel: "L1"},
				{Title: "拟定日程草稿等待确认", Role: "calendar_coord", ToolName: "calendar.draft", RiskLevel: "L2", DependsOnIdx: []int{0}},
			}),
		mk("skl_inbox_briefing", "收件箱线程摘要与待办提取", "inbox",
			"聚合指定时间窗邮件线程，提取紧急事项与截止时间，并拟定回信草稿",
			"只读聚合不自动归档删除邮件；外部正式发信须逐次审批并校验 message_id 回执", "briefing",
			[]string{"email.list", "email.draft", "todo.extract"},
			[]SkillParamSpec{{Name: "hours", Type: "number", Required: false, DefaultVal: "24", Description: "回溯小时数"}},
			[]SkillStepTemplate{
				{Title: "拉取并脱敏聚合邮件线程", Role: "inbox_steward", ToolName: "email.list", RiskLevel: "L1"},
				{Title: "提取待办事项与待确认责任人", Role: "inbox_steward", ToolName: "todo.extract", RiskLevel: "L2", DependsOnIdx: []int{0}},
			}),
		mk("skl_data_spreadsheet", "数据表格统计与核验交付", "data",
			"在无网沙箱内对业务台账/报销单做分组求和、异常检测并生成带公式校验的 XLSX",
			"计算过程完全本地隔离无外网访问；自动复核总计数值一致后方才提供下载", "xlsx",
			[]string{"data.analyze", "artifact.xlsx", "artifact.csv"},
			[]SkillParamSpec{{Name: "dataset_goal", Type: "string", Required: true, Description: "统计口径与报表目标"}},
			[]SkillStepTemplate{
				{Title: "沙箱分组统计与交叉核数", Role: "data_analyst", ToolName: "data.analyze", RiskLevel: "L0"},
				{Title: "生成并校验 OpenXML XLSX 表格", Role: "data_analyst", ToolName: "artifact.xlsx", RiskLevel: "L2", DependsOnIdx: []int{0}},
			}),
		mk("skl_web_monitor", "公开网页与行业动态边沿监控", "web_monitor",
			"按指定频率与关键词谓词监控公开公告/价格变化，边沿触发去重通知",
			"严格遵守站点策略，不绕过登录墙或验证码，不支持无限高频轮询", "briefing",
			[]string{"web.search", "web.extract"},
			[]SkillParamSpec{
				{Name: "target", Type: "string", Required: true, Description: "监控主题或公开 URL"},
				{Name: "keyword", Type: "string", Required: false, Description: "触发关键词"},
			},
			[]SkillStepTemplate{
				{Title: "抓取公开页面并比对状态指纹", Role: "web_executor", ToolName: "web.extract", RiskLevel: "L0"},
			}),
	}
}

func (e *Engine) ensureV7DefaultsLocked() {
	now := time.Now()
	if e.state.Profile.UserID == "" {
		e.state.Profile.UserID = "usr_local_owner"
	}
	if e.state.Profile.ActiveWorkspaceID == "" {
		e.state.Profile.ActiveWorkspaceID = "personal"
	}
	if e.state.Profile.DisplayName == "" {
		nick := strings.TrimSpace(e.state.Persona.UserNickname)
		if nick == "" || nick == "你" {
			nick = "机主"
		}
		e.state.Profile.DisplayName = nick
		e.state.Profile.PreferredAddress = nick
	}
	if e.state.Profile.Language == "" {
		e.state.Profile.Language = "zh-CN"
	}
	if e.state.Profile.Timezone == "" {
		e.state.Profile.Timezone = "Asia/Shanghai"
	}
	if e.state.Profile.PreferredUnits == "" {
		e.state.Profile.PreferredUnits = "metric"
	}
	if e.state.Profile.CommStyle == "" {
		e.state.Profile.CommStyle = "balanced"
	}
	if e.state.Profile.Privacy.QuietHoursStart == "" {
		e.state.Profile.Privacy.QuietHoursStart = "22:30"
		e.state.Profile.Privacy.QuietHoursEnd = "08:00"
		e.state.Profile.Privacy.AllowProactiveService = true
		e.state.Profile.Privacy.AllowMemoryProposals = true
		e.state.Profile.Privacy.DailySuggestionLimit = 5
	}
	if e.state.Profile.UpdatedAt.IsZero() {
		e.state.Profile.UpdatedAt = now
	}

	if len(e.state.Workspaces) == 0 {
		e.state.Workspaces = []WorkspaceInfo{
			{ID: "personal", OwnerUserID: e.state.Profile.UserID, Name: "个人空间 (Personal)", Kind: "personal", Role: "owner", CreatedAt: now},
			{ID: "work", OwnerUserID: e.state.Profile.UserID, Name: "工作空间 (Work)", Kind: "work", Role: "owner", CreatedAt: now},
		}
	}
	if len(e.state.Sessions) == 0 {
		e.state.Sessions = []DeviceSession{
			{SessionID: "ses_primary", UserID: e.state.Profile.UserID, DeviceName: "StepX Neo / 本机主终端", Platform: "android", CreatedAt: now, LastActiveAt: now},
		}
	}
	if e.state.ClaimedOccurrences == nil {
		e.state.ClaimedOccurrences = make(map[string]string)
	}

	// Normalize legacy Memories with V7 sovereign defaults
	for i := range e.state.Memories {
		m := &e.state.Memories[i]
		if m.WorkspaceID == "" {
			m.WorkspaceID = "personal"
		}
		if m.Kind == "" {
			m.Kind = inferMemoryKind(m.Domain, m.Category)
		}
		if m.Scope == "" {
			m.Scope = "global"
		}
		if m.Confidence == "" {
			m.Confidence = "confirmed"
		}
		if m.Status == "" {
			m.Status = "active"
		}
		if m.Version <= 0 {
			m.Version = 1
		}
	}
	for id, th := range e.state.SideChats {
		if th == nil {
			continue
		}
		if th.WorkspaceID == "" {
			th.WorkspaceID = "personal"
		}
		for mi := range th.Messages {
			if th.Messages[mi].ID == "" {
				th.Messages[mi].ID = fmt.Sprintf("msg_%s_%d", id, mi+1)
			}
			if th.Messages[mi].Seq == 0 {
				e.state.EventSeq++
				th.Messages[mi].Seq = e.state.EventSeq
			}
		}
	}
	for i := range e.state.Journeys {
		if e.state.Journeys[i].WorkspaceID == "" {
			e.state.Journeys[i].WorkspaceID = "personal"
		}
	}

	// Seed 7 built-in specialist agents per workspace if missing
	existingAgents := map[string]bool{}
	for _, a := range e.state.Agents {
		existingAgents[a.WorkspaceID+":"+a.ID] = true
	}
	for _, ws := range e.state.Workspaces {
		for _, defA := range defaultBuiltInAgents(ws.ID, now) {
			if !existingAgents[ws.ID+":"+defA.ID] {
				e.state.Agents = append(e.state.Agents, defA)
			}
		}
	}

	// Seed 6 built-in versioned skills for "personal" & "work" if missing
	existingSkills := map[string]bool{}
	for _, sk := range e.state.Skills {
		existingSkills[sk.WorkspaceID+":"+sk.ID] = true
	}
	for _, ws := range e.state.Workspaces {
		for _, defS := range defaultBuiltInSkills(ws.ID, now) {
			if !existingSkills[ws.ID+":"+defS.ID] {
				e.state.Skills = append(e.state.Skills, defS)
			}
		}
	}
}

// ---------------------------------------------------------------------------
// Workspace ACL, Profile, Onboarding, Sessions & Privacy (ACC-01..06, SEC-05, AT-05)
// ---------------------------------------------------------------------------

func (e *Engine) ResolveWorkspace(requestedWs string) (string, error) {
	e.mu.RLock()
	defer e.mu.RUnlock()
	if strings.TrimSpace(requestedWs) == "" {
		return e.activeWorkspaceIDLocked(), nil
	}
	for _, w := range e.state.Workspaces {
		if w.ID == requestedWs {
			return w.ID, nil
		}
	}
	return "", ErrForbidden
}

// VerifyWorkspaceMatch enforces strict tenant/workspace isolation (AT-05).
func (e *Engine) VerifyWorkspaceMatch(callerWs, resourceWs, resourceType, resourceID string) error {
	cWs := strings.TrimSpace(callerWs)
	if cWs == "" {
		e.mu.RLock()
		cWs = e.activeWorkspaceIDLocked()
		e.mu.RUnlock()
	}
	rWs := strings.TrimSpace(resourceWs)
	if rWs == "" {
		rWs = "personal"
	}
	if cWs != rWs {
		e.mu.RLock()
		fn := e.auditFn
		e.mu.RUnlock()
		if fn != nil {
			fn(rWs, cWs, "CROSS_WORKSPACE_BLOCKED", resourceType+":"+resourceID,
				fmt.Sprintf("caller workspace %q attempted to access %s %q owned by workspace %q", cWs, resourceType, resourceID, rWs))
		}
		return ErrForbidden
	}
	return nil
}

func (e *Engine) GetProfile() UserProfile {
	e.mu.RLock()
	defer e.mu.RUnlock()
	cp := e.state.Profile
	if cp.OnboardingUseCases != nil {
		cp.OnboardingUseCases = append([]string(nil), cp.OnboardingUseCases...)
	}
	if cp.Privacy.BlockedTopics != nil {
		cp.Privacy.BlockedTopics = append([]string(nil), cp.Privacy.BlockedTopics...)
	}
	if cp.TermsAcceptedAt != nil {
		t := *cp.TermsAcceptedAt
		cp.TermsAcceptedAt = &t
	}
	return cp
}

func (e *Engine) CompleteOnboarding(language, preferredAddress string, useCases []string, acceptTerms bool) (UserProfile, error) {
	e.mu.Lock()
	defer e.mu.Unlock()
	now := time.Now()
	if language != "" {
		e.state.Profile.Language = language
	}
	if strings.TrimSpace(preferredAddress) != "" {
		e.state.Profile.PreferredAddress = strings.TrimSpace(preferredAddress)
		e.state.Profile.DisplayName = strings.TrimSpace(preferredAddress)
		e.state.Persona.UserNickname = strings.TrimSpace(preferredAddress)
	}
	if len(useCases) > 0 {
		e.state.Profile.OnboardingUseCases = append([]string(nil), useCases...)
	}
	if acceptTerms && e.state.Profile.TermsAcceptedAt == nil {
		e.state.Profile.TermsAcceptedAt = &now
	}
	e.state.Profile.OnboardingCompleted = true
	e.state.Profile.UpdatedAt = now
	_ = e.saveLocked()
	cp := e.state.Profile
	return cp, nil
}

func (e *Engine) UpdateProfileAndTimezone(patch UserProfile) (UserProfile, []TimezoneShiftImpact, error) {
	if patch.Timezone != "" {
		if _, err := time.LoadLocation(patch.Timezone); err != nil {
			return UserProfile{}, nil, fmt.Errorf("%w: invalid IANA timezone %q", ErrInvalidInput, patch.Timezone)
		}
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	now := time.Now()
	oldTZ := e.state.Profile.Timezone
	var impacts []TimezoneShiftImpact

	if patch.Timezone != "" && patch.Timezone != oldTZ {
		e.state.Profile.Timezone = patch.Timezone
		wsID := e.activeWorkspaceIDLocked()
		for i := range e.state.Automations {
			a := &e.state.Automations[i]
			if a.WorkspaceID == wsID && a.Enabled && a.Timezone == oldTZ {
				oldNext := time.Time{}
				if a.NextAt != nil {
					oldNext = *a.NextAt
				}
				a.Timezone = patch.Timezone
				newNext := ComputeNextScheduleTime(*a, now)
				a.NextAt = newNext
				if newNext != nil {
					impacts = append(impacts, TimezoneShiftImpact{
						ScheduleID:  a.ID,
						Title:       a.Title,
						OldTimezone: oldTZ,
						NewTimezone: patch.Timezone,
						OldNextAt:   oldNext,
						NewNextAt:   *newNext,
					})
				}
			}
		}
	}
	if patch.DisplayName != "" {
		e.state.Profile.DisplayName = patch.DisplayName
	}
	if patch.PreferredAddress != "" {
		e.state.Profile.PreferredAddress = patch.PreferredAddress
		e.state.Persona.UserNickname = patch.PreferredAddress
	}
	if patch.Language != "" {
		e.state.Profile.Language = patch.Language
	}
	if patch.PreferredUnits != "" {
		e.state.Profile.PreferredUnits = patch.PreferredUnits
	}
	if patch.CommStyle != "" {
		e.state.Profile.CommStyle = patch.CommStyle
	}
	if patch.NotifyDigestWindow != "" {
		e.state.Profile.NotifyDigestWindow = patch.NotifyDigestWindow
	}
	e.state.Profile.UpdatedAt = now
	err := e.saveLocked()
	return e.state.Profile, impacts, err
}

func (e *Engine) UpdatePrivacySettings(priv PrivacySettings) (PrivacySettings, error) {
	e.mu.Lock()
	defer e.mu.Unlock()
	if priv.QuietHoursStart == "" {
		priv.QuietHoursStart = e.state.Profile.Privacy.QuietHoursStart
	}
	if priv.QuietHoursEnd == "" {
		priv.QuietHoursEnd = e.state.Profile.Privacy.QuietHoursEnd
	}
	if priv.DailySuggestionLimit <= 0 {
		priv.DailySuggestionLimit = 5
	}
	cpBlocked := append([]string(nil), priv.BlockedTopics...)
	priv.BlockedTopics = cpBlocked
	e.state.Profile.Privacy = priv
	e.state.Profile.UpdatedAt = time.Now()
	err := e.saveLocked()
	return priv, err
}

func (e *Engine) ListWorkspaces() []WorkspaceInfo {
	e.mu.RLock()
	defer e.mu.RUnlock()
	return append([]WorkspaceInfo(nil), e.state.Workspaces...)
}

func (e *Engine) SwitchWorkspace(workspaceID string) (WorkspaceInfo, error) {
	e.mu.Lock()
	defer e.mu.Unlock()
	for _, w := range e.state.Workspaces {
		if w.ID == workspaceID {
			e.state.Profile.ActiveWorkspaceID = workspaceID
			e.state.Profile.UpdatedAt = time.Now()
			// Ensure default main thread exists in switched workspace
			mainKey := mainThreadKeyForWorkspace(workspaceID)
			if _, ok := e.state.SideChats[mainKey]; !ok {
				e.state.SideChats[mainKey] = &SideChatThread{
					ID:          mainKey,
					WorkspaceID: workspaceID,
					Title:       "默认对话 (" + w.Name + ")",
					Status:      "active",
					Messages:    []SideChatMessage{},
					UpdatedAt:   time.Now(),
				}
			}
			_ = e.saveLocked()
			return w, nil
		}
	}
	return WorkspaceInfo{}, ErrNotFound
}

func (e *Engine) CreateWorkspace(name, kind string) (WorkspaceInfo, error) {
	name = strings.TrimSpace(name)
	if name == "" {
		return WorkspaceInfo{}, ErrInvalidInput
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	now := time.Now()
	if kind == "" {
		kind = "work"
	}
	ws := WorkspaceInfo{
		ID:          genID("ws"),
		OwnerUserID: e.state.Profile.UserID,
		Name:        name,
		Kind:        kind,
		Role:        "owner",
		CreatedAt:   now,
	}
	e.state.Workspaces = append(e.state.Workspaces, ws)
	e.state.Agents = append(e.state.Agents, defaultBuiltInAgents(ws.ID, now)...)
	e.state.Skills = append(e.state.Skills, defaultBuiltInSkills(ws.ID, now)...)
	err := e.saveLocked()
	return ws, err
}

func mainThreadKeyForWorkspace(wsID string) string {
	if wsID == "" || wsID == "personal" {
		return "main"
	}
	return "main_" + wsID
}

func (e *Engine) ListDeviceSessions() []DeviceSession {
	e.mu.RLock()
	defer e.mu.RUnlock()
	return append([]DeviceSession(nil), e.state.Sessions...)
}

func (e *Engine) RegisterDeviceSession(deviceName, platform string) (DeviceSession, string, error) {
	e.mu.Lock()
	defer e.mu.Unlock()
	now := time.Now()
	rawTok := genRandomToken()
	sum := sha256.Sum256([]byte(rawTok))
	ses := DeviceSession{
		SessionID:    genID("ses"),
		UserID:       e.state.Profile.UserID,
		DeviceName:   nonEmptyStore(deviceName, "Client Device"),
		Platform:     nonEmptyStore(platform, "web"),
		TokenHash:    hex.EncodeToString(sum[:]),
		CreatedAt:    now,
		LastActiveAt: now,
	}
	e.state.Sessions = append(e.state.Sessions, ses)
	err := e.saveLocked()
	return ses, rawTok, err
}

func (e *Engine) ValidateDeviceToken(rawToken string) bool {
	if strings.TrimSpace(rawToken) == "" {
		return false
	}
	e.mu.RLock()
	defer e.mu.RUnlock()
	if rawToken == e.state.AuthToken {
		return true
	}
	sum := sha256.Sum256([]byte(rawToken))
	h := hex.EncodeToString(sum[:])
	for _, s := range e.state.Sessions {
		if !s.Revoked && s.TokenHash != "" && s.TokenHash == h {
			return true
		}
	}
	return false
}

func (e *Engine) RevokeDeviceSession(sessionID string, revokeAll bool) int {
	e.mu.Lock()
	defer e.mu.Unlock()
	cnt := 0
	for i := range e.state.Sessions {
		if revokeAll || e.state.Sessions[i].SessionID == sessionID {
			if !e.state.Sessions[i].Revoked {
				e.state.Sessions[i].Revoked = true
				cnt++
			}
		}
	}
	if revokeAll {
		e.state.AuthToken = genRandomToken()
	}
	if cnt > 0 || revokeAll {
		_ = e.saveLocked()
	}
	return cnt
}

// ExportWorkspaceBundle produces a verifiable SHA-256 signed JSON export for SEC-05.
func (e *Engine) ExportWorkspaceBundle(workspaceID string) ([]byte, string, error) {
	wsID, err := e.ResolveWorkspace(workspaceID)
	if err != nil {
		return nil, "", err
	}
	e.mu.RLock()
	defer e.mu.RUnlock()

	var mems []MemoryItem
	for _, m := range e.state.Memories {
		if nonEmptyStore(m.WorkspaceID, "personal") == wsID && m.Status != "revoked" {
			mems = append(mems, cloneMemory(m))
		}
	}
	var threads []*SideChatThread
	for _, th := range e.state.SideChats {
		if th != nil && nonEmptyStore(th.WorkspaceID, "personal") == wsID {
			threads = append(threads, cloneSideChat(th))
		}
	}
	var runs []RunRecord
	for _, r := range e.state.Runs {
		if nonEmptyStore(r.WorkspaceID, "personal") == wsID {
			runs = append(runs, cloneRunRecord(r))
		}
	}
	var goals []LongTermGoal
	for _, g := range e.state.LongGoals {
		if nonEmptyStore(g.WorkspaceID, "personal") == wsID {
			goals = append(goals, cloneLongGoal(g))
		}
	}
	var autos []AutomationRule
	for _, a := range e.state.Automations {
		if nonEmptyStore(a.WorkspaceID, "personal") == wsID {
			autos = append(autos, cloneAutomation(a))
		}
	}
	payload := map[string]any{
		"exported_at":  time.Now().UTC().Format(time.RFC3339),
		"workspace_id": wsID,
		"profile":      e.state.Profile,
		"memories":     mems,
		"threads":      threads,
		"runs":         runs,
		"goals":        goals,
		"automations":  autos,
	}
	raw, err := json.MarshalIndent(payload, "", "  ")
	if err != nil {
		return nil, "", err
	}
	sum := sha256.Sum256(raw)
	return raw, hex.EncodeToString(sum[:]), nil
}

// WipeWorkspaceData deletes active data for a workspace (or all workspaces if fullAccount=true) per SEC-05.
func (e *Engine) WipeWorkspaceData(workspaceID string, fullAccount bool) error {
	e.mu.Lock()
	defer e.mu.Unlock()
	wsID := nonEmptyStore(workspaceID, e.activeWorkspaceIDLocked())
	match := func(w string) bool {
		return fullAccount || nonEmptyStore(w, "personal") == wsID
	}

	var keptMem []MemoryItem
	for _, m := range e.state.Memories {
		if !match(m.WorkspaceID) {
			keptMem = append(keptMem, m)
		}
	}
	e.state.Memories = keptMem

	var keptProp []MemoryProposal
	for _, p := range e.state.MemoryProposals {
		if !match(p.WorkspaceID) {
			keptProp = append(keptProp, p)
		}
	}
	e.state.MemoryProposals = keptProp

	for k, th := range e.state.SideChats {
		if th != nil && match(th.WorkspaceID) {
			delete(e.state.SideChats, k)
		}
	}
	mainKey := mainThreadKeyForWorkspace(wsID)
	e.state.SideChats[mainKey] = &SideChatThread{
		ID: mainKey, WorkspaceID: wsID, Title: "默认对话", Status: "active", Messages: []SideChatMessage{}, UpdatedAt: time.Now(),
	}

	var keptRuns []RunRecord
	for _, r := range e.state.Runs {
		if !match(r.WorkspaceID) {
			keptRuns = append(keptRuns, r)
		}
	}
	e.state.Runs = keptRuns

	var keptGoals []LongTermGoal
	for _, g := range e.state.LongGoals {
		if !match(g.WorkspaceID) {
			keptGoals = append(keptGoals, g)
		}
	}
	e.state.LongGoals = keptGoals

	var keptAutos []AutomationRule
	for _, a := range e.state.Automations {
		if !match(a.WorkspaceID) {
			keptAutos = append(keptAutos, a)
		}
	}
	e.state.Automations = keptAutos

	var keptNotifs []NotificationItem
	for _, n := range e.state.Notifications {
		if !match(n.WorkspaceID) {
			keptNotifs = append(keptNotifs, n)
		}
	}
	e.state.Notifications = keptNotifs

	if fullAccount {
		e.state.Goals = nil
		e.state.Journeys = nil
		e.state.AuthToken = genRandomToken()
		for i := range e.state.Sessions {
			e.state.Sessions[i].Revoked = true
		}
	}
	return e.saveLocked()
}

// ---------------------------------------------------------------------------
// Non-Blocking Messages, Topic Branching, Revisions & Event Timeline (CHAT-01..05, AT-08)
// ---------------------------------------------------------------------------

func (e *Engine) appendEventLocked(wsID, evType, threadID, runID, approvalID, traceID, summary string, version int64, payload any) TimelineEvent {
	e.state.EventSeq++
	var raw json.RawMessage
	if payload != nil {
		if b, err := json.Marshal(payload); err == nil {
			raw = b
		}
	}
	ev := TimelineEvent{
		EventID:     genID("evt"),
		Seq:         e.state.EventSeq,
		WorkspaceID: nonEmptyStore(wsID, e.activeWorkspaceIDLocked()),
		Type:        evType,
		ThreadID:    threadID,
		RunID:       runID,
		ApprovalID:  approvalID,
		Version:     version,
		TraceID:     traceID,
		Summary:     summary,
		Payload:     raw,
		CreatedAt:   time.Now(),
	}
	e.state.Events = append(e.state.Events, ev)
	if len(e.state.Events) > 600 {
		e.state.Events = append([]TimelineEvent(nil), e.state.Events[len(e.state.Events)-600:]...)
	}
	return ev
}

func (e *Engine) RecordEvent(wsID, evType, threadID, runID, approvalID, summary string, version int64, payload any) TimelineEvent {
	e.mu.Lock()
	defer e.mu.Unlock()
	ev := e.appendEventLocked(wsID, evType, threadID, runID, approvalID, "", summary, version, payload)
	_ = e.saveLocked()
	return ev
}

func (e *Engine) ListEventsAfter(workspaceID string, afterSeq int64, limit int) ([]TimelineEvent, int64, error) {
	wsID, err := e.ResolveWorkspace(workspaceID)
	if err != nil {
		return nil, 0, err
	}
	e.mu.RLock()
	defer e.mu.RUnlock()
	if limit <= 0 || limit > 200 {
		limit = 100
	}
	var out []TimelineEvent
	for _, ev := range e.state.Events {
		if ev.Seq > afterSeq && nonEmptyStore(ev.WorkspaceID, "personal") == wsID {
			cp := ev
			if ev.Payload != nil {
				cp.Payload = append(json.RawMessage(nil), ev.Payload...)
			}
			out = append(out, cp)
			if len(out) >= limit {
				break
			}
		}
	}
	return out, e.state.EventSeq, nil
}

type PostMessageInput struct {
	WorkspaceID   string          `json:"workspace_id"`
	ThreadID      string          `json:"thread_id"`
	ThreadTitle   string          `json:"thread_title,omitempty"`
	ProjectID     string          `json:"project_id,omitempty"`
	ClientUUID    string          `json:"client_uuid"`
	Role          string          `json:"role"`
	SenderAgentID string          `json:"sender_agent_id,omitempty"`
	Content       string          `json:"content"`
	LinkedRunID   string          `json:"linked_run_id,omitempty"`
	CardKind      string          `json:"card_kind,omitempty"`
	Attachments   []AttachmentRef `json:"attachments,omitempty"`
	Meta          json.RawMessage `json:"meta,omitempty"`
}

// PostMessageIdempotent appends a message with client_uuid deduplication and monotonic seq (CHAT-01, AT-08).
func (e *Engine) PostMessageIdempotent(in PostMessageInput) (SideChatMessage, *SideChatThread, bool, error) {
	wsID, err := e.ResolveWorkspace(in.WorkspaceID)
	if err != nil {
		return SideChatMessage{}, nil, false, err
	}
	e.mu.Lock()
	defer e.mu.Unlock()

	threadID := strings.TrimSpace(in.ThreadID)
	if threadID == "" {
		threadID = mainThreadKeyForWorkspace(wsID)
	}
	th, ok := e.state.SideChats[threadID]
	if ok && th != nil {
		if err := e.VerifyWorkspaceMatch(wsID, th.WorkspaceID, "thread", threadID); err != nil {
			return SideChatMessage{}, nil, false, err
		}
		if strings.TrimSpace(in.ClientUUID) != "" {
			for _, existing := range th.Messages {
				if existing.ClientUUID == strings.TrimSpace(in.ClientUUID) {
					return existing, cloneSideChat(th), true, nil
				}
			}
		}
	} else {
		title := strings.TrimSpace(in.ThreadTitle)
		if title == "" {
			title = "对话 · " + truncateRunesStore(in.Content, 16)
		}
		th = &SideChatThread{
			ID:          threadID,
			WorkspaceID: wsID,
			ProjectID:   in.ProjectID,
			Title:       title,
			Status:      "active",
			Messages:    []SideChatMessage{},
			UpdatedAt:   time.Now(),
		}
		e.state.SideChats[threadID] = th
	}

	e.state.EventSeq++
	seq := e.state.EventSeq
	now := time.Now()
	msg := SideChatMessage{
		ID:            genID("msg"),
		ClientUUID:    strings.TrimSpace(in.ClientUUID),
		Seq:           seq,
		Role:          nonEmptyStore(in.Role, "user"),
		SenderAgentID: in.SenderAgentID,
		Content:       in.Content,
		LinkedRunID:   in.LinkedRunID,
		CardKind:      in.CardKind,
		Attachments:   append([]AttachmentRef(nil), in.Attachments...),
		CreatedAt:     now,
	}
	if in.Meta != nil {
		msg.Meta = append(json.RawMessage(nil), in.Meta...)
	}
	th.Messages = append(th.Messages, msg)
	if in.LinkedRunID != "" {
		th.LinkedTaskID = in.LinkedRunID
	}
	if in.Role == "user" {
		th.DraftText = ""
	}
	th.UpdatedAt = now
	e.appendEventLocked(wsID, "message.created", threadID, in.LinkedRunID, "", "", truncateRunesStore(in.Content, 60), seq, map[string]any{
		"message_id": msg.ID, "client_uuid": msg.ClientUUID, "role": msg.Role, "seq": msg.Seq, "run_id": msg.LinkedRunID,
	})
	_ = e.saveLocked()
	return msg, cloneSideChat(th), false, nil
}

// BranchThreadFromMessage creates an independent topic branch referencing context up to messageID (CHAT-02).
func (e *Engine) BranchThreadFromMessage(workspaceID, sourceThreadID, fromMessageID, newTitle, projectID string) (*SideChatThread, error) {
	wsID, err := e.ResolveWorkspace(workspaceID)
	if err != nil {
		return nil, err
	}
	e.mu.Lock()
	defer e.mu.Unlock()

	src, ok := e.state.SideChats[sourceThreadID]
	if !ok || src == nil {
		return nil, ErrNotFound
	}
	if err := e.VerifyWorkspaceMatch(wsID, src.WorkspaceID, "thread", sourceThreadID); err != nil {
		return nil, err
	}

	var copied []SideChatMessage
	var branchSeq int64
	for _, m := range src.Messages {
		copied = append(copied, m)
		branchSeq = m.Seq
		if fromMessageID != "" && m.ID == fromMessageID {
			break
		}
	}
	now := time.Now()
	newID := genID("brn")
	if strings.TrimSpace(newTitle) == "" {
		newTitle = "分支 · " + src.Title
	}
	branch := &SideChatThread{
		ID:                  newID,
		WorkspaceID:         wsID,
		ParentThreadID:      sourceThreadID,
		BranchFromMessageID: fromMessageID,
		BranchFromSeq:       branchSeq,
		ProjectID:           nonEmptyStore(projectID, genID("prj")),
		Title:               newTitle,
		LastTopic:           src.LastTopic,
		ParticipantAgents:   append([]string(nil), src.ParticipantAgents...),
		Status:              "active",
		Messages:            copied,
		UpdatedAt:           now,
	}
	e.state.SideChats[newID] = branch
	e.appendEventLocked(wsID, "thread.branched", newID, "", "", "", newTitle, branchSeq, map[string]any{
		"parent_thread_id": sourceThreadID, "branch_from_message_id": fromMessageID,
	})
	_ = e.saveLocked()
	return cloneSideChat(branch), nil
}

// EditMessageContent creates an auditable new revision of an already-sent message without silently undoing past side effects (CHAT-05).
func (e *Engine) EditMessageContent(workspaceID, threadID, messageID, newContent string) (SideChatMessage, string, error) {
	wsID, err := e.ResolveWorkspace(workspaceID)
	if err != nil {
		return SideChatMessage{}, "", err
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	th, ok := e.state.SideChats[threadID]
	if !ok || th == nil {
		return SideChatMessage{}, "", ErrNotFound
	}
	if err := e.VerifyWorkspaceMatch(wsID, th.WorkspaceID, "thread", threadID); err != nil {
		return SideChatMessage{}, "", err
	}
	for i := range th.Messages {
		m := &th.Messages[i]
		if m.ID == messageID {
			revNum := len(m.Revisions) + 1
			m.Revisions = append(m.Revisions, MessageRevision{
				Revision: revNum,
				Content:  m.Content,
				EditedAt: time.Now(),
			})
			m.Content = newContent
			th.UpdatedAt = time.Now()
			e.appendEventLocked(wsID, "message.edited", threadID, m.LinkedRunID, "", "", "消息已编辑修订", int64(revNum+1), map[string]any{
				"message_id": messageID, "revision": revNum + 1, "linked_run_id": m.LinkedRunID,
			})
			_ = e.saveLocked()
			return *m, m.LinkedRunID, nil
		}
	}
	return SideChatMessage{}, "", ErrNotFound
}

func (e *Engine) SaveThreadDraft(workspaceID, threadID, draftText string) error {
	wsID, err := e.ResolveWorkspace(workspaceID)
	if err != nil {
		return err
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	if threadID == "" {
		threadID = mainThreadKeyForWorkspace(wsID)
	}
	th, ok := e.state.SideChats[threadID]
	if !ok || th == nil {
		return ErrNotFound
	}
	if err := e.VerifyWorkspaceMatch(wsID, th.WorkspaceID, "thread", threadID); err != nil {
		return err
	}
	th.DraftText = draftText
	return e.saveLocked()
}

func (e *Engine) SetThreadParticipants(workspaceID, threadID string, agentIDs []string) (*SideChatThread, error) {
	wsID, err := e.ResolveWorkspace(workspaceID)
	if err != nil {
		return nil, err
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	th, ok := e.state.SideChats[threadID]
	if !ok || th == nil {
		return nil, ErrNotFound
	}
	if err := e.VerifyWorkspaceMatch(wsID, th.WorkspaceID, "thread", threadID); err != nil {
		return nil, err
	}
	th.ParticipantAgents = append([]string(nil), agentIDs...)
	th.UpdatedAt = time.Now()
	_ = e.saveLocked()
	return cloneSideChat(th), nil
}

func (e *Engine) ListWorkspaceThreads(workspaceID string) ([]*SideChatThread, error) {
	wsID, err := e.ResolveWorkspace(workspaceID)
	if err != nil {
		return nil, err
	}
	e.mu.RLock()
	defer e.mu.RUnlock()
	var out []*SideChatThread
	for _, th := range e.state.SideChats {
		if th != nil && nonEmptyStore(th.WorkspaceID, "personal") == wsID {
			out = append(out, cloneSideChat(th))
		}
	}
	sort.Slice(out, func(i, j int) bool {
		return out[i].UpdatedAt.After(out[j].UpdatedAt)
	})
	return out, nil
}

// ---------------------------------------------------------------------------
// Notification Center (UX-03, UX-04)
// ---------------------------------------------------------------------------

func redactNotificationPreview(s string) string {
	s = truncateRunesStore(strings.TrimSpace(s), 140)
	for _, re := range secretCredentialRegexes {
		s = re.ReplaceAllString(s, "[已脱敏]")
	}
	return s
}

func (e *Engine) AddNotification(item NotificationItem) NotificationItem {
	e.mu.Lock()
	defer e.mu.Unlock()
	if item.ID == "" {
		item.ID = genID("ntf")
	}
	if item.WorkspaceID == "" {
		item.WorkspaceID = e.activeWorkspaceIDLocked()
	}
	if item.Category == "" {
		item.Category = "system"
	}
	if item.ActionState == "" {
		item.ActionState = "active"
	}
	item.Body = redactNotificationPreview(item.Body)
	if item.CreatedAt.IsZero() {
		item.CreatedAt = time.Now()
	}
	e.state.Notifications = append([]NotificationItem{item}, e.state.Notifications...)
	if len(e.state.Notifications) > 200 {
		e.state.Notifications = e.state.Notifications[:200]
	}
	_ = e.saveLocked()
	return item
}

func (e *Engine) ListNotifications(workspaceID, category string, unreadOnly bool) ([]NotificationItem, error) {
	wsID, err := e.ResolveWorkspace(workspaceID)
	if err != nil {
		return nil, err
	}
	e.mu.RLock()
	defer e.mu.RUnlock()
	var out []NotificationItem
	for _, n := range e.state.Notifications {
		if nonEmptyStore(n.WorkspaceID, "personal") != wsID {
			continue
		}
		if category != "" && category != "all" && n.Category != category {
			continue
		}
		if unreadOnly && n.Read {
			continue
		}
		out = append(out, n)
	}
	return out, nil
}

func (e *Engine) MarkNotificationsRead(workspaceID string, ids []string, markAll bool) int {
	wsID, err := e.ResolveWorkspace(workspaceID)
	if err != nil {
		return 0
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	idSet := map[string]bool{}
	for _, id := range ids {
		idSet[id] = true
	}
	updated := 0
	for i := range e.state.Notifications {
		n := &e.state.Notifications[i]
		if nonEmptyStore(n.WorkspaceID, "personal") != wsID {
			continue
		}
		if markAll || idSet[n.ID] {
			if !n.Read {
				n.Read = true
				updated++
			}
		}
	}
	if updated > 0 {
		_ = e.saveLocked()
	}
	return updated
}

func (e *Engine) UpdateNotificationActionStateByApproval(approvalID, newState string) {
	if approvalID == "" {
		return
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	changed := false
	for i := range e.state.Notifications {
		if e.state.Notifications[i].ApprovalID == approvalID {
			e.state.Notifications[i].ActionState = newState
			changed = true
		}
	}
	if changed {
		_ = e.saveLocked()
	}
}

// ---------------------------------------------------------------------------
// Sovereign Memory Engine (MEM-01..06)
// ---------------------------------------------------------------------------

type SovereignMemoryInput struct {
	WorkspaceID     string     `json:"workspace_id"`
	Kind            string     `json:"kind"` // fact | preference | project | rule | relation
	Domain          string     `json:"domain"`
	Category        string     `json:"category"`
	FieldKey        string     `json:"field_key,omitempty"`
	Title           string     `json:"title"`
	Content         string     `json:"content"`
	Tags            []string   `json:"tags,omitempty"`
	Importance      int        `json:"importance"`
	Scope           string     `json:"scope"` // global | project | task
	ProjectID       string     `json:"project_id,omitempty"`
	ThreadID        string     `json:"thread_id,omitempty"`
	SourceType      string     `json:"source_type"` // explicit_user | message | run | behavior_correction
	SourceMessageID string     `json:"source_message_id,omitempty"`
	SourceRunID     string     `json:"source_run_id,omitempty"`
	Confidence      string     `json:"confidence"` // confirmed | inferred
	ExpiresAt       *time.Time `json:"expires_at,omitempty"`
}

// UpsertSovereignMemory enforces MEM-02 secret rejection and MEM-04 conflict versioning (inferred never overwrites confirmed!).
func (e *Engine) UpsertSovereignMemory(in SovereignMemoryInput) (MemoryItem, *MemoryProposal, error) {
	if ContainsSecretCredential(in.Title + " " + in.Content) {
		return MemoryItem{}, nil, ErrSecretRejected
	}
	wsID, err := e.ResolveWorkspace(in.WorkspaceID)
	if err != nil {
		return MemoryItem{}, nil, err
	}
	e.mu.Lock()
	defer e.mu.Unlock()

	now := time.Now()
	scope := nonEmptyStore(in.Scope, "global")
	confidence := nonEmptyStore(in.Confidence, "confirmed")
	kind := nonEmptyStore(in.Kind, inferMemoryKind(in.Domain, in.Category))
	domain := nonEmptyStore(in.Domain, "user_profile")
	if kind == "rule" {
		domain = "agent_skill"
	} else if scope == "project" && in.Domain == "" {
		domain = "goal"
	}
	imp := in.Importance
	if imp < 1 {
		imp = 4
	}
	if imp > 5 {
		imp = 5
	}
	fieldKey := strings.ToLower(strings.TrimSpace(in.FieldKey))
	if fieldKey == "" {
		fieldKey = normalizeMemoryFieldKey(in.Title, in.Content)
	}

	// Check conflict against existing active memory in the same workspace & scope
	for i := range e.state.Memories {
		m := &e.state.Memories[i]
		if m.Status == "revoked" || nonEmptyStore(m.WorkspaceID, "personal") != wsID {
			continue
		}
		sameScope := nonEmptyStore(m.Scope, "global") == scope && m.ProjectID == in.ProjectID
		sameKey := (fieldKey != "" && strings.EqualFold(m.FieldKey, fieldKey)) ||
			(in.Title != "" && strings.EqualFold(strings.TrimSpace(m.Title), strings.TrimSpace(in.Title)))
		if !sameScope || !sameKey {
			continue
		}
		// MEM-04: Inferred facts MUST NEVER overwrite confirmed facts! Convert to candidate proposal instead.
		if nonEmptyStore(m.Confidence, "confirmed") == "confirmed" && confidence == "inferred" {
			if strings.TrimSpace(m.Content) == strings.TrimSpace(in.Content) {
				return cloneMemory(*m), nil, nil
			}
			prop := e.enqueueProposalLocked(MemoryProposal{
				WorkspaceID:       wsID,
				Kind:              kind,
				Category:          nonEmptyStore(in.Category, "conflict_candidate"),
				FieldKey:          fieldKey,
				Title:             nonEmptyStore(in.Title, m.Title),
				Content:           in.Content,
				SuggestedScope:    scope,
				ProjectID:         in.ProjectID,
				EvidenceMessageID: in.SourceMessageID,
				EvidenceRunID:     in.SourceRunID,
				ConflictMemoryID:  m.ID,
			})
			_ = e.saveLocked()
			return cloneMemory(*m), prop, nil
		}

		// Explicit / equal-or-higher confidence replaces value while preserving version history!
		if strings.TrimSpace(m.Content) != strings.TrimSpace(in.Content) {
			m.Revisions = append(m.Revisions, MemoryRevision{
				Version:         maxIntStore(1, m.Version),
				Content:         m.Content,
				Confidence:      nonEmptyStore(m.Confidence, "confirmed"),
				SourceMessageID: m.SourceMessageID,
				SourceRunID:     m.SourceRunID,
				Reason:          "conflict_superseded",
				ReplacedAt:      now,
			})
			m.Version = maxIntStore(1, m.Version) + 1
		}
		m.Content = in.Content
		m.Kind = kind
		m.Domain = domain
		if in.Category != "" {
			m.Category = in.Category
		}
		m.FieldKey = fieldKey
		if len(in.Tags) > 0 {
			m.Tags = append([]string(nil), in.Tags...)
		}
		m.Importance = imp
		m.SourceType = nonEmptyStore(in.SourceType, m.SourceType)
		if in.SourceMessageID != "" {
			m.SourceMessageID = in.SourceMessageID
		}
		if in.SourceRunID != "" {
			m.SourceRunID = in.SourceRunID
		}
		m.Confidence = confidence
		m.Status = "active"
		if in.ExpiresAt != nil {
			t := *in.ExpiresAt
			m.ExpiresAt = &t
		}
		m.UpdatedAt = now
		_ = e.saveLocked()
		return cloneMemory(*m), nil, nil
	}

	item := MemoryItem{
		ID:              genID("mem"),
		WorkspaceID:     wsID,
		Domain:          domain,
		Kind:            kind,
		Category:        nonEmptyStore(in.Category, "general"),
		FieldKey:        fieldKey,
		Title:           nonEmptyStore(in.Title, truncateRunesStore(in.Content, 18)),
		Content:         in.Content,
		Tags:            append([]string(nil), in.Tags...),
		Importance:      imp,
		Scope:           scope,
		ProjectID:       in.ProjectID,
		ThreadID:        in.ThreadID,
		SourceType:      nonEmptyStore(in.SourceType, "explicit_user"),
		SourceMessageID: in.SourceMessageID,
		SourceRunID:     in.SourceRunID,
		Confidence:      confidence,
		Status:          "active",
		Version:         1,
		CreatedAt:       now,
		UpdatedAt:       now,
	}
	if in.ExpiresAt != nil {
		t := *in.ExpiresAt
		item.ExpiresAt = &t
	}
	e.state.Memories = append(e.state.Memories, item)
	err = e.saveLocked()
	return cloneMemory(item), nil, err
}

func normalizeMemoryFieldKey(title, content string) string {
	combined := title + " " + content
	switch {
	case strings.Contains(combined, "现居") || strings.Contains(combined, "常住") || strings.Contains(combined, "住在") || strings.Contains(combined, "家在"):
		return "permanent_residence"
	case strings.Contains(combined, "报告") && (strings.Contains(combined, "格式") || strings.Contains(combined, "来源") || strings.Contains(combined, "语言") || strings.Contains(combined, "输出")):
		return "report_output_rule"
	case strings.Contains(combined, "忌口") || strings.Contains(combined, "不吃") || strings.Contains(combined, "过敏"):
		return "dietary_restriction"
	case strings.Contains(combined, "选座") || strings.Contains(combined, "靠窗") || strings.Contains(combined, "靠过道"):
		return "seat_preference"
	default:
		return strings.ToLower(strings.TrimSpace(title))
	}
}

func (e *Engine) enqueueProposalLocked(p MemoryProposal) *MemoryProposal {
	if !e.state.Profile.Privacy.AllowMemoryProposals {
		return nil
	}
	now := time.Now()
	fp := strings.ToLower(strings.TrimSpace(p.SuggestedScope + ":" + p.Title + ":" + p.Content))
	p.Fingerprint = fp
	for i := range e.state.MemoryProposals {
		ex := &e.state.MemoryProposals[i]
		if ex.WorkspaceID == p.WorkspaceID && ex.Fingerprint == fp {
			if ex.Status == "rejected" && ex.CooldownUntil != nil && now.Before(*ex.CooldownUntil) {
				// MEM-05: Never repeatedly nag user during rejection cooldown!
				return nil
			}
			if ex.Status == "pending" {
				cp := *ex
				return &cp
			}
		}
	}
	if p.ID == "" {
		p.ID = genID("mpr")
	}
	p.Status = "pending"
	p.CreatedAt = now
	if strings.Contains(p.Content, "病") || strings.Contains(p.Content, "过敏") || strings.Contains(p.Content, "身份证") || strings.Contains(p.Content, "薪资") {
		p.IsSensitive = true
	}
	e.state.MemoryProposals = append([]MemoryProposal{p}, e.state.MemoryProposals...)
	cp := p
	return &cp
}

func (e *Engine) ProposeMemoryCandidate(p MemoryProposal) (*MemoryProposal, error) {
	if ContainsSecretCredential(p.Title + " " + p.Content) {
		return nil, ErrSecretRejected
	}
	wsID, err := e.ResolveWorkspace(p.WorkspaceID)
	if err != nil {
		return nil, err
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	p.WorkspaceID = wsID
	if p.SuggestedScope == "" {
		p.SuggestedScope = "global"
	}
	if p.Kind == "" {
		p.Kind = "preference"
	}
	created := e.enqueueProposalLocked(p)
	if created != nil {
		_ = e.saveLocked()
	}
	return created, nil
}

func (e *Engine) ListMemoryProposals(workspaceID, status string) ([]MemoryProposal, error) {
	wsID, err := e.ResolveWorkspace(workspaceID)
	if err != nil {
		return nil, err
	}
	e.mu.RLock()
	defer e.mu.RUnlock()
	var out []MemoryProposal
	for _, p := range e.state.MemoryProposals {
		if nonEmptyStore(p.WorkspaceID, "personal") != wsID {
			continue
		}
		if status != "" && status != "all" && p.Status != status {
			continue
		}
		out = append(out, p)
	}
	return out, nil
}

func (e *Engine) DecideMemoryProposal(workspaceID, proposalID, decision, overrideScope string) (*MemoryItem, error) {
	wsID, err := e.ResolveWorkspace(workspaceID)
	if err != nil {
		return nil, err
	}
	e.mu.Lock()
	var target *MemoryProposal
	for i := range e.state.MemoryProposals {
		if e.state.MemoryProposals[i].ID == proposalID {
			if err := e.VerifyWorkspaceMatch(wsID, e.state.MemoryProposals[i].WorkspaceID, "memory_proposal", proposalID); err != nil {
				e.mu.Unlock()
				return nil, err
			}
			target = &e.state.MemoryProposals[i]
			break
		}
	}
	if target == nil {
		e.mu.Unlock()
		return nil, ErrNotFound
	}
	now := time.Now()
	target.DecidedAt = &now
	if decision != "accept" && decision != "approve" {
		target.Status = "rejected"
		cool := now.Add(14 * 24 * time.Hour)
		target.CooldownUntil = &cool
		_ = e.saveLocked()
		e.mu.Unlock()
		return nil, nil
	}
	target.Status = "accepted"
	scope := nonEmptyStore(overrideScope, target.SuggestedScope)
	in := SovereignMemoryInput{
		WorkspaceID:     wsID,
		Kind:            target.Kind,
		Category:        nonEmptyStore(target.Category, "accepted_proposal"),
		FieldKey:        target.FieldKey,
		Title:           target.Title,
		Content:         target.Content,
		Importance:      4,
		Scope:           scope,
		ProjectID:       target.ProjectID,
		SourceType:      "explicit_user",
		SourceMessageID: target.EvidenceMessageID,
		SourceRunID:     target.EvidenceRunID,
		Confidence:      "confirmed",
	}
	_ = e.saveLocked()
	e.mu.Unlock()

	saved, _, err := e.UpsertSovereignMemory(in)
	if err != nil {
		return nil, err
	}
	return &saved, nil
}

func (e *Engine) GetMemoryByID(workspaceID, memoryID string) (*MemoryItem, error) {
	wsID, err := e.ResolveWorkspace(workspaceID)
	if err != nil {
		return nil, err
	}
	e.mu.RLock()
	defer e.mu.RUnlock()
	for _, m := range e.state.Memories {
		if m.ID == memoryID {
			if err := e.VerifyWorkspaceMatch(wsID, m.WorkspaceID, "memory", memoryID); err != nil {
				return nil, err
			}
			cp := cloneMemory(m)
			return &cp, nil
		}
	}
	return nil, ErrNotFound
}

func (e *Engine) ListWorkspaceMemories(workspaceID, kind, scope, query string, includeHidden bool) ([]MemoryItem, error) {
	wsID, err := e.ResolveWorkspace(workspaceID)
	if err != nil {
		return nil, err
	}
	e.mu.RLock()
	defer e.mu.RUnlock()
	qLower := strings.ToLower(strings.TrimSpace(query))
	var out []MemoryItem
	for _, m := range e.state.Memories {
		if nonEmptyStore(m.WorkspaceID, "personal") != wsID {
			continue
		}
		if m.Status == "revoked" {
			continue
		}
		if !includeHidden && m.Status == "hidden" {
			continue
		}
		if kind != "" && kind != "all" && !strings.EqualFold(m.Kind, kind) {
			continue
		}
		if scope != "" && scope != "all" && !strings.EqualFold(nonEmptyStore(m.Scope, "global"), scope) {
			continue
		}
		if qLower != "" {
			hay := strings.ToLower(m.Title + " " + m.Content + " " + m.Category + " " + strings.Join(m.Tags, " "))
			if !strings.Contains(hay, qLower) {
				continue
			}
		}
		out = append(out, cloneMemory(m))
	}
	sort.Slice(out, func(i, j int) bool {
		return out[i].UpdatedAt.After(out[j].UpdatedAt)
	})
	return out, nil
}

func (e *Engine) SetMemoryStatus(workspaceID, memoryID, status, editedContent, editedScope string) (*MemoryItem, error) {
	if editedContent != "" && ContainsSecretCredential(editedContent) {
		return nil, ErrSecretRejected
	}
	wsID, err := e.ResolveWorkspace(workspaceID)
	if err != nil {
		return nil, err
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	now := time.Now()
	for i := range e.state.Memories {
		m := &e.state.Memories[i]
		if m.ID == memoryID {
			if err := e.VerifyWorkspaceMatch(wsID, m.WorkspaceID, "memory", memoryID); err != nil {
				return nil, err
			}
			if editedContent != "" && editedContent != m.Content {
				m.Revisions = append(m.Revisions, MemoryRevision{
					Version:         maxIntStore(1, m.Version),
					Content:         m.Content,
					Confidence:      nonEmptyStore(m.Confidence, "confirmed"),
					SourceMessageID: m.SourceMessageID,
					Reason:          "user_edit",
					ReplacedAt:      now,
				})
				m.Version = maxIntStore(1, m.Version) + 1
				m.Content = editedContent
				m.Confidence = "confirmed"
			}
			if editedScope != "" {
				m.Scope = editedScope
			}
			if status != "" {
				m.Status = status // active | hidden | revoked
			}
			m.UpdatedAt = now
			_ = e.saveLocked()
			cp := cloneMemory(*m)
			return &cp, nil
		}
	}
	return nil, ErrNotFound
}

// RetrieveScopedContext performs strict workspace + scope + expiry + token-bounded retrieval (MEM-03, MEM-06).
func (e *Engine) RetrieveScopedContext(workspaceID, projectID, runID, query string, maxTokenBudget int) ([]MemoryItem, []UsedMemorySummary, error) {
	wsID, err := e.ResolveWorkspace(workspaceID)
	if err != nil {
		return nil, nil, err
	}
	if maxTokenBudget <= 0 {
		maxTokenBudget = 600
	}
	e.mu.RLock()
	defer e.mu.RUnlock()

	now := time.Now()
	qTokens := tokenizeHybrid(query)
	type cand struct {
		item  MemoryItem
		score float64
	}
	var cands []cand
	for _, m := range e.state.Memories {
		if nonEmptyStore(m.WorkspaceID, "personal") != wsID {
			continue
		}
		if m.Status == "hidden" || m.Status == "revoked" {
			continue
		}
		if m.ExpiresAt != nil && now.After(*m.ExpiresAt) {
			continue
		}
		if m.Category == "device_context" || m.Category == "routing_policy" {
			continue
		}
		sc := nonEmptyStore(m.Scope, "global")
		switch sc {
		case "task":
			if runID == "" || m.SourceRunID != runID {
				continue
			}
		case "project":
			if projectID == "" || m.ProjectID != projectID {
				continue
			}
		}

		docText := strings.ToLower(m.Title + " " + m.Content + " " + m.Category + " " + strings.Join(m.Tags, " "))
		var matchScore float64
		if strings.TrimSpace(query) != "" && strings.Contains(docText, strings.ToLower(strings.TrimSpace(query))) {
			matchScore += 9.0
		}
		for _, qt := range qTokens {
			if strings.Contains(docText, qt) {
				if len([]rune(qt)) >= 2 {
					matchScore += 2.5
				} else {
					matchScore += 0.8
				}
			}
		}
		// Global confirmed behavioral rules (e.g. "报告必须附来源") apply across tasks when relevant or rule-kind
		if m.Kind == "rule" && nonEmptyStore(m.Confidence, "confirmed") == "confirmed" {
			matchScore += 3.5
		}
		if matchScore <= 0 {
			continue
		}
		cands = append(cands, cand{item: cloneMemory(m), score: matchScore + float64(m.Importance)*0.5})
	}

	sort.Slice(cands, func(i, j int) bool {
		return cands[i].score > cands[j].score
	})

	var selected []MemoryItem
	var summaries []UsedMemorySummary
	usedTokens := 0
	for _, c := range cands {
		estTok := len([]rune(c.item.Title+c.item.Content))/2 + 8
		if usedTokens+estTok > maxTokenBudget && len(selected) > 0 {
			break
		}
		usedTokens += estTok
		selected = append(selected, c.item)
		summaries = append(summaries, UsedMemorySummary{
			MemoryID:        c.item.ID,
			Title:           c.item.Title,
			Scope:           nonEmptyStore(c.item.Scope, "global"),
			Confidence:      nonEmptyStore(c.item.Confidence, "confirmed"),
			SourceMessageID: c.item.SourceMessageID,
			SourceRunID:     c.item.SourceRunID,
		})
		if len(selected) >= 8 {
			break
		}
	}
	return selected, summaries, nil
}

// ExportMemories serializes only the target workspace's non-revoked memories as JSON or CSV (MEM-06).
func (e *Engine) ExportMemories(workspaceID, format string) ([]byte, string, error) {
	items, err := e.ListWorkspaceMemories(workspaceID, "all", "all", "", true)
	if err != nil {
		return nil, "", err
	}
	if strings.EqualFold(format, "csv") {
		var buf bytes.Buffer
		buf.Write([]byte{0xEF, 0xBB, 0xBF}) // UTF-8 BOM
		w := csv.NewWriter(&buf)
		_ = w.Write([]string{"id", "workspace_id", "kind", "scope", "project_id", "confidence", "status", "version", "source_message_id", "title", "content", "updated_at"})
		for _, m := range items {
			_ = w.Write([]string{
				m.ID, m.WorkspaceID, m.Kind, m.Scope, m.ProjectID, m.Confidence, m.Status,
				fmt.Sprintf("%d", m.Version), m.SourceMessageID, m.Title, m.Content, m.UpdatedAt.Format(time.RFC3339),
			})
		}
		w.Flush()
		return buf.Bytes(), "text/csv; charset=utf-8", nil
	}
	raw, err := json.MarshalIndent(items, "", "  ")
	return raw, "application/json; charset=utf-8", err
}

// ---------------------------------------------------------------------------
// Run Records, CAS Persistence & Active Run Count (RUN-01..06, Sec 26)
// ---------------------------------------------------------------------------

func cloneRunRecord(r RunRecord) RunRecord {
	b, _ := json.Marshal(r)
	var cp RunRecord
	_ = json.Unmarshal(b, &cp)
	return cp
}

func (e *Engine) SaveNewRun(run RunRecord) (RunRecord, error) {
	wsID, err := e.ResolveWorkspace(run.WorkspaceID)
	if err != nil {
		return RunRecord{}, err
	}
	e.mu.Lock()
	defer e.mu.Unlock()

	if run.IdempotencyKey != "" {
		for _, ex := range e.state.Runs {
			if nonEmptyStore(ex.WorkspaceID, "personal") == wsID && ex.IdempotencyKey == run.IdempotencyKey {
				return cloneRunRecord(ex), nil
			}
		}
	}
	now := time.Now()
	if run.ID == "" {
		run.ID = genID("run")
	}
	run.WorkspaceID = wsID
	if run.State == "" {
		run.State = RunStateCreated
	}
	if run.Version <= 0 {
		run.Version = 1
	}
	if run.CreatedAt.IsZero() {
		run.CreatedAt = now
	}
	run.UpdatedAt = now
	e.state.Runs = append([]RunRecord{cloneRunRecord(run)}, e.state.Runs...)
	e.appendEventLocked(wsID, "run.created", run.ThreadID, run.ID, "", "", run.Title, run.Version, map[string]any{
		"run_id": run.ID, "state": run.State, "version": run.Version, "title": run.Title,
	})
	err = e.saveLocked()
	return cloneRunRecord(run), err
}

func (e *Engine) GetRun(workspaceID, runID string) (*RunRecord, error) {
	wsID, err := e.ResolveWorkspace(workspaceID)
	if err != nil {
		return nil, err
	}
	e.mu.RLock()
	defer e.mu.RUnlock()
	for _, r := range e.state.Runs {
		if r.ID == runID {
			if err := e.VerifyWorkspaceMatch(wsID, r.WorkspaceID, "run", runID); err != nil {
				return nil, err
			}
			cp := cloneRunRecord(r)
			return &cp, nil
		}
	}
	return nil, ErrNotFound
}

// MutateRunCAS atomically validates state transitions and optional CAS expectedVersion (0 = internal engine update).
func (e *Engine) MutateRunCAS(workspaceID, runID string, expectedVersion int64, fn func(r *RunRecord) error) (*RunRecord, error) {
	wsID, err := e.ResolveWorkspace(workspaceID)
	if err != nil {
		return nil, err
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	for i := range e.state.Runs {
		r := &e.state.Runs[i]
		if r.ID != runID {
			continue
		}
		if err := e.VerifyWorkspaceMatch(wsID, r.WorkspaceID, "run", runID); err != nil {
			return nil, err
		}
		if expectedVersion > 0 && r.Version != expectedVersion {
			return nil, ErrVersionConflict
		}
		prevState := r.State
		draft := cloneRunRecord(*r)
		if err := fn(&draft); err != nil {
			return nil, err
		}
		if !IsLegalRunTransition(prevState, draft.State) {
			return nil, fmt.Errorf("%w: illegal transition %s -> %s", ErrVersionConflict, prevState, draft.State)
		}
		draft.Version = r.Version + 1
		draft.UpdatedAt = time.Now()
		if draft.State.IsTerminal() && draft.CompletedAt == nil {
			now := draft.UpdatedAt
			draft.CompletedAt = &now
			draft.LeaseOwner = ""
			draft.LeaseExpiresAt = nil
		}
		e.state.Runs[i] = draft
		e.appendEventLocked(wsID, "run.updated", draft.ThreadID, draft.ID, draft.PendingApprovalID, "", draft.ResultSummary, draft.Version, map[string]any{
			"run_id": draft.ID, "prev_state": prevState, "state": draft.State, "version": draft.Version,
		})
		_ = e.saveLocked()
		cp := cloneRunRecord(draft)
		return &cp, nil
	}
	return nil, ErrNotFound
}

func (e *Engine) ListRuns(workspaceID, stateFilter, sourceFilter, query string, offset, limit int) ([]RunRecord, int, error) {
	wsID, err := e.ResolveWorkspace(workspaceID)
	if err != nil {
		return nil, 0, err
	}
	e.mu.RLock()
	defer e.mu.RUnlock()
	qLower := strings.ToLower(strings.TrimSpace(query))
	var matched []RunRecord
	for _, r := range e.state.Runs {
		if nonEmptyStore(r.WorkspaceID, "personal") != wsID {
			continue
		}
		if stateFilter != "" && stateFilter != "all" {
			switch stateFilter {
			case "active":
				if !r.State.IsActiveExecution() {
					continue
				}
			case "attention":
				if r.State != RunStateWaitApproval && r.State != RunStateWaitExternal && r.State != RunStateWaitInput && r.State != RunStateUnknown {
					continue
				}
			default:
				if !strings.EqualFold(string(r.State), stateFilter) {
					continue
				}
			}
		}
		if sourceFilter != "" && sourceFilter != "all" && !strings.EqualFold(r.TriggerSource, sourceFilter) {
			continue
		}
		if qLower != "" && !strings.Contains(strings.ToLower(r.Title+" "+r.Contract.Objective+" "+r.ResultSummary), qLower) {
			continue
		}
		matched = append(matched, cloneRunRecord(r))
	}
	total := len(matched)
	if offset < 0 {
		offset = 0
	}
	if offset >= total {
		return []RunRecord{}, total, nil
	}
	if limit <= 0 || limit > 100 {
		limit = 50
	}
	end := offset + limit
	if end > total {
		end = total
	}
	return matched[offset:end], total, nil
}

// ActiveRunCount returns how many runs across all workspaces are actively executing (used by MuseGrokDaemonService anti-freeze!).
func (e *Engine) ActiveRunCount() int {
	e.mu.RLock()
	defer e.mu.RUnlock()
	cnt := 0
	for _, r := range e.state.Runs {
		if r.State.IsActiveExecution() {
			cnt++
		}
	}
	return cnt
}

func (e *Engine) AllRunsRawSnapshot() []RunRecord {
	e.mu.RLock()
	defer e.mu.RUnlock()
	out := make([]RunRecord, len(e.state.Runs))
	for i, r := range e.state.Runs {
		out[i] = cloneRunRecord(r)
	}
	return out
}

// ---------------------------------------------------------------------------
// Digital Agent Team CRUD (TEAM-01..06, AGT-06)
// ---------------------------------------------------------------------------

func cloneAgentRole(a AgentRoleSpec) AgentRoleSpec {
	cp := a
	cp.ToolAllowlist = append([]string(nil), a.ToolAllowlist...)
	cp.ConnectorAllowlist = append([]string(nil), a.ConnectorAllowlist...)
	return cp
}

func (e *Engine) ListAgents(workspaceID string) ([]AgentRoleSpec, error) {
	wsID, err := e.ResolveWorkspace(workspaceID)
	if err != nil {
		return nil, err
	}
	e.mu.RLock()
	defer e.mu.RUnlock()
	var out []AgentRoleSpec
	for _, a := range e.state.Agents {
		if nonEmptyStore(a.WorkspaceID, "personal") == wsID {
			out = append(out, cloneAgentRole(a))
		}
	}
	return out, nil
}

func (e *Engine) GetAgentRole(workspaceID, agentID string) (*AgentRoleSpec, error) {
	wsID, err := e.ResolveWorkspace(workspaceID)
	if err != nil {
		return nil, err
	}
	e.mu.RLock()
	defer e.mu.RUnlock()
	for _, a := range e.state.Agents {
		if nonEmptyStore(a.WorkspaceID, "personal") == wsID && a.ID == agentID {
			cp := cloneAgentRole(a)
			return &cp, nil
		}
	}
	return nil, ErrNotFound
}

func (e *Engine) UpsertCustomAgent(spec AgentRoleSpec) (AgentRoleSpec, error) {
	wsID, err := e.ResolveWorkspace(spec.WorkspaceID)
	if err != nil {
		return AgentRoleSpec{}, err
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	now := time.Now()
	spec.WorkspaceID = wsID
	if spec.ID == "" {
		spec.ID = genID("agt")
	}
	if spec.MaxSubBudget <= 0 {
		spec.MaxSubBudget = 3.0
	}
	if spec.HealthStatus == "" {
		if spec.Enabled {
			spec.HealthStatus = "healthy"
		} else {
			spec.HealthStatus = "paused"
		}
	}
	for i := range e.state.Agents {
		a := &e.state.Agents[i]
		if nonEmptyStore(a.WorkspaceID, "personal") == wsID && a.ID == spec.ID {
			spec.BuiltIn = a.BuiltIn
			spec.CreatedAt = a.CreatedAt
			spec.UpdatedAt = now
			if !spec.Enabled {
				spec.HealthStatus = "paused"
			} else if spec.HealthStatus == "paused" {
				spec.HealthStatus = "healthy"
			}
			e.state.Agents[i] = cloneAgentRole(spec)
			_ = e.saveLocked()
			return cloneAgentRole(spec), nil
		}
	}
	spec.CreatedAt = now
	spec.UpdatedAt = now
	e.state.Agents = append(e.state.Agents, cloneAgentRole(spec))
	err = e.saveLocked()
	return cloneAgentRole(spec), err
}

func (e *Engine) DeleteCustomAgent(workspaceID, agentID string) error {
	wsID, err := e.ResolveWorkspace(workspaceID)
	if err != nil {
		return err
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	for i, a := range e.state.Agents {
		if nonEmptyStore(a.WorkspaceID, "personal") == wsID && a.ID == agentID {
			if a.BuiltIn {
				return fmt.Errorf("%w: built-in specialist role cannot be deleted (pause it instead)", ErrInvalidInput)
			}
			e.state.Agents = append(e.state.Agents[:i], e.state.Agents[i+1:]...)
			return e.saveLocked()
		}
	}
	return ErrNotFound
}

// ---------------------------------------------------------------------------
// Long-Term Goals & Proactive Suggestions (GOAL-01..06)
// ---------------------------------------------------------------------------

func cloneLongGoal(g LongTermGoal) LongTermGoal {
	b, _ := json.Marshal(g)
	var cp LongTermGoal
	_ = json.Unmarshal(b, &cp)
	return cp
}

func computeGoalProgress(milestones []GoalMilestone) int {
	if len(milestones) == 0 {
		return 0
	}
	score := 0
	for _, m := range milestones {
		switch m.State {
		case "verified":
			score += 100
		case "completed_unverified":
			score += 75
		case "in_progress":
			score += 35
		}
	}
	return score / len(milestones)
}

func (e *Engine) UpsertLongTermGoal(goal LongTermGoal) (LongTermGoal, error) {
	wsID, err := e.ResolveWorkspace(goal.WorkspaceID)
	if err != nil {
		return LongTermGoal{}, err
	}
	if strings.TrimSpace(goal.Title) == "" {
		return LongTermGoal{}, ErrInvalidInput
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	now := time.Now()
	goal.WorkspaceID = wsID
	if goal.ID == "" {
		goal.ID = genID("gol")
	}
	if goal.Status == "" {
		goal.Status = "active"
	}
	if goal.WeeklyBudget <= 0 {
		goal.WeeklyBudget = 20.0
	}
	if goal.ReviewCadence == "" {
		goal.ReviewCadence = "weekly"
	}
	if len(goal.Milestones) == 0 {
		goal.Milestones = []GoalMilestone{
			{ID: genID("ms"), Title: "基线调研与方案确认", State: "pending", UpdatedAt: now},
			{ID: genID("ms"), Title: "核心执行与阶段产物核验", State: "pending", UpdatedAt: now},
			{ID: genID("ms"), Title: "目标达成复盘与归档", State: "pending", UpdatedAt: now},
		}
	}
	for i := range goal.Milestones {
		if goal.Milestones[i].ID == "" {
			goal.Milestones[i].ID = genID("ms")
		}
		if goal.Milestones[i].State == "" {
			goal.Milestones[i].State = "pending"
		}
		if goal.Milestones[i].UpdatedAt.IsZero() {
			goal.Milestones[i].UpdatedAt = now
		}
	}
	goal.ProgressPct = computeGoalProgress(goal.Milestones)
	goal.UpdatedAt = now

	for i := range e.state.LongGoals {
		if e.state.LongGoals[i].ID == goal.ID {
			if err := e.VerifyWorkspaceMatch(wsID, e.state.LongGoals[i].WorkspaceID, "goal", goal.ID); err != nil {
				return LongTermGoal{}, err
			}
			goal.CreatedAt = e.state.LongGoals[i].CreatedAt
			e.state.LongGoals[i] = cloneLongGoal(goal)
			_ = e.saveLocked()
			return cloneLongGoal(goal), nil
		}
	}
	goal.CreatedAt = now
	e.state.LongGoals = append([]LongTermGoal{cloneLongGoal(goal)}, e.state.LongGoals...)
	err = e.saveLocked()
	return cloneLongGoal(goal), err
}

func (e *Engine) ListLongTermGoals(workspaceID, status string) ([]LongTermGoal, error) {
	wsID, err := e.ResolveWorkspace(workspaceID)
	if err != nil {
		return nil, err
	}
	e.mu.RLock()
	defer e.mu.RUnlock()
	var out []LongTermGoal
	for _, g := range e.state.LongGoals {
		if nonEmptyStore(g.WorkspaceID, "personal") != wsID {
			continue
		}
		if status != "" && status != "all" && g.Status != status {
			continue
		}
		out = append(out, cloneLongGoal(g))
	}
	return out, nil
}

func (e *Engine) UpdateGoalMilestone(workspaceID, goalID, milestoneID, state, linkedRunID, artifactID, verifiedBy string) (*LongTermGoal, error) {
	wsID, err := e.ResolveWorkspace(workspaceID)
	if err != nil {
		return nil, err
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	now := time.Now()
	for i := range e.state.LongGoals {
		g := &e.state.LongGoals[i]
		if g.ID != goalID {
			continue
		}
		if err := e.VerifyWorkspaceMatch(wsID, g.WorkspaceID, "goal", goalID); err != nil {
			return nil, err
		}
		for mi := range g.Milestones {
			if g.Milestones[mi].ID == milestoneID || (milestoneID == "" && mi == 0) {
				if state != "" {
					g.Milestones[mi].State = state
				}
				if linkedRunID != "" {
					g.Milestones[mi].LinkedRunID = linkedRunID
				}
				if artifactID != "" {
					g.Milestones[mi].ArtifactID = artifactID
				}
				if verifiedBy != "" {
					g.Milestones[mi].VerifiedBy = verifiedBy
				}
				g.Milestones[mi].UpdatedAt = now
				break
			}
		}
		g.ProgressPct = computeGoalProgress(g.Milestones)
		if g.ProgressPct == 100 && g.Status == "active" {
			g.Status = "completed"
		} else if g.ProgressPct < 100 && g.Status == "completed" {
			g.Status = "active"
		}
		g.UpdatedAt = now
		_ = e.saveLocked()
		cp := cloneLongGoal(*g)
		return &cp, nil
	}
	return nil, ErrNotFound
}

func (e *Engine) AppendGoalReview(workspaceID, goalID string, rev GoalReviewEntry) (*LongTermGoal, error) {
	wsID, err := e.ResolveWorkspace(workspaceID)
	if err != nil {
		return nil, err
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	for i := range e.state.LongGoals {
		g := &e.state.LongGoals[i]
		if g.ID == goalID {
			if err := e.VerifyWorkspaceMatch(wsID, g.WorkspaceID, "goal", goalID); err != nil {
				return nil, err
			}
			if rev.ID == "" {
				rev.ID = genID("rev")
			}
			if rev.CreatedAt.IsZero() {
				rev.CreatedAt = time.Now()
			}
			g.Reviews = append([]GoalReviewEntry{rev}, g.Reviews...)
			g.UpdatedAt = time.Now()
			_ = e.saveLocked()
			cp := cloneLongGoal(*g)
			return &cp, nil
		}
	}
	return nil, ErrNotFound
}

func (e *Engine) DeleteLongTermGoal(workspaceID, goalID string) error {
	wsID, err := e.ResolveWorkspace(workspaceID)
	if err != nil {
		return err
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	for i, g := range e.state.LongGoals {
		if g.ID == goalID {
			if err := e.VerifyWorkspaceMatch(wsID, g.WorkspaceID, "goal", goalID); err != nil {
				return err
			}
			e.state.LongGoals = append(e.state.LongGoals[:i], e.state.LongGoals[i+1:]...)
			return e.saveLocked()
		}
	}
	return ErrNotFound
}

func (e *Engine) CreateProactiveSuggestion(sug ProactiveSuggestion) (*ProactiveSuggestion, error) {
	wsID, err := e.ResolveWorkspace(sug.WorkspaceID)
	if err != nil {
		return nil, err
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	if !e.state.Profile.Privacy.AllowProactiveService {
		return nil, nil
	}
	for _, bt := range e.state.Profile.Privacy.BlockedTopics {
		if bt != "" && strings.Contains(strings.ToLower(sug.Title+" "+sug.Rationale), strings.ToLower(bt)) {
			return nil, nil
		}
	}
	now := time.Now()
	for _, ex := range e.state.Suggestions {
		if ex.WorkspaceID == wsID && ex.DedupeKey != "" && ex.DedupeKey == sug.DedupeKey {
			if ex.Status == "dismissed" && ex.CooldownUntil != nil && now.Before(*ex.CooldownUntil) {
				return nil, nil
			}
			if ex.Status == "pending" {
				cp := ex
				return &cp, nil
			}
		}
	}
	sug.ID = nonEmptyStore(sug.ID, genID("sug"))
	sug.WorkspaceID = wsID
	sug.Status = "pending"
	sug.CreatedAt = now
	e.state.Suggestions = append([]ProactiveSuggestion{sug}, e.state.Suggestions...)
	_ = e.saveLocked()
	cp := sug
	return &cp, nil
}

func (e *Engine) ListProactiveSuggestions(workspaceID, status string) ([]ProactiveSuggestion, error) {
	wsID, err := e.ResolveWorkspace(workspaceID)
	if err != nil {
		return nil, err
	}
	e.mu.RLock()
	defer e.mu.RUnlock()
	var out []ProactiveSuggestion
	for _, s := range e.state.Suggestions {
		if nonEmptyStore(s.WorkspaceID, "personal") != wsID {
			continue
		}
		if status != "" && status != "all" && s.Status != status {
			continue
		}
		out = append(out, s)
	}
	return out, nil
}

func (e *Engine) DecideSuggestion(workspaceID, sugID, decision, spawnedRunID string) (*ProactiveSuggestion, error) {
	wsID, err := e.ResolveWorkspace(workspaceID)
	if err != nil {
		return nil, err
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	now := time.Now()
	for i := range e.state.Suggestions {
		s := &e.state.Suggestions[i]
		if s.ID == sugID {
			if err := e.VerifyWorkspaceMatch(wsID, s.WorkspaceID, "suggestion", sugID); err != nil {
				return nil, err
			}
			if decision == "accept" {
				s.Status = "accepted"
				s.SpawnedRunID = spawnedRunID
			} else {
				s.Status = "dismissed"
				cool := now.Add(72 * time.Hour)
				s.CooldownUntil = &cool
			}
			_ = e.saveLocked()
			cp := *s
			return &cp, nil
		}
	}
	return nil, ErrNotFound
}

// ---------------------------------------------------------------------------
// Server-Side Automations, IANA Timezone/DST Calculation & Idempotency (AUTO-01..06, AT-01)
// ---------------------------------------------------------------------------

func cloneAutomation(a AutomationRule) AutomationRule {
	b, _ := json.Marshal(a)
	var cp AutomationRule
	_ = json.Unmarshal(b, &cp)
	return cp
}

// ComputeNextScheduleTime computes the exact next trigger instant honoring IANA Timezone, DST, and month-end clamping (AUTO-02).
func ComputeNextScheduleTime(rule AutomationRule, from time.Time) *time.Time {
	if !rule.Enabled {
		return nil
	}
	if rule.ValidUntil != nil && !from.Before(*rule.ValidUntil) {
		return nil
	}
	tzName := nonEmptyStore(rule.Timezone, "Asia/Shanghai")
	loc, err := time.LoadLocation(tzName)
	if err != nil {
		loc = time.FixedZone("CST", 8*3600)
	}
	localFrom := from.In(loc)

	switch rule.TriggerKind {
	case "once":
		if rule.OnceAt == nil {
			return nil
		}
		if rule.LastFiredAt != nil {
			return nil
		}
		t := rule.OnceAt.In(loc)
		return &t

	case "interval":
		mins := rule.EveryMinutes
		if mins < 1 {
			mins = 30
		}
		base := localFrom
		if rule.LastFiredAt != nil {
			base = rule.LastFiredAt.In(loc)
		}
		next := base.Add(time.Duration(mins) * time.Minute)
		if !next.After(localFrom) {
			next = localFrom.Add(time.Duration(mins) * time.Minute)
		}
		if rule.ValidUntil != nil && next.After(*rule.ValidUntil) {
			return nil
		}
		return &next

	case "condition":
		mins := 15
		if rule.Condition != nil && rule.Condition.PollMinutes >= 1 {
			mins = rule.Condition.PollMinutes
		}
		next := localFrom.Add(time.Duration(mins) * time.Minute)
		if rule.ValidUntil != nil && next.After(*rule.ValidUntil) {
			return nil
		}
		return &next

	case "daily", "workdays", "weekly":
		allowedWD := map[time.Weekday]bool{}
		switch rule.TriggerKind {
		case "daily":
			for d := time.Sunday; d <= time.Saturday; d++ {
				allowedWD[d] = true
			}
		case "workdays":
			for d := time.Monday; d <= time.Friday; d++ {
				allowedWD[d] = true
			}
		case "weekly":
			if len(rule.DaysOfWeek) == 0 {
				allowedWD[time.Monday] = true
			} else {
				for _, d := range rule.DaysOfWeek {
					if d >= 0 && d <= 6 {
						allowedWD[time.Weekday(d)] = true
					}
				}
			}
		}
		for offset := 0; offset <= 14; offset++ {
			dayRef := localFrom.AddDate(0, 0, offset)
			cand := time.Date(dayRef.Year(), dayRef.Month(), dayRef.Day(), rule.Hour, rule.Minute, 0, 0, loc)
			if !allowedWD[cand.Weekday()] {
				continue
			}
			if cand.After(localFrom) {
				if rule.ValidUntil != nil && cand.After(*rule.ValidUntil) {
					return nil
				}
				return &cand
			}
		}

	case "monthly":
		dom := rule.DayOfMonth
		if dom < 1 {
			dom = 1
		}
		if dom > 31 {
			dom = 31
		}
		for mOffset := 0; mOffset <= 12; mOffset++ {
			firstOfMonth := time.Date(localFrom.Year(), localFrom.Month(), 1, 0, 0, 0, 0, loc).AddDate(0, mOffset, 0)
			lastDay := firstOfMonth.AddDate(0, 1, -1).Day()
			actualDay := dom
			if actualDay > lastDay {
				actualDay = lastDay // Month-end clamp (e.g. Jan 31 -> Feb 28/29!)
			}
			cand := time.Date(firstOfMonth.Year(), firstOfMonth.Month(), actualDay, rule.Hour, rule.Minute, 0, 0, loc)
			if cand.After(localFrom) {
				if rule.ValidUntil != nil && cand.After(*rule.ValidUntil) {
					return nil
				}
				return &cand
			}
		}
	}
	return nil
}

func (e *Engine) UpsertAutomation(rule AutomationRule, previewOnly bool) (AutomationRule, error) {
	wsID, err := e.ResolveWorkspace(rule.WorkspaceID)
	if err != nil {
		return AutomationRule{}, err
	}
	if rule.Timezone == "" {
		rule.Timezone = e.GetProfile().Timezone
	}
	if _, err := time.LoadLocation(rule.Timezone); err != nil {
		return AutomationRule{}, fmt.Errorf("%w: unsupported IANA timezone %q", ErrInvalidInput, rule.Timezone)
	}
	now := time.Now()
	rule.WorkspaceID = wsID
	if rule.ActionMode == "" {
		rule.ActionMode = "task_run"
	}
	if rule.TriggerKind == "" {
		rule.TriggerKind = "daily"
	}
	if rule.DSTPolicy == "" {
		rule.DSTPolicy = "preserve_wall_clock"
	}
	if rule.MissedPolicy == "" {
		rule.MissedPolicy = "merge_latest"
	}
	if rule.ConcurrencyPolicy == "" {
		rule.ConcurrencyPolicy = "skip_if_running"
	}
	// AUTO-06: Mandatory external-write safety — recurring rules NEVER auto-approve external sending or payments!
	rule.ExternalWriteAsDraft = true
	if rule.TriggerKind == "condition" && rule.ValidUntil == nil {
		// AUTO-05: Condition monitors must have a bounded expiration so they never become infinite zombie watchers
		exp := now.Add(90 * 24 * time.Hour)
		rule.ValidUntil = &exp
	}
	rule.NextAt = ComputeNextScheduleTime(rule, now)
	if previewOnly {
		return rule, nil
	}

	e.mu.Lock()
	defer e.mu.Unlock()
	if rule.ID == "" {
		rule.ID = genID("aut")
	}
	rule.UpdatedAt = now
	for i := range e.state.Automations {
		if e.state.Automations[i].ID == rule.ID {
			if err := e.VerifyWorkspaceMatch(wsID, e.state.Automations[i].WorkspaceID, "automation", rule.ID); err != nil {
				return AutomationRule{}, err
			}
			rule.CreatedAt = e.state.Automations[i].CreatedAt
			if len(rule.Occurrences) == 0 {
				rule.Occurrences = e.state.Automations[i].Occurrences
			}
			e.state.Automations[i] = cloneAutomation(rule)
			_ = e.saveLocked()
			return cloneAutomation(rule), nil
		}
	}
	rule.CreatedAt = now
	e.state.Automations = append([]AutomationRule{cloneAutomation(rule)}, e.state.Automations...)
	err = e.saveLocked()
	return cloneAutomation(rule), err
}

func (e *Engine) ListAutomations(workspaceID string) ([]AutomationRule, error) {
	wsID, err := e.ResolveWorkspace(workspaceID)
	if err != nil {
		return nil, err
	}
	e.mu.RLock()
	defer e.mu.RUnlock()
	var out []AutomationRule
	for _, a := range e.state.Automations {
		if nonEmptyStore(a.WorkspaceID, "personal") == wsID {
			out = append(out, cloneAutomation(a))
		}
	}
	return out, nil
}

func (e *Engine) AllAutomationsSnapshot() []AutomationRule {
	e.mu.RLock()
	defer e.mu.RUnlock()
	out := make([]AutomationRule, len(e.state.Automations))
	for i, a := range e.state.Automations {
		out[i] = cloneAutomation(a)
	}
	return out
}

func (e *Engine) DeleteAutomation(workspaceID, scheduleID string) error {
	wsID, err := e.ResolveWorkspace(workspaceID)
	if err != nil {
		return err
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	for i, a := range e.state.Automations {
		if a.ID == scheduleID {
			if err := e.VerifyWorkspaceMatch(wsID, a.WorkspaceID, "automation", scheduleID); err != nil {
				return err
			}
			e.state.Automations = append(e.state.Automations[:i], e.state.Automations[i+1:]...)
			return e.saveLocked()
		}
	}
	return ErrNotFound
}

// ClaimAutomationOccurrence guarantees AT-01 / AUTO-04 idempotency: only one caller across restarts/instances wins!
func (e *Engine) ClaimAutomationOccurrence(scheduleID, occurrenceID string, occ AutomationOccurrence, advanceFrom time.Time) (bool, error) {
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.state.ClaimedOccurrences == nil {
		e.state.ClaimedOccurrences = make(map[string]string)
	}
	if _, already := e.state.ClaimedOccurrences[occurrenceID]; already {
		return false, nil
	}
	for i := range e.state.Automations {
		a := &e.state.Automations[i]
		if a.ID != scheduleID {
			continue
		}
		e.state.ClaimedOccurrences[occurrenceID] = nonEmptyStore(occ.RunID, "claimed")
		now := occ.FiredAt
		if now.IsZero() {
			now = time.Now()
		}
		a.LastFiredAt = &now
		if a.TriggerKind == "once" {
			a.Enabled = false
			a.NextAt = nil
		} else {
			a.NextAt = ComputeNextScheduleTime(*a, advanceFrom)
		}
		a.Occurrences = append([]AutomationOccurrence{occ}, a.Occurrences...)
		if len(a.Occurrences) > 50 {
			a.Occurrences = a.Occurrences[:50]
		}
		a.UpdatedAt = now
		e.appendEventLocked(a.WorkspaceID, "schedule.fired", "", occ.RunID, "", "", a.Title, int64(len(a.Occurrences)), map[string]any{
			"schedule_id": scheduleID, "occurrence_id": occurrenceID, "run_id": occ.RunID,
		})
		return true, e.saveLocked()
	}
	return false, ErrNotFound
}

func (e *Engine) PauseAutomationsUsingConnector(workspaceID, connectorID, reason string) int {
	e.mu.Lock()
	defer e.mu.Unlock()
	paused := 0
	for i := range e.state.Automations {
		a := &e.state.Automations[i]
		if workspaceID != "" && nonEmptyStore(a.WorkspaceID, "personal") != workspaceID {
			continue
		}
		for _, reqConn := range a.RequiredConnectors {
			if strings.EqualFold(reqConn, connectorID) && a.Enabled {
				a.Enabled = false
				a.PausedReason = reason
				a.UpdatedAt = time.Now()
				paused++
				break
			}
		}
	}
	if paused > 0 {
		_ = e.saveLocked()
	}
	return paused
}

// ---------------------------------------------------------------------------
// Versioned Skills & Demonstration Recorder (SKL-01..05)
// ---------------------------------------------------------------------------

func cloneSkillRecord(s SkillRecord) SkillRecord {
	b, _ := json.Marshal(s)
	var cp SkillRecord
	_ = json.Unmarshal(b, &cp)
	return cp
}

func (e *Engine) ListSkills(workspaceID string) ([]SkillRecord, error) {
	wsID, err := e.ResolveWorkspace(workspaceID)
	if err != nil {
		return nil, err
	}
	e.mu.RLock()
	defer e.mu.RUnlock()
	var out []SkillRecord
	for _, s := range e.state.Skills {
		if nonEmptyStore(s.WorkspaceID, "personal") == wsID {
			out = append(out, cloneSkillRecord(s))
		}
	}
	return out, nil
}

func (e *Engine) GetSkillVersion(workspaceID, skillID, version string) (*SkillRecord, *SkillVersion, error) {
	wsID, err := e.ResolveWorkspace(workspaceID)
	if err != nil {
		return nil, nil, err
	}
	e.mu.RLock()
	defer e.mu.RUnlock()
	for _, s := range e.state.Skills {
		if nonEmptyStore(s.WorkspaceID, "personal") == wsID && s.ID == skillID {
			cp := cloneSkillRecord(s)
			targetVer := version
			if targetVer == "" {
				targetVer = cp.LatestVersion
			}
			for i := range cp.Versions {
				if cp.Versions[i].Version == targetVer {
					v := cp.Versions[i]
					return &cp, &v, nil
				}
			}
			if len(cp.Versions) > 0 {
				v := cp.Versions[len(cp.Versions)-1]
				return &cp, &v, nil
			}
			return &cp, nil, ErrNotFound
		}
	}
	return nil, nil, ErrNotFound
}

// PublishSkillVersion appends an immutable version (SKL-02/SKL-05: rejects failed test suites and never overwrites published versions!).
func (e *Engine) PublishSkillVersion(workspaceID, skillID, name, category, summary, limitations string, ver SkillVersion) (SkillRecord, error) {
	wsID, err := e.ResolveWorkspace(workspaceID)
	if err != nil {
		return SkillRecord{}, err
	}
	if !ver.TestsPassed {
		return SkillRecord{}, fmt.Errorf("%w: skill cannot be published until dry-run/test suite passes", ErrInvalidInput)
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	now := time.Now()
	ver.Published = true
	ver.PublishedAt = now

	for i := range e.state.Skills {
		s := &e.state.Skills[i]
		if nonEmptyStore(s.WorkspaceID, "personal") == wsID && s.ID == skillID {
			for _, existing := range s.Versions {
				if existing.Version == ver.Version && existing.Published {
					return SkillRecord{}, fmt.Errorf("%w: version %s is already published and immutable", ErrVersionConflict, ver.Version)
				}
			}
			if ver.Version == "" {
				ver.Version = fmt.Sprintf("1.%d.0", len(s.Versions))
			}
			s.Versions = append(s.Versions, ver)
			s.LatestVersion = ver.Version
			if name != "" {
				s.Name = name
			}
			if summary != "" {
				s.Summary = summary
			}
			if limitations != "" {
				s.Limitations = limitations
			}
			s.UpdatedAt = now
			_ = e.saveLocked()
			return cloneSkillRecord(*s), nil
		}
	}

	if skillID == "" {
		skillID = genID("skl")
	}
	if ver.Version == "" {
		ver.Version = "1.0.0"
	}
	rec := SkillRecord{
		ID:            skillID,
		WorkspaceID:   wsID,
		Name:          nonEmptyStore(name, "自定义技能 "+skillID),
		Category:      nonEmptyStore(category, "routine"),
		Summary:       summary,
		Limitations:   nonEmptyStore(limitations, "继承当前用户权限与逐次敏感审批边界"),
		BuiltIn:       false,
		Enabled:       true,
		LatestVersion: ver.Version,
		Versions:      []SkillVersion{ver},
		CreatedAt:     now,
		UpdatedAt:     now,
	}
	e.state.Skills = append(e.state.Skills, rec)
	err = e.saveLocked()
	return cloneSkillRecord(rec), err
}

func (e *Engine) SaveDemoSession(sess DemoRecordingSession) (DemoRecordingSession, error) {
	wsID, err := e.ResolveWorkspace(sess.WorkspaceID)
	if err != nil {
		return DemoRecordingSession{}, err
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	sess.WorkspaceID = wsID
	if sess.ID == "" {
		sess.ID = genID("dem")
	}
	if sess.StartedAt.IsZero() {
		sess.StartedAt = time.Now()
	}
	for i := range e.state.Demos {
		if e.state.Demos[i].ID == sess.ID {
			if err := e.VerifyWorkspaceMatch(wsID, e.state.Demos[i].WorkspaceID, "demo", sess.ID); err != nil {
				return DemoRecordingSession{}, err
			}
			e.state.Demos[i] = sess
			_ = e.saveLocked()
			return sess, nil
		}
	}
	e.state.Demos = append([]DemoRecordingSession{sess}, e.state.Demos...)
	err = e.saveLocked()
	return sess, err
}

func (e *Engine) GetDemoSession(workspaceID, demoID string) (*DemoRecordingSession, error) {
	wsID, err := e.ResolveWorkspace(workspaceID)
	if err != nil {
		return nil, err
	}
	e.mu.RLock()
	defer e.mu.RUnlock()
	for _, d := range e.state.Demos {
		if d.ID == demoID {
			if err := e.VerifyWorkspaceMatch(wsID, d.WorkspaceID, "demo", demoID); err != nil {
				return nil, err
			}
			cp := d
			cp.Nodes = append([]DemoActionNode(nil), d.Nodes...)
			cp.PendingWrites = append([]string(nil), d.PendingWrites...)
			return &cp, nil
		}
	}
	return nil, ErrNotFound
}

func truncateRunesStore(s string, n int) string {
	r := []rune(strings.TrimSpace(s))
	if len(r) <= n {
		return string(r)
	}
	return string(r[:n]) + "…"
}
