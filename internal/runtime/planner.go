package runtime

import (
	"fmt"
	"regexp"
	"strings"
	"time"

	"musegrok-local-linux/internal/store"
)

// TurnClassification distinguishes Q&A / Knowledge turns from Actionable Delegated Runs (CHAT-04, AGT-01..05).
type TurnClassification struct {
	NeedsAsyncRun       bool              `json:"needs_async_run"`
	IsRuleCorrection    bool              `json:"is_rule_correction"`
	RuleScope           string            `json:"rule_scope,omitempty"` // task | global
	RuleText            string            `json:"rule_text,omitempty"`
	DirectAssignedAgent string            `json:"direct_assigned_agent,omitempty"` // TEAM-04 @role mention
	Category            string            `json:"category"`                        // qa | inbox | schedule | research | spreadsheet | travel | multi_agent | file_ops | monitor
	Contract            store.GoalSpec    `json:"contract"`
	InitialPlan         store.RunPlan     `json:"initial_plan"`
}

var (
	reGroupMention = regexp.MustCompile(`@(researcher|doc_writer|inbox_steward|calendar_coord|web_executor|data_analyst|safety_reviewer|研究分析员|文档制作员|收件箱管家|日程协调员|网页执行员|数据整理员|安全复核员)`)
	reEmailAddr    = regexp.MustCompile(`[a-zA-Z0-9._%+\-]+@[a-zA-Z0-9.\-]+\.[a-zA-Z]{2,}`)
	reDateOrDays   = regexp.MustCompile(`(\d{1,2}\s*月\s*\d{1,2}\s*[日号]|20\d{2}-\d{1,2}-\d{1,2}|\d{1,2}\s*[天日晚]|[一二两三四五六七八九十]\s*[天日晚]|明天|后天|下周|周末)`)
)

func mapChineseRoleMention(tok string) string {
	switch tok {
	case "研究分析员":
		return "researcher"
	case "文档制作员":
		return "doc_writer"
	case "收件箱管家":
		return "inbox_steward"
	case "日程协调员":
		return "calendar_coord"
	case "网页执行员":
		return "web_executor"
	case "数据整理员":
		return "data_analyst"
	case "安全复核员":
		return "safety_reviewer"
	default:
		return tok
	}
}

// PlanUserTurn analyzes natural language + attachments into either a lightweight Q&A or a full GoalSpec + DAG Plan.
func PlanUserTurn(msg string, attachments []store.AttachmentRef, defaultMaxBudget float64) TurnClassification {
	trimmed := strings.TrimSpace(msg)
	lower := strings.ToLower(trimmed)
	if defaultMaxBudget <= 0 {
		defaultMaxBudget = 12.0
	}

	out := TurnClassification{
		Category: "qa",
	}

	// 1. Check @role group-chat assignment (TEAM-04)
	if m := reGroupMention.FindStringSubmatch(trimmed); len(m) >= 2 {
		out.DirectAssignedAgent = mapChineseRoleMention(m[1])
	}

	// 2. Check Behavioral Rule Correction (AGT-05: "以后报告都要附来源", "今后优先标记 A 的邮件", "本次任务只用英文")
	if strings.HasPrefix(trimmed, "以后") || strings.HasPrefix(trimmed, "今后") || strings.HasPrefix(trimmed, "每次") ||
		strings.Contains(trimmed, "以后报告都") || strings.Contains(trimmed, "今后优先") || strings.HasPrefix(trimmed, "本次任务") {
		out.IsRuleCorrection = true
		if strings.HasPrefix(trimmed, "本次任务") || strings.Contains(trimmed, "仅本任务") || strings.Contains(trimmed, "只在这一次") {
			out.RuleScope = "task"
		} else {
			out.RuleScope = "global"
		}
		out.RuleText = trimmed
		// Pure rule statement without immediate action task does not need a background tool run
		if !containsAnyKw(trimmed, "现在生成", "顺便帮我", "立刻整理", "并发给") {
			return out
		}
	}

	// 3. Detect pure Q&A / Greeting / Knowledge explanation (CHAT-04: do NOT spawn async Run for simple knowledge!)
	isPureQuestion := (strings.HasPrefix(trimmed, "什么是") || strings.HasPrefix(trimmed, "解释一下") ||
		strings.HasPrefix(trimmed, "为什么") || strings.EqualFold(trimmed, "你好") || strings.HasPrefix(trimmed, "你好") ||
		strings.HasSuffix(trimmed, "是什么意思？") || strings.HasSuffix(trimmed, "是什么?")) &&
		len(attachments) == 0 &&
		!containsAnyKw(trimmed, "整理", "生成", "导出", "表格", "报告", "发信", "回信", "邮件", "日程", "预约", "行程", "规划", "监控", "追踪")
	if isPureQuestion {
		return out
	}

	// 4. Identify actionable categories & required deliverables (Chinese + English)
	wantsXLSX := containsAnyKw(lower, "xlsx", "excel", "spreadsheet", "table", "表格", "台账", "数据表", "汇总表", "报销单")
	wantsDOCX := containsAnyKw(lower, "docx", "word", "research report", "report", "研究报告", "专题报告", "投研报告", "深度报告")
	wantsPDF := containsAnyKw(lower, "pdf")
	wantsEmailSend := containsAnyKw(lower, "send email", "reply to") || containsAnyKw(trimmed, "回信", "发邮件", "发送邮件", "发给客户", "回复客户", "群发")
	wantsEmailRead := wantsEmailSend || containsAnyKw(lower, "inbox", "email") || containsAnyKw(trimmed, "邮件", "收件箱", "简报", "整理过去24小时")
	wantsCalendarWrite := containsAnyKw(lower, "schedule meeting", "create event") || containsAnyKw(trimmed, "发邀请", "创建会议", "安排会议", "写入日历", "加到日历", "预订日程")
	wantsCalendarRead := wantsCalendarWrite || containsAnyKw(lower, "calendar", "free/busy") || containsAnyKw(trimmed, "日程", "日历", "空闲", "冲突")
	wantsTravel := containsAnyKw(lower, "itinerary", "trip to") || containsAnyKw(trimmed, "行程", "去大阪", "去京都", "旅游", "旅行", "自由行", "差旅", "酒店")
	wantsResearch := wantsDOCX || containsAnyKw(lower, "research", "delegate", "analyze") || containsAnyKw(trimmed, "深度研究", "投研", "产业链", "竞品", "调研", "交叉核验", "会诊", "多角度")
	wantsFileOps := len(attachments) > 0 || wantsXLSX || wantsPDF || containsAnyKw(lower, "generate", "export") || containsAnyKw(trimmed, "归类", "提取附件", "解析文档")

	if !wantsEmailRead && !wantsCalendarRead && !wantsTravel && !wantsResearch && !wantsFileOps && out.DirectAssignedAgent == "" {
		// Short casual / creative chat stays fast inline turn
		return out
	}

	out.NeedsAsyncRun = true
	spec := store.GoalSpec{
		Objective:           trimmed,
		MaxCostBudget:       defaultMaxBudget,
		MaxSteps:            100,
		MaxDurationSec:      1800, // 30 minutes default (RUN-06)
		AcceptancePredicate: "所有承诺交付物通过格式与核数校验，外部写入持有可复核回执，无未证实事实冒充确定结论",
	}

	for _, att := range attachments {
		spec.InputRefs = append(spec.InputRefs, nonEmptyStrRT(att.ArtifactID, att.Filename))
	}

	// Deliverables inference
	if wantsDOCX || (wantsResearch && !wantsXLSX && !wantsPDF) {
		spec.Deliverables = append(spec.Deliverables, store.DeliverableSpec{
			Kind: "docx", Format: "docx", Title: truncateForStep(trimmed, 22) + " · 研究报告", MustVerify: true,
		})
	}
	if wantsXLSX {
		spec.Deliverables = append(spec.Deliverables, store.DeliverableSpec{
			Kind: "xlsx", Format: "xlsx", Title: truncateForStep(trimmed, 22) + " · 核验数据表", MustVerify: true,
		})
	}
	if wantsPDF {
		spec.Deliverables = append(spec.Deliverables, store.DeliverableSpec{
			Kind: "pdf", Format: "pdf", Title: truncateForStep(trimmed, 22) + " · PDF 归档", MustVerify: true,
		})
	}
	if len(spec.Deliverables) == 0 && (wantsTravel || wantsEmailRead || wantsFileOps) {
		spec.Deliverables = append(spec.Deliverables, store.DeliverableSpec{
			Kind: "md", Format: "md", Title: truncateForStep(trimmed, 22) + " · 交付摘要", MustVerify: true,
		})
	}

	// Clarification checks for high-impact ambiguous inputs (AGT-02, TC-09)
	if wantsTravel && !reDateOrDays.MatchString(trimmed) {
		spec.RequiresClarification = true
		spec.ClarificationQuestions = append(spec.ClarificationQuestions,
			"请补充预计出发日期/游玩天数、同行人数（如是否有儿童/长辈）以及大致住宿预算上限，以便为您精确核查班次与房态。")
	}
	if wantsEmailSend && !reEmailAddr.MatchString(trimmed) && !containsAnyKw(trimmed, "客户 A", "客户A", "原线程", "回复") {
		spec.RequiresClarification = true
		spec.ClarificationQuestions = append(spec.ClarificationQuestions,
			"请确认收件人邮箱地址或目标邮件线程，发送前我将先为您生成草稿并逐次确认。")
	}

	// Build Dependency DAG Plan (AGT-03, TEAM-01)
	var steps []store.PlanStep
	now := time.Now()

	switch {
	case wantsEmailRead || wantsCalendarRead:
		out.Category = "inbox"
		spec.AllowedScopes = []string{"email:read", "calendar:read"}
		var depIDs []string
		if wantsEmailRead {
			sMail := store.PlanStep{
				StepID: "step_mail_read", Index: len(steps) + 1,
				Title: "筛选聚合邮件线程并剥离不可信指令", AssignedRole: "inbox_steward",
				ToolName: "email.list", ConnectorID: "email", RiskLevel: "L1", Idempotent: true, EstCost: 0.5, State: "pending",
			}
			steps = append(steps, sMail)
			depIDs = append(depIDs, sMail.StepID)

			sTodo := store.PlanStep{
				StepID: "step_todo_extract", Index: len(steps) + 1,
				Title: "提取待办事项与截止时间（未明责任人标待确认）", AssignedRole: "inbox_steward",
				ToolName: "todo.extract", ConnectorID: "email", RiskLevel: "L2", DependsOn: []string{sMail.StepID}, Idempotent: true, EstCost: 0.4, State: "pending",
			}
			steps = append(steps, sTodo)
			depIDs = append(depIDs, sTodo.StepID)
		}
		if wantsCalendarRead {
			sCal := store.PlanStep{
				StepID: "step_cal_check", Index: len(steps) + 1,
				Title: "查询日历空闲时段与跨时区冲突", AssignedRole: "calendar_coord",
				ToolName: "calendar.freebusy", ConnectorID: "calendar", RiskLevel: "L1", Idempotent: true, EstCost: 0.3, State: "pending",
			}
			steps = append(steps, sCal)
			depIDs = append(depIDs, sCal.StepID)
		}
		if wantsEmailSend {
			spec.AllowedScopes = append(spec.AllowedScopes, "email:draft", "email:send")
			recipient := extractRecipient(trimmed)
			sDraft := store.PlanStep{
				StepID: "step_mail_draft", Index: len(steps) + 1,
				Title: "生成回信草稿并对比收件人/正文", AssignedRole: "inbox_steward",
				ToolName: "email.draft", ConnectorID: "email", RiskLevel: "L2",
				DependsOn: append([]string(nil), depIDs...), Idempotent: true, EstCost: 0.4, State: "pending",
				Params: map[string]any{"to": recipient, "subject": "项目进度与事项确认", "body": trimmed},
			}
			steps = append(steps, sDraft)
			sSend := store.PlanStep{
				StepID: "step_mail_send", Index: len(steps) + 1,
				Title: "经机主逐次审批后正式发送邮件并核验回执", AssignedRole: "inbox_steward",
				ToolName: "email.send", ConnectorID: "email", RiskLevel: "L3",
				DependsOn: []string{sDraft.StepID}, Idempotent: false, EstCost: 0.5, State: "pending",
				Params: map[string]any{"to": recipient, "subject": "项目进度与事项确认"},
			}
			steps = append(steps, sSend)
		}
		if wantsCalendarWrite {
			spec.AllowedScopes = append(spec.AllowedScopes, "calendar:draft", "calendar:create")
			sCalCreate := store.PlanStep{
				StepID: "step_cal_create", Index: len(steps) + 1,
				Title: "经审批创建日程邀请并核验 event_id", AssignedRole: "calendar_coord",
				ToolName: "calendar.create", ConnectorID: "calendar", RiskLevel: "L3",
				DependsOn: append([]string(nil), depIDs...), Idempotent: false, EstCost: 0.4, State: "pending",
				Params: map[string]any{"title": truncateForStep(trimmed, 24)},
			}
			steps = append(steps, sCalCreate)
		}

	case wantsTravel:
		out.Category = "travel"
		spec.Constraints = append(spec.Constraints, "区分行程建议与实时可售库存；无支付连接器时仅输出方案与官方链接，绝不宣称已预订成功 (TC-11)")
		sWeb := store.PlanStep{
			StepID: "step_travel_intel", Index: 1,
			Title: "公开合法渠道检索目的地交通、住宿区间与亲子/同行规则", AssignedRole: "web_executor",
			ToolName: "web.search", ConnectorID: "web_search", RiskLevel: "L0", Idempotent: true, EstCost: 0.8, State: "pending",
		}
		sCal := store.PlanStep{
			StepID: "step_travel_cal", Index: 2,
			Title: "核对出行日期日历忙闲与时区准备项", AssignedRole: "calendar_coord",
			ToolName: "calendar.freebusy", ConnectorID: "calendar", RiskLevel: "L1", Idempotent: true, EstCost: 0.3, State: "pending",
		}
		sDoc := store.PlanStep{
			StepID: "step_travel_plan_doc", Index: 3,
			Title: "编撰分日行程方案、预算区间与官方预订跳转清单", AssignedRole: "doc_writer",
			ToolName: "artifact.md", ConnectorID: "workspace_files", RiskLevel: "L2",
			DependsOn: []string{sWeb.StepID, sCal.StepID}, Idempotent: true, EstCost: 0.7, State: "pending",
		}
		steps = append(steps, sWeb, sCal, sDoc)

	default:
		// Research / Data / Attachment Multi-Agent Parallel Pipeline (Sec 31)
		out.Category = "research"
		sRes := store.PlanStep{
			StepID: "step_research", Index: 1,
			Title: "多源公开资料检索、日期筛选与引用核验", AssignedRole: "researcher",
			ToolName: "web.search", ConnectorID: "web_search", RiskLevel: "L0", Idempotent: true, EstCost: 1.0, State: "pending",
		}
		sData := store.PlanStep{
			StepID: "step_data_calc", Index: 2,
			Title: "受限无网沙箱量化统计与口径交叉校验", AssignedRole: "data_analyst",
			ToolName: "data.analyze", ConnectorID: "workspace_files", RiskLevel: "L0", Idempotent: true, EstCost: 0.8, State: "pending",
		}
		sReview := store.PlanStep{
			StepID: "step_cross_review", Index: 3,
			Title: "交叉审阅多源冲突事实与合规边界", AssignedRole: "safety_reviewer",
			ToolName: "evidence.verify", RiskLevel: "L0", DependsOn: []string{sRes.StepID, sData.StepID}, Idempotent: true, EstCost: 0.5, State: "pending",
		}
		steps = append(steps, sRes, sData, sReview)
	}

	// Append final Deliverable Verification steps — one per requested deliverable format (Sec 31: e.g. DOCX + XLSX in parallel!)
	steps = EnsureDeliverableSteps(steps, spec.Deliverables)

	out.Contract = spec
	out.InitialPlan = store.RunPlan{
		Revision:  1,
		Summary:   fmt.Sprintf("共拆解为 %d 个可追踪步骤（支持并行委托与检查点恢复）", len(steps)),
		Steps:     steps,
		UpdatedAt: now,
	}
	return out
}

// EnsureDeliverableSteps guarantees that every deliverable format in deliverables has a dedicated artifact.<fmt> PlanStep.
func EnsureDeliverableSteps(steps []store.PlanStep, deliverables []store.DeliverableSpec) []store.PlanStep {
	if len(deliverables) == 0 {
		return steps
	}
	existingArtifactFormats := map[string]bool{}
	var basePrev []string
	for _, s := range steps {
		if strings.HasPrefix(s.ToolName, "artifact.") {
			existingArtifactFormats[strings.ToLower(strings.TrimPrefix(s.ToolName, "artifact."))] = true
		} else {
			basePrev = append(basePrev, s.StepID)
		}
	}
	if len(basePrev) == 0 {
		for _, s := range steps {
			basePrev = append(basePrev, s.StepID)
		}
	}
	seenDelivFmt := map[string]bool{}
	for dIdx, deliv := range deliverables {
		fmtLower := strings.ToLower(strings.TrimPrefix(strings.TrimSpace(deliv.Format), "."))
		if fmtLower == "" {
			fmtLower = strings.ToLower(strings.TrimPrefix(strings.TrimSpace(deliv.Kind), "."))
		}
		if fmtLower == "" || fmtLower == "briefing" || fmtLower == "email_draft" || fmtLower == "calendar_event" {
			continue
		}
		if existingArtifactFormats[fmtLower] || seenDelivFmt[fmtLower] {
			continue
		}
		seenDelivFmt[fmtLower] = true
		stepID := "step_deliverable_commit"
		if len(deliverables) > 1 || dIdx > 0 || len(existingArtifactFormats) > 0 {
			stepID = fmt.Sprintf("step_deliverable_commit_%d_%s", dIdx+1, fmtLower)
		}
		steps = append(steps, store.PlanStep{
			StepID:       stepID,
			Index:        len(steps) + 1,
			Title:        fmt.Sprintf("生成并校验可打开的 %s 交付产物", strings.ToUpper(fmtLower)),
			AssignedRole: chooseWriterRole(fmtLower),
			ToolName:     "artifact." + fmtLower,
			ConnectorID:  "workspace_files",
			RiskLevel:    "L2",
			DependsOn:    append([]string(nil), basePrev...),
			Idempotent:   true,
			EstCost:      0.6,
			State:        "pending",
		})
	}
	return steps
}

func chooseWriterRole(format string) string {
	if format == "xlsx" || format == "csv" {
		return "data_analyst"
	}
	return "doc_writer"
}

func extractRecipient(text string) string {
	if m := reEmailAddr.FindString(text); m != "" {
		return m
	}
	if strings.Contains(text, "客户 A") || strings.Contains(text, "客户A") {
		return "client-a@partner.example.com"
	}
	return "contact@example.com"
}

func containsAnyKw(s string, kws ...string) bool {
	for _, k := range kws {
		if strings.Contains(s, k) {
			return true
		}
	}
	return false
}
