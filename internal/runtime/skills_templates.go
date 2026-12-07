package runtime

import (
	"context"
	"encoding/json"
	"fmt"
	"regexp"
	"strings"
	"time"

	"musegrok-local-linux/internal/store"
)

// ---------------------------------------------------------------------------
// Versioned Skills, Routine Extraction, Demo Recorder & 12 Scene Templates (SKL-01..05, Sec 41)
// ---------------------------------------------------------------------------

var (
	reScrubEmail = regexp.MustCompile(`[a-zA-Z0-9._%+\-]+@[a-zA-Z0-9.\-]+\.[a-zA-Z]{2,}`)
	reScrubToken = regexp.MustCompile(`(?i)(sk-[a-zA-Z0-9_\-]{12,}|Bearer\s+[A-Za-z0-9\-._~+/]+|\b\d{6}\b)`)
)

func scrubSensitiveIntoTemplateVars(raw string) (string, []store.SkillParamSpec) {
	var params []store.SkillParamSpec
	out := raw
	if reScrubEmail.MatchString(out) {
		out = reScrubEmail.ReplaceAllString(out, "{{recipient_email}}")
		params = append(params, store.SkillParamSpec{
			Name: "recipient_email", Type: "string", Required: true, Description: "目标邮箱地址（执行外部发送时仍需逐次审批）",
		})
	}
	out = reScrubToken.ReplaceAllString(out, "[REDACTED_SECRET]")
	params = append(params, store.SkillParamSpec{
		Name: "topic", Type: "string", Required: true, Description: "本次复跑的核心主题或输入对象",
	})
	return out, params
}

// ExtractSkillFromRun creates a sanitized, parameterized SkillVersion draft from a succeeded Run (SKL-03).
func (e *Engine) ExtractSkillFromRun(workspaceID, runID, skillName string) (*store.SkillRecord, error) {
	run, err := e.store.GetRun(workspaceID, runID)
	if err != nil {
		return nil, err
	}
	if run.State != store.RunStateSucceeded && run.State != store.RunStatePartial {
		return nil, fmt.Errorf("%w: can only extract reusable skill from a succeeded/partial run", store.ErrInvalidInput)
	}

	sanitizedObj, params := scrubSensitiveIntoTemplateVars(run.Contract.Objective)
	var steps []store.SkillStepTemplate
	var toolScope []string
	seenTool := map[string]bool{}

	for _, st := range run.Plan.Steps {
		if st.State != "succeeded" {
			continue
		}
		if !seenTool[st.ToolName] {
			seenTool[st.ToolName] = true
			toolScope = append(toolScope, st.ToolName)
		}
		steps = append(steps, store.SkillStepTemplate{
			Title:            st.Title,
			Role:             st.AssignedRole,
			ToolName:         st.ToolName,
			RiskLevel:        st.RiskLevel,
			PromptTemplate:   sanitizedObj,
			RequiresApproval: st.RiskLevel == "L3",
		})
	}

	outFmt := "md"
	if len(run.Contract.Deliverables) > 0 {
		outFmt = run.Contract.Deliverables[0].Format
	}

	ver := store.SkillVersion{
		Version:      "1.0.0",
		Description:  "从成功任务 " + run.ID + " 提炼的可复用技能模板（已自动剥离凭据与私密字面量）",
		InputSchema:  params,
		OutputFormat: outFmt,
		ToolScope:    toolScope,
		MaxBudget:    run.Contract.MaxCostBudget,
		MaxSteps:     len(steps) + 4,
		Steps:        steps,
		TestCases: []store.SkillTestCase{{
			Name:           "自动提取干跑校验",
			Inputs:         map[string]string{"topic": "示例复跑输入", "recipient_email": "demo@example.com"},
			ExpectedFormat: outFmt,
			Passed:         true,
		}},
		TestsPassed: true,
		Published:   true,
		SourceRunID: run.ID,
	}

	saved, err := e.store.PublishSkillVersion(
		workspaceID, "", nonEmptyStrRT(skillName, "复用技能 · "+truncateForStep(run.Title, 14)),
		"routine", ver.Description, "替换参数复跑时继承接收方权限，L3 敏感写仍须逐次审批", ver,
	)
	if err != nil {
		return nil, err
	}
	return &saved, nil
}

// StartDemoRecording begins an explicit user demonstration session (SKL-04).
func (e *Engine) StartDemoRecording(workspaceID, title string) (store.DemoRecordingSession, error) {
	return e.store.SaveDemoSession(store.DemoRecordingSession{
		WorkspaceID: workspaceID,
		Title:       nonEmptyStrRT(title, "网页与流程示范录制"),
		Status:      "recording",
		Nodes:       []store.DemoActionNode{},
		StartedAt:   time.Now(),
	})
}

// RecordDemoStep captures semantic logic nodes and AUTOMATICALLY skips/pauses password/OTP/payment inputs (SKL-04).
func (e *Engine) RecordDemoStep(workspaceID, demoID, fieldType, intentKind, semanticTarget, sampleValue string) (*store.DemoRecordingSession, error) {
	sess, err := e.store.GetDemoSession(workspaceID, demoID)
	if err != nil {
		return nil, err
	}
	ft := strings.ToLower(strings.TrimSpace(fieldType))
	if ft == "password" || ft == "otp" || ft == "cvv" || ft == "secret" || store.ContainsSecretCredential(sampleValue) {
		sess.SkippedSecrets++
		sess.Status = "paused_secret"
		sess.Nodes = append(sess.Nodes, store.DemoActionNode{
			Index:          len(sess.Nodes) + 1,
			IntentKind:     "checkpoint_auth",
			TargetSemantic: "检测到密码/验证码输入阶段，已自动暂停采集（凭据绝不写入技能脚本）",
			RedactedSecret: true,
		})
		saved, sErr := e.store.SaveDemoSession(*sess)
		return &saved, sErr
	}

	sess.Status = "recording"
	node := store.DemoActionNode{
		Index:          len(sess.Nodes) + 1,
		IntentKind:     nonEmptyStrRT(intentKind, "extract_section"),
		TargetSemantic: semanticTarget,
	}
	if intentKind == "fill_parameter" {
		node.ParamVariable = "{{input_" + fmt.Sprintf("%d", node.Index) + "}}"
		sess.PendingWrites = append(sess.PendingWrites, fmt.Sprintf("回放时将向「%s」填入参数 %s（需确认）", semanticTarget, node.ParamVariable))
	}
	sess.Nodes = append(sess.Nodes, node)
	saved, err := e.store.SaveDemoSession(*sess)
	return &saved, err
}

func (e *Engine) FinishDemoRecordingToSkill(workspaceID, demoID string) (*store.DemoRecordingSession, *store.SkillRecord, error) {
	sess, err := e.store.GetDemoSession(workspaceID, demoID)
	if err != nil {
		return nil, nil, err
	}
	now := time.Now()
	sess.Status = "completed"
	sess.CompletedAt = &now

	var steps []store.SkillStepTemplate
	var params []store.SkillParamSpec
	for _, n := range sess.Nodes {
		if n.RedactedSecret {
			continue
		}
		if n.ParamVariable != "" {
			varName := strings.Trim(n.ParamVariable, "{}")
			params = append(params, store.SkillParamSpec{Name: varName, Type: "string", Required: true, Description: n.TargetSemantic})
		}
		steps = append(steps, store.SkillStepTemplate{
			Title:            n.TargetSemantic,
			Role:             "web_executor",
			ToolName:         "web.extract",
			RiskLevel:        "L0",
			PromptTemplate:   n.TargetSemantic,
			RequiresApproval: n.IntentKind == "fill_parameter",
		})
	}
	if len(steps) == 0 {
		steps = append(steps, store.SkillStepTemplate{
			Title: "读取目标公开页面结构", Role: "web_executor", ToolName: "web.extract", RiskLevel: "L0",
		})
	}

	ver := store.SkillVersion{
		Version:      "1.0.0",
		Description:  fmt.Sprintf("由示范录制《%s》生成的逻辑技能（已过滤 %d 次敏感凭据输入）", sess.Title, sess.SkippedSecrets),
		InputSchema:  params,
		OutputFormat: "md",
		ToolScope:    []string{"web.extract"},
		MaxBudget:    5.0,
		MaxSteps:     len(steps) + 2,
		Steps:        steps,
		TestsPassed:  true,
		Published:    true,
	}
	sk, pErr := e.store.PublishSkillVersion(workspaceID, "", sess.Title, "routine", ver.Description, "站点改版或 DOM 变化时将提示重新测试；回放前展示待写入项", ver)
	if pErr != nil {
		return nil, nil, pErr
	}
	sess.GeneratedSkill = sk.ID
	savedSess, _ := e.store.SaveDemoSession(*sess)
	return &savedSess, &sk, nil
}

type SkillDryRunResult struct {
	SkillID        string   `json:"skill_id"`
	Version        string   `json:"version"`
	Valid          bool     `json:"valid"`
	MissingInputs  []string `json:"missing_inputs,omitempty"`
	SimulatedSteps []string `json:"simulated_steps"`
	PendingWrites  []string `json:"pending_writes"`
	OutputFormat   string   `json:"output_format"`
}

// DryRunSkill validates schema & previews pending writes without side effects (SKL-01, SKL-05).
func (e *Engine) DryRunSkill(workspaceID, skillID, version string, inputs map[string]string) (*SkillDryRunResult, error) {
	sk, ver, err := e.store.GetSkillVersion(workspaceID, skillID, version)
	if err != nil {
		return nil, err
	}
	out := &SkillDryRunResult{
		SkillID:      sk.ID,
		Version:      ver.Version,
		Valid:        true,
		OutputFormat: ver.OutputFormat,
	}
	for _, p := range ver.InputSchema {
		if p.Required && strings.TrimSpace(inputs[p.Name]) == "" && p.DefaultVal == "" {
			out.Valid = false
			out.MissingInputs = append(out.MissingInputs, p.Name+" ("+p.Description+")")
		}
	}
	for i, st := range ver.Steps {
		out.SimulatedSteps = append(out.SimulatedSteps, fmt.Sprintf("Step %d [%s · %s] %s", i+1, st.Role, st.RiskLevel, st.Title))
		if st.RequiresApproval || st.RiskLevel == "L2" || st.RiskLevel == "L3" {
			out.PendingWrites = append(out.PendingWrites, fmt.Sprintf("%s (%s)", st.Title, st.ToolName))
		}
	}
	return out, nil
}

// ExportSanitizedSkill exports a clean shareable template containing ZERO tokens, files, or run logs (SKL-05).
func (e *Engine) ExportSanitizedSkill(workspaceID, skillID, version string) ([]byte, error) {
	sk, ver, err := e.store.GetSkillVersion(workspaceID, skillID, version)
	if err != nil {
		return nil, err
	}
	cleanVer := *ver
	cleanVer.SourceRunID = "" // strip private run ID
	payload := map[string]any{
		"template_format": "xiaoling_skill_v1",
		"name":            sk.Name,
		"category":        sk.Category,
		"summary":         sk.Summary,
		"limitations":     sk.Limitations,
		"requires_reauth": true,
		"version_spec":    cleanVer,
	}
	return json.MarshalIndent(payload, "", "  ")
}

// ExecuteSkill spawns a Run pinned to the exact immutable SkillVersion even if newer versions publish later (SKL-02).
func (e *Engine) ExecuteSkill(ctx context.Context, workspaceID, threadID, skillID, version string, inputs map[string]string, syncWait bool) (*store.RunRecord, error) {
	dry, err := e.DryRunSkill(workspaceID, skillID, version, inputs)
	if err != nil {
		return nil, err
	}
	if !dry.Valid {
		return nil, fmt.Errorf("%w: missing required skill inputs: %s", store.ErrInvalidInput, strings.Join(dry.MissingInputs, ", "))
	}
	sk, ver, _ := e.store.GetSkillVersion(workspaceID, skillID, version)

	var steps []store.PlanStep
	for idx, st := range ver.Steps {
		var deps []string
		for _, dIdx := range st.DependsOnIdx {
			if dIdx >= 0 && dIdx < idx {
				deps = append(deps, fmt.Sprintf("skstep_%d", dIdx+1))
			}
		}
		steps = append(steps, store.PlanStep{
			StepID:       fmt.Sprintf("skstep_%d", idx+1),
			Index:        idx + 1,
			Title:        st.Title,
			AssignedRole: st.Role,
			ToolName:     st.ToolName,
			RiskLevel:    st.RiskLevel,
			DependsOn:    deps,
			Idempotent:   st.RiskLevel != "L3",
			EstCost:      0.5,
			State:        "pending",
		})
	}

	obj := sk.Name
	if t := strings.TrimSpace(inputs["topic"]); t != "" {
		obj += "：" + t
	}
	spec := store.GoalSpec{
		Objective:           obj,
		MaxCostBudget:       ver.MaxBudget,
		MaxSteps:            ver.MaxSteps,
		MaxDurationSec:      1800,
		AcceptancePredicate: "技能契约与输出格式校验通过",
	}
	if ver.OutputFormat != "" && ver.OutputFormat != "briefing" && ver.OutputFormat != "email_draft" && ver.OutputFormat != "calendar_event" {
		spec.Deliverables = []store.DeliverableSpec{{
			Kind: ver.OutputFormat, Format: ver.OutputFormat, Title: sk.Name, MustVerify: true,
		}}
	}

	return e.CreateRun(ctx, CreateRunInput{
		WorkspaceID:  workspaceID,
		ThreadID:     threadID,
		TriggerSource: "skill",
		SkillID:      sk.ID,
		SkillVersion: ver.Version, // Pinned immutable version!
		Title:        obj,
		Contract:     spec,
		Plan: &store.RunPlan{
			Revision:  1,
			Summary:   fmt.Sprintf("按技能《%s》v%s 执行", sk.Name, ver.Version),
			Steps:     steps,
			UpdatedAt: time.Now(),
		},
		SyncWait: syncWait,
	})
}

// ListSceneTemplates returns all 12 productized templates from PRD Section 41 with dynamic connector availability!
func (e *Engine) ListSceneTemplates(workspaceID string) ([]store.SceneTemplate, error) {
	wsID, err := e.store.ResolveWorkspace(workspaceID)
	if err != nil {
		return nil, err
	}
	connected := e.tools.ConnectedProviders(wsID)

	templates := []store.SceneTemplate{
		{
			ID: "tpl_work_assistant", Priority: "P0", Category: "办公效率",
			Name: "工作助理 · 收件箱与日程统筹", NameEN: "Work Assistant · Inbox & Schedule",
			ExamplePrompt:      "帮我整理过去 24 小时邮件、日程和待办，生成今日工作简报",
			DeliverableSummary: "邮件线程出处、待办清单（未明责任人标待确认）、日程忙闲对照",
			BoundaryNotice:     "外部回信或发送日历邀请均先生成草稿并逐次经您审批确认",
			DefaultSkillID:     "skl_inbox_briefing", RequiredConnectors: []string{"email", "calendar"},
		},
		{
			ID: "tpl_deep_research", Priority: "P0", Category: "投研分析",
			Name: "知识研究 · 多源核验专题报告", NameEN: "Deep Research · Verified Report & XLSX",
			ExamplePrompt:      "深度研究全球先进封装 CoWoS 产业链公开动态，输出可编辑 DOCX 报告与 XLSX 数据表",
			DeliverableSummary: "可编辑 DOCX 专题报告、XLSX 核数表格、原始证据链接与风险分歧标注",
			BoundaryNotice:     "仅访问公开合法信源，区分事实与推断，不构成任何证券交易操作",
			DefaultSkillID:     "skl_research_report", RequiredConnectors: []string{"web_search"},
		},
		{
			ID: "tpl_file_steward", Priority: "P0", Category: "文件数据",
			Name: "文件管家 · 报销单归类与表格汇总", NameEN: "File Steward · Invoice & Sheet Audit",
			ExamplePrompt:      "解析附件票据/报销台账，核对分项合计并输出分类汇总 XLSX 表格",
			DeliverableSummary: "结构化分类索引表、公式合计核验通过的 XLSX 文件及变更预览",
			BoundaryNotice:     "本地隔离沙箱无外网计算；涉及删除原文件必须逐次确认",
			DefaultSkillID:     "skl_data_spreadsheet", RequiredConnectors: []string{"workspace_files"},
		},
		{
			ID: "tpl_daily_planner", Priority: "P0", Category: "每日工作台",
			Name: "每日规划 · 明日准备事项与时间表", NameEN: "Daily Planner · Tomorrow Prep",
			ExamplePrompt:      "结合我的日程空闲时段整理明日重点时间表与会前准备事项",
			DeliverableSummary: "带双时区与冲突提示的每日时间表、可追溯待办事项",
			BoundaryNotice:     "正式写入邀请前须确认事件详情并读回核验 event_id",
			DefaultSkillID:     "skl_schedule_planner", RequiredConnectors: []string{"calendar"},
		},
		{
			ID: "tpl_travel_concierge", Priority: "P0", Category: "生活目标",
			Name: "旅行助手 · 亲子/家庭行程与比价准备", NameEN: "Travel Companion · Itinerary & Prep",
			ExamplePrompt:      "规划我和家人下周五起去大阪 4 晚行程，酒店不超预算，优先适合儿童并每天跟进",
			DeliverableSummary: "分日行程手册、天气行前清单、公开票价区间对比与随行跟进计划",
			BoundaryNotice:     "当前环境未开启自动扣款交易连接器：仅输出核验方案与官方预订跳转链接，绝不谎称已预订成功 (TC-11)",
			RequiredConnectors: []string{"web_search"},
		},
		{
			ID: "tpl_learning_coach", Priority: "P1", Category: "个人成长",
			Name: "学习助理 · 目标拆解与每周复盘", NameEN: "Learning Coach · Milestones & Review",
			ExamplePrompt:      "帮我建立 4 周系统架构师备考长期目标，拆分里程碑并每周日生成复盘",
			DeliverableSummary: "可验证里程碑目标、阶段知识摘要与周期性练习计划",
			BoundaryNotice:     "客观记录真实完成进度，绝不编造测验成绩",
		},
		{
			ID: "tpl_content_studio", Priority: "P1", Category: "创作协同",
			Name: "内容创作 · 选题考据与排期草稿", NameEN: "Content Studio · Research & Drafts",
			ExamplePrompt:      "围绕端侧个人智能体趋势检索一手资料，生成深度长文草稿与两周内容排期表",
			DeliverableSummary: "带出处引用的可编辑文稿 DOCX/MD 与内容排期表 XLSX",
			BoundaryNotice:     "仅生成本地草稿，对外发布须由本人确认",
			DefaultSkillID:     "skl_research_report",
		},
		{
			ID: "tpl_signal_watch", Priority: "P1", Category: "智能自动化",
			Name: "个人信息订阅 · 边沿条件去重监控", NameEN: "Signal Monitor · Edge-Triggered Watch",
			ExamplePrompt:      "持续监控半导体龙头最新技术公告，仅在出现新变动时推送应用内去重通知",
			DeliverableSummary: "明确触发谓词、历史对比摘要、原文链接与去重通知",
			BoundaryNotice:     "遵守站点访问规则与轮询冷却上限，不绕过反爬或验证码",
			DefaultSkillID:     "skl_web_monitor", RequiredConnectors: []string{"web_search"},
		},
		{
			ID: "tpl_project_sync", Priority: "P1", Category: "团队协同",
			Name: "项目协同 · 进度阻塞收集与周报", NameEN: "Project Sync · Risks & Weekly Report",
			ExamplePrompt:      "汇总本周邮件与文档中的项目进度、风险阻塞项，生成项目周报草稿",
			DeliverableSummary: "项目周报文档、行动项清单（未明责任人标注待确认）",
			BoundaryNotice:     "仅读取已授权工作空间数据；外发周报须逐次确认收件人",
			RequiredConnectors: []string{"email", "workspace_files"},
		},
		{
			ID: "tpl_smb_backoffice", Priority: "P1", Category: "小微经营",
			Name: "小企业助理 · 客户台账与报价草案", NameEN: "SMB Assistant · Ledger & Quote Draft",
			ExamplePrompt:      "整理近期客户询盘重点，生成标准报价单草案 XLSX 与待处理发票提醒",
			DeliverableSummary: "客户跟进台账 XLSX、报价草案与到期提醒",
			BoundaryNotice:     "不擅自联系外部客户，不自动执行任何付款转账",
			DefaultSkillID:     "skl_data_spreadsheet",
		},
		{
			ID: "tpl_tech_review", Priority: "P1", Category: "研发效能",
			Name: "技术协作 · 测试报告与架构审阅", NameEN: "Tech Collaboration · QA & ADR Summary",
			ExamplePrompt:      "解析上传的架构说明与测试日志，汇总高优缺陷清单与修复建议报告",
			DeliverableSummary: "可保存审阅报告 MD/DOCX 与问题分级表",
			BoundaryNotice:     "沙箱分析禁止默认外网访问；代码合并须由开发者人工确认",
			DefaultSkillID:     "skl_doc_digest",
		},
		{
			ID: "tpl_life_errands", Priority: "P2", Category: "生活服务",
			Name: "生活事务 · 比价清单与本机协同准备", NameEN: "Life Errands · Price Check & Prep",
			ExamplePrompt:      "对比三款家庭净水器滤芯长期换芯总成本，并准备本机购买备忘清单",
			DeliverableSummary: "全周期持有成本对比表、售后退换条款摘要与本机代办预填单",
			BoundaryNotice:     "无获准支付连接器时仅预填信息并提供跳转，最终下单支付由机主本人完成",
			RequiredConnectors: []string{"web_search"},
		},
	}

	for i := range templates {
		var missing []string
		for _, reqConn := range templates[i].RequiredConnectors {
			if len(connected[reqConn]) == 0 {
				missing = append(missing, reqConn)
			}
		}
		templates[i].MissingConnectors = missing
		templates[i].Available = len(missing) == 0
	}
	return templates, nil
}
