package runtime

import (
	"strings"
	"testing"
)

func TestPlanUserTurnColloquialEmailSendAndSenderRecipientDistinction(t *testing.T) {
	// Case 1: Colloquial "发个邮件给..."
	d1 := PlanUserTurn("发个邮件给lead@corp.example告诉他今晚我要打车回家", nil, 5.0)
	if !d1.NeedsAsyncRun {
		t.Fatalf("expected NeedsAsyncRun=true for colloquial email send")
	}
	if len(d1.InitialPlan.Steps) != 2 || d1.InitialPlan.Steps[0].ToolName != "email.draft" || d1.InitialPlan.Steps[1].ToolName != "email.send" {
		t.Fatalf("expected clean 2-step email.draft -> email.send plan, got: %+v", d1.InitialPlan.Steps)
	}
	to1, _ := d1.InitialPlan.Steps[1].Params["to"].(string)
	subj1, _ := d1.InitialPlan.Steps[1].Params["subject"].(string)
	body1, _ := d1.InitialPlan.Steps[1].Params["body"].(string)
	if to1 != "lead@corp.example" {
		t.Fatalf("expected to=lead@corp.example, got %q", to1)
	}
	if !strings.Contains(subj1, "今晚我要打车回家") || !strings.Contains(body1, "今晚我要打车回家") {
		t.Fatalf("unexpected subject=%q body=%q", subj1, body1)
	}

	// Case 2: Both sender ("用...的邮箱") and recipient ("给...") present -> must pick recipient, never sender!
	d2 := PlanUserTurn("你用bot@corp.example的邮箱给lead@corp.example发个邮件，说我在吃饭", nil, 5.0)
	if !d2.NeedsAsyncRun || len(d2.InitialPlan.Steps) != 2 {
		t.Fatalf("expected 2-step email send plan for dual-address prompt, got: %+v", d2.InitialPlan.Steps)
	}
	from2, _ := d2.InitialPlan.Steps[1].Params["from"].(string)
	to2, _ := d2.InitialPlan.Steps[1].Params["to"].(string)
	subj2, _ := d2.InitialPlan.Steps[1].Params["subject"].(string)
	body2, _ := d2.InitialPlan.Steps[1].Params["body"].(string)
	if from2 != "bot@corp.example" || to2 != "lead@corp.example" {
		t.Fatalf("sender/recipient confused: from=%q to=%q", from2, to2)
	}
	if !strings.Contains(subj2, "我在吃饭") || !strings.Contains(body2, "我在吃饭") {
		t.Fatalf("unexpected subject=%q body=%q", subj2, body2)
	}

	// Case 3: Status follow-up questions must stay inline Q&A, never spawn fake .md runs
	for _, q := range []string{"邮件发送了吗", "不行呀邮件没发送成功", "邮件发出去没？"} {
		dq := PlanUserTurn(q, nil, 5.0)
		if dq.NeedsAsyncRun {
			t.Fatalf("status question %q should be inline Q&A, got NeedsAsyncRun=true", q)
		}
	}

	// Case 4: Inbox summary request remains read-only email.list + todo.extract
	d4 := PlanUserTurn("帮我整理过去 24 小时邮件、日程和待办，生成今日工作简报", nil, 5.0)
	if !d4.NeedsAsyncRun || d4.InitialPlan.Steps[0].ToolName != "email.list" {
		t.Fatalf("expected email.list first for inbox summary, got: %+v", d4.InitialPlan.Steps)
	}
	for _, st := range d4.InitialPlan.Steps {
		if st.ToolName == "email.send" {
			t.Fatalf("inbox summary must not plan email.send")
		}
	}
}
