package artifacts

import (
	"archive/zip"
	"bytes"
	"context"
	"errors"
	"strings"
	"testing"
	"time"
)

func TestAT09DeliverableBuildersVerifierAndCorruptedGate(t *testing.T) {
	vault, err := NewVault(t.TempDir())
	if err != nil {
		t.Fatalf("NewVault failed: %v", err)
	}

	// 1. Run no-network TabularEngine aggregation first (ART-03)
	ds := TabularDataset{
		Name:    "semiconductor_capex",
		Headers: []string{"Region", "Company", "CapexUSD_B", "YoY_Pct"},
		Rows: [][]string{
			{"TW", "TSMC", "32.5", "12.4"},
			{"TW", "ASE", "2.5", "18.0"},
			{"US", "Intel", "24.0", "-5.0"},
			{"KR", "SK Hynix", "14.5", "35.2"},
		},
	}
	qRes, err := ExecuteTabularQuery(context.Background(), ds, TabularQuerySpec{
		GroupBy: []string{"Region"},
		Aggregations: []AggregationSpec{
			{Alias: "TotalCapex_B", Func: "SUM", Column: "CapexUSD_B"},
			{Alias: "CompanyCount", Func: "COUNT", Column: "*"},
		},
		SortByAlias: "TotalCapex_B",
		SortDesc:    true,
	})
	if err != nil || !qRes.TotalsConsistent {
		t.Fatalf("ExecuteTabularQuery failed: err=%v res=%+v", err, qRes)
	}
	if qRes.RawGrandTotals["TotalCapex_B"] != 73.5 {
		t.Fatalf("expected grand total 73.5, got %v", qRes.RawGrandTotals["TotalCapex_B"])
	}

	// 2. Build Multi-Sheet Real OpenXML .xlsx with SUM formulas and commit via AT-09 Gate
	xlsxBytes, err := BuildXLSX(WorkbookSpec{
		Title: "2026全球半导体资本开支汇总",
		Sheets: []SheetSpec{
			{
				Name:           "区域汇总",
				Headers:        qRes.Headers,
				Rows:           qRes.Rows,
				IncludeSummary: true,
			},
			{
				Name:    "公司明细",
				Headers: ds.Headers,
				Rows: [][]any{
					{"TW", "TSMC", 32.5, 12.4},
					{"TW", "ASE", 2.5, 18.0},
					{"US", "Intel", 24.0, -5.0},
					{"KR", "SK Hynix", 14.5, 35.2},
				},
				IncludeSummary: true,
			},
		},
	})
	if err != nil {
		t.Fatalf("BuildXLSX failed: %v", err)
	}

	recXLSX, ticketXLSX, err := vault.CommitDeliverable(CommitRequest{
		WorkspaceID:  "ws_alpha",
		RunID:        "run_101",
		LogicalKey:   "semi_capex.xlsx",
		Title:        "半导体资本开支数据表",
		Filename:     "semi_capex.xlsx",
		Format:       "xlsx",
		Data:         xlsxBytes,
		SourceRefs:   []string{"S1", "S2"},
		ExpectedSums: map[string]float64{"区域汇总.TotalCapex_B": 73.5},
	})
	if err != nil || recXLSX == nil || ticketXLSX == nil {
		t.Fatalf("CommitDeliverable(xlsx) failed: err=%v", err)
	}

	// Re-parse the generated XLSX with 50MB structured parser to verify BOTH sheets are preserved (ART-02)
	parsedXLSX, err := ParseAttachment("semi_capex.xlsx", "", xlsxBytes)
	if err != nil {
		t.Fatalf("ParseAttachment(xlsx) failed: %v", err)
	}
	if len(parsedXLSX.Sheets) != 2 || parsedXLSX.Sheets[0].Name != "区域汇总" || parsedXLSX.Sheets[1].Name != "公司明细" {
		t.Fatalf("expected both sheets preserved in XLSX parser, got %+v", parsedXLSX.Sheets)
	}

	// 3. Build Real OpenXML .docx Report & PDF 1.4 & PPTX and commit
	docSpec := DocumentSpec{
		Title:            "2026 先进封装产业链深度研报",
		Subtitle:         "小灵数字投研团队 · 公开数据交叉核验版",
		ExecutiveSummary: "CoWoS 与 HBM3E 封装产能持续紧平衡，台积电与日月光合计资本开支达 350 亿美元。",
		Sections: []DocSection{
			{
				Heading:    "一、区域资本开支对比",
				Paragraphs: []string{"按公开财报指引汇总，台湾地区先进封装与晶圆代工资本开支位居首位。"},
				Bullets:    []string{"TSMC 先进封装占比提升 [S1]", "HBM 堆叠良率成为关键变量 [S2]"},
				Table: &DocTable{
					Caption: "表 1：分区域资本开支汇总",
					Headers: []string{"区域", "合计开支 (十亿美元)"},
					Rows:    [][]string{{"TW", "35.0"}, {"US", "24.0"}, {"KR", "14.5"}},
				},
			},
		},
		RisksAndCaveats: []string{"本报告仅基于公开财报与产业研报，不构成任何证券投资建议。"},
		Citations: []DocCitation{
			{SourceID: "S1", Title: "TSMC 2026 Capex Guidance", Publisher: "TSMC IR", PublishedAt: "2026-10-18", URL: "https://investor.tsmc.com/"},
			{SourceID: "S2", Title: "HBM Packaging Outlook", Publisher: "TechInsights", PublishedAt: "2026-11-05", URL: "https://www.techinsights.com/"},
		},
	}
	docxBytes, err := BuildDOCX(docSpec)
	if err != nil {
		t.Fatalf("BuildDOCX failed: %v", err)
	}
	recDOCX, _, err := vault.CommitDeliverable(CommitRequest{
		WorkspaceID: "ws_alpha",
		RunID:       "run_101",
		LogicalKey:  "semi_report.docx",
		Filename:    "semi_report.docx",
		Format:      "docx",
		Data:        docxBytes,
		SourceRefs:  []string{"S1", "S2"},
	})
	if err != nil || recDOCX.LatestVersion != 1 {
		t.Fatalf("CommitDeliverable(docx v1) failed: %v", err)
	}

	// Iterative revision creates Version 2 without overwriting Version 1 (Sec 31)
	docSpec.Sections = append(docSpec.Sections, DocSection{
		Heading:    "二、先进封装扩写章节",
		Paragraphs: []string{"新增 CoWoS-L 与 SoIC 路线对比。"},
	})
	docxV2, _ := BuildDOCX(docSpec)
	recDOCXV2, _, err := vault.CommitDeliverable(CommitRequest{
		WorkspaceID: "ws_alpha",
		ArtifactID:  recDOCX.ID,
		RunID:       "run_102",
		Filename:    "semi_report.docx",
		Format:      "docx",
		Data:        docxV2,
		ChangeNote:  "扩写先进封装章节，保留原章节",
	})
	if err != nil || recDOCXV2.LatestVersion != 2 || len(recDOCXV2.Versions) != 2 {
		t.Fatalf("expected version 2 artifact history, got %+v err=%v", recDOCXV2, err)
	}

	// Verify PDF & PPTX builders + parsers
	pdfBytes, err := BuildPDF(docSpec)
	if err != nil {
		t.Fatalf("BuildPDF failed: %v", err)
	}
	if _, _, err := vault.CommitDeliverable(CommitRequest{
		WorkspaceID: "ws_alpha", Filename: "semi_report.pdf", Format: "pdf", Data: pdfBytes,
	}); err != nil {
		t.Fatalf("CommitDeliverable(pdf) failed: %v", err)
	}
	parsedPDF, err := ParseAttachment("semi_report.pdf", "application/pdf", pdfBytes)
	if err != nil || !strings.Contains(parsedPDF.ExtractedText, "2026") {
		t.Fatalf("expected PDF text extraction to find title text, got %+v err=%v", parsedPDF, err)
	}

	pptxBytes, err := BuildPPTX(PresentationSpec{
		Title:  "半导体路演简报",
		Slides: []SlideSpec{{Title: "核心结论", Bullets: []string{"CoWoS 产能翻倍", "HBM 需求强劲"}}},
	})
	if err != nil {
		t.Fatalf("BuildPPTX failed: %v", err)
	}
	parsedPPTX, err := ParseAttachment("deck.pptx", "", pptxBytes)
	if err != nil || !strings.Contains(parsedPPTX.ExtractedText, "CoWoS") {
		t.Fatalf("ParseAttachment(pptx) failed: %+v err=%v", parsedPPTX, err)
	}

	// 4. Hard Gate AT-09 Negative Case: Corrupted XLSX & Wrong Expected Sum MUST fail and emit NO download ticket!
	_, badTicket, err := vault.CommitDeliverable(CommitRequest{
		WorkspaceID: "ws_alpha",
		Filename:    "corrupted.xlsx",
		Format:      "xlsx",
		Data:        []byte("not-a-valid-zip-file"),
	})
	if err == nil || badTicket != nil {
		t.Fatalf("AT-09 violation: corrupted XLSX must be rejected with nil ticket, got err=%v ticket=%v", err, badTicket)
	}
	var valErr *ArtifactValidationError
	if !errors.As(err, &valErr) || valErr.Code != "ARTIFACT_INVALID" {
		t.Fatalf("expected ArtifactValidationError(ARTIFACT_INVALID), got %T: %v", err, err)
	}

	_, mismatchTicket, err := vault.CommitDeliverable(CommitRequest{
		WorkspaceID:  "ws_alpha",
		Filename:     "wrong_sum.xlsx",
		Format:       "xlsx",
		Data:         xlsxBytes,
		ExpectedSums: map[string]float64{"区域汇总.TotalCapex_B": 9999.0},
	})
	if err == nil || mismatchTicket != nil {
		t.Fatal("AT-09 violation: mismatched expected table sum must reject deliverable")
	}

	// 5. Hard Gate AT-05 Workspace Isolation + Revocable Share Link (ART-05)
	if _, err := vault.GetRecord("ws_beta", recXLSX.ID); !errors.Is(err, ErrForbiddenWorkspace) {
		t.Fatalf("AT-05 violation: expected ErrForbiddenWorkspace for cross-tenant read, got %v", err)
	}
	_, _, dlBytes, err := vault.ResolveDownloadTicket(ticketXLSX.Token)
	if err != nil || len(dlBytes) != len(xlsxBytes) {
		t.Fatalf("ResolveDownloadTicket failed: %v", err)
	}
	share, err := vault.CreateShareLink("ws_alpha", recXLSX.ID, 1, time.Hour)
	if err != nil {
		t.Fatalf("CreateShareLink failed: %v", err)
	}
	if _, _, err := vault.ResolveShareToken(share.Token); err != nil {
		t.Fatalf("expected active share link to resolve, got %v", err)
	}
	if err := vault.RevokeShareLink("ws_alpha", share.ShareID); err != nil {
		t.Fatalf("RevokeShareLink failed: %v", err)
	}
	if _, _, err := vault.ResolveShareToken(share.Token); !errors.Is(err, ErrTicketExpired) {
		t.Fatalf("expected revoked share link to fail with ErrTicketExpired, got %v", err)
	}
}

func TestStageSandboxMacroDetectionAndSecurityLimits(t *testing.T) {
	vault, err := NewVault(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	vault.SetRunQuota(1024, 3)

	stage, err := vault.OpenRunStage("ws_alpha", "run_sec_1")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := stage.WriteFile("../escape.txt", []byte("nope")); err == nil {
		t.Fatal("expected stage path traversal to fail")
	}
	if _, err := stage.WriteFile("step1.json", make([]byte, 512)); err != nil {
		t.Fatalf("unexpected write error: %v", err)
	}
	if _, err := stage.WriteFile("too_big.bin", make([]byte, 900)); !errors.Is(err, ErrStageQuotaExceeded) {
		t.Fatalf("expected ErrStageQuotaExceeded, got %v", err)
	}
	if err := stage.SaveCheckpoint(7, "step_parse", map[string]any{"rows": 42}); err != nil {
		t.Fatalf("SaveCheckpoint failed: %v", err)
	}
	cp, err := stage.LoadCheckpoint()
	if err != nil || cp.EventSeq != 7 || cp.StepID != "step_parse" {
		t.Fatalf("LoadCheckpoint mismatch: %+v err=%v", cp, err)
	}

	// Office Macro detection (vbaProject.bin inside .xlsm)
	var macroZip bytes.Buffer
	zw := zip.NewWriter(&macroZip)
	_ = writeZipEntry(zw, "xl/vbaProject.bin", "rem fake vba macro")
	_ = writeZipEntry(zw, "xl/workbook.xml", `<workbook xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main"><sheets><sheet name="Data" sheetId="1"/></sheets></workbook>`)
	_ = writeZipEntry(zw, "xl/worksheets/sheet1.xml", `<worksheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main"><sheetData><row r="1"><c r="A1" t="inlineStr"><is><t>Hello</t></is></c></row></sheetData></worksheet>`)
	_ = zw.Close()

	parsedMacro, err := ParseAttachment("budget.xlsm", "", macroZip.Bytes())
	if err != nil {
		t.Fatalf("ParseAttachment(xlsm) failed: %v", err)
	}
	if !parsedMacro.HasMacros || len(parsedMacro.Warnings) == 0 {
		t.Fatalf("expected HasMacros=true and security warning, got %+v", parsedMacro)
	}

	// Malicious ELF executable disguised as PDF must be blocked
	if _, err := ParseAttachment("invoice.pdf", "application/pdf", []byte{0x7F, 'E', 'L', 'F', 1, 2, 3}); err == nil {
		t.Fatal("expected disguised ELF binary to be blocked")
	}

	// 50MB+ attachment hard cap (CHAT-03)
	over50MB := make([]byte, MaxAttachmentBytes+1024)
	if _, err := ParseAttachment("huge.txt", "text/plain", over50MB); err == nil {
		t.Fatal("expected >50MB attachment to be rejected with ATTACHMENT_TOO_LARGE")
	}

	// Zip-bomb high compression ratio (>100:1 over 2MB) must be blocked (ART-02)
	var bombZip bytes.Buffer
	bzw := zip.NewWriter(&bombZip)
	wEntry, _ := bzw.Create("xl/sharedStrings.xml")
	_, _ = wEntry.Write(bytes.Repeat([]byte("A"), 3*1024*1024)) // 3MB of 'A' compresses >500:1!
	_ = bzw.Close()
	if _, err := ParseAttachment("bomb.xlsx", "", bombZip.Bytes()); err == nil {
		t.Fatal("expected zip-bomb compression ratio >100:1 to be blocked")
	}
}
