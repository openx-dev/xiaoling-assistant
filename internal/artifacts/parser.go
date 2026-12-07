package artifacts

import (
	"archive/zip"
	"bytes"
	"compress/zlib"
	"encoding/csv"
	"encoding/hex"
	"encoding/xml"
	"fmt"
	"image"
	_ "image/gif"
	_ "image/jpeg"
	_ "image/png"
	"io"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"unicode/utf16"

	"musegrok-local-linux/internal/knowledge"
)

const (
	MaxAttachmentBytes        = 50 * 1024 * 1024  // 50 MB hard cap per PRD CHAT-03
	MaxZipEntries             = 2000              // Zip-bomb entry count ceiling
	MaxZipDecompressedBytes   = 120 * 1024 * 1024 // 120 MB cumulative decompressed ceiling
	MaxZipCompressionRatio    = 100               // 100:1 max compression ratio guard
)

// ParsedSheet represents one extracted worksheet from an uploaded .xlsx or .csv file (ART-02).
type ParsedSheet struct {
	Name        string     `json:"name"`
	CellRange   string     `json:"cell_range"` // e.g. "Sheet1!A1:D25"
	RowCount    int        `json:"row_count"`
	ColCount    int        `json:"col_count"`
	Headers     []string   `json:"headers,omitempty"`
	PreviewRows [][]string `json:"preview_rows,omitempty"`
}

// ParsedSection represents an addressable page, slide, paragraph block, or table in a document (CHAT-03, ART-02).
type ParsedSection struct {
	Locator string `json:"locator"` // e.g. "Page 1", "Slide 2", "Table 1", "Section 3"
	Title   string `json:"title,omitempty"`
	Content string `json:"content"`
}

// ParsedAttachment is the structured, LLM-ready representation of an uploaded user attachment.
type ParsedAttachment struct {
	Filename        string          `json:"filename"`
	Format          string          `json:"format"`
	MIME            string          `json:"mime"`
	SizeBytes       int64           `json:"size_bytes"`
	ImageWidth      int             `json:"image_width,omitempty"`
	ImageHeight     int             `json:"image_height,omitempty"`
	HasMacros       bool            `json:"has_macros"`
	NeedsOCR        bool            `json:"needs_ocr"`
	Warnings        []string        `json:"warnings,omitempty"`
	Sheets          []ParsedSheet   `json:"sheets,omitempty"`
	Sections        []ParsedSection `json:"sections,omitempty"`
	ExtractedText   string          `json:"extracted_text"`
	RemediationHint string          `json:"remediation_hint,omitempty"`
}

// AttachmentParseError provides user-actionable reasons and fallback guidance when parsing fails (CHAT-03).
type AttachmentParseError struct {
	Code            string `json:"code"`
	Filename        string `json:"filename"`
	Message         string `json:"message"`
	AlternativeHint string `json:"alternative_hint"`
}

func (e *AttachmentParseError) Error() string {
	return fmt.Sprintf("%s (%s): %s", e.Code, e.Filename, e.Message)
}

// ParseAttachment safely parses PDF, DOCX, XLSX, PPTX, CSV, TXT/MD, and common images up to 50MB,
// enforcing zip-bomb protection, Office macro detection, and malicious executable rejection (CHAT-03, ART-02).
func ParseAttachment(filename string, mimeHint string, data []byte) (*ParsedAttachment, error) {
	fn := strings.TrimSpace(filename)
	if fn == "" {
		fn = "attachment.bin"
	}
	if len(data) == 0 {
		return nil, &AttachmentParseError{
			Code:            "ATTACHMENT_EMPTY",
			Filename:        fn,
			Message:         "上传的文件内容为空 (0 字节)",
			AlternativeHint: "请检查原文件是否保存完整后重新上传，或直接粘贴文本内容。",
		}
	}
	if int64(len(data)) > MaxAttachmentBytes {
		return nil, &AttachmentParseError{
			Code:            "ATTACHMENT_TOO_LARGE",
			Filename:        fn,
			Message:         fmt.Sprintf("文件体积 %.2f MB 超过单文件默认上限 50 MB", float64(len(data))/(1024*1024)),
			AlternativeHint: "请拆分大型表格/PDF 分批上传，或导出关键工作表为 CSV 后上传。",
		}
	}

	if blockedReason := detectMaliciousBinary(fn, data); blockedReason != "" {
		return nil, &AttachmentParseError{
			Code:            "MALICIOUS_OR_UNSUPPORTED_BINARY",
			Filename:        fn,
			Message:         blockedReason,
			AlternativeHint: "仅支持 PDF、DOCX、XLSX、PPTX、CSV、TXT、Markdown 及常见图片格式。",
		}
	}

	ext := strings.TrimPrefix(strings.ToLower(filepath.Ext(fn)), ".")
	switch ext {
	case "xlsx", "xlsm":
		return parseXLSXAttachment(fn, ext, data)
	case "docx", "docm":
		return parseDOCXAttachment(fn, ext, data)
	case "pptx", "pptm":
		return parsePPTXAttachment(fn, ext, data)
	case "pdf":
		return parsePDFAttachment(fn, data)
	case "csv", "tsv":
		return parseCSVAttachment(fn, ext, data)
	case "png", "jpg", "jpeg", "gif", "webp", "bmp":
		return parseImageAttachment(fn, ext, mimeHint, data)
	case "txt", "md", "markdown", "json", "log", "xml", "html", "eml":
		return parseTextAttachment(fn, ext, data), nil
	default:
		if strings.HasPrefix(strings.ToLower(mimeHint), "image/") {
			return parseImageAttachment(fn, "image", mimeHint, data)
		}
		if bytes.HasPrefix(data, []byte("%PDF-")) {
			return parsePDFAttachment(fn, data)
		}
		return nil, &AttachmentParseError{
			Code:            "UNSUPPORTED_FORMAT",
			Filename:        fn,
			Message:         fmt.Sprintf("暂不支持解析 .%s 格式文件", ext),
			AlternativeHint: "请将文件另存为 PDF、DOCX、XLSX、PPTX、CSV 或纯文本后重新上传。",
		}
	}
}

func detectMaliciousBinary(filename string, data []byte) string {
	lowExt := strings.ToLower(filepath.Ext(filename))
	switch lowExt {
	case ".exe", ".dll", ".bat", ".cmd", ".msi", ".apk", ".dex", ".so", ".dylib", ".sh", ".scr":
		return "安全拦截：禁止上传可执行程序或脚本安装包 (" + lowExt + ")"
	}
	if len(data) >= 4 {
		if data[0] == 0x7F && data[1] == 'E' && data[2] == 'L' && data[3] == 'F' {
			return "安全拦截：检测到 ELF 可执行二进制载荷"
		}
		if data[0] == 'M' && data[1] == 'Z' && lowExt != ".docx" && lowExt != ".xlsx" && lowExt != ".pptx" {
			return "安全拦截：检测到 Windows PE 可执行二进制载荷"
		}
	}
	return ""
}

func openSafeOfficeZip(filename string, data []byte) (*zip.Reader, bool, []string, error) {
	zr, err := zip.NewReader(bytes.NewReader(data), int64(len(data)))
	if err != nil {
		return nil, false, nil, &AttachmentParseError{
			Code:            "CORRUPTED_OFFICE_ARCHIVE",
			Filename:        filename,
			Message:         "无法打开 Office 压缩容器（文件损坏或格式伪装）",
			AlternativeHint: "请在 Excel/Word/WPS 中重新另存为标准 .xlsx/.docx/.pptx 后上传。",
		}
	}
	if len(zr.File) > MaxZipEntries {
		return nil, false, nil, &AttachmentParseError{
			Code:            "ZIP_BOMB_DETECTED",
			Filename:        filename,
			Message:         fmt.Sprintf("压缩包内部条目数 (%d) 超过安全上限 (%d)", len(zr.File), MaxZipEntries),
			AlternativeHint: "已拦截疑似压缩炸弹文件，请精简附件内容后重试。",
		}
	}

	var totalUncompressed uint64
	hasMacros := false
	var warnings []string

	for _, zf := range zr.File {
		totalUncompressed += zf.UncompressedSize64
		if totalUncompressed > MaxZipDecompressedBytes {
			return nil, false, nil, &AttachmentParseError{
				Code:            "ZIP_BOMB_DETECTED",
				Filename:        filename,
				Message:         "解压后总大小超过 120MB 安全阈值，疑似压缩炸弹",
				AlternativeHint: "请拆分大文件或导出为 CSV/PDF 后上传。",
			}
		}
		if zf.CompressedSize64 > 0 && zf.UncompressedSize64 > 2*1024*1024 {
			ratio := zf.UncompressedSize64 / zf.CompressedSize64
			if ratio > MaxZipCompressionRatio {
				return nil, false, nil, &AttachmentParseError{
					Code:            "ZIP_BOMB_DETECTED",
					Filename:        filename,
					Message:         fmt.Sprintf("高倍压缩比异常 (%d:1)，触发防压缩炸弹保护", ratio),
					AlternativeHint: "请移除异常膨胀表项后重新保存上传。",
				}
			}
		}
		lowName := strings.ToLower(zf.Name)
		if strings.Contains(lowName, "vbaproject.bin") || strings.Contains(lowName, "macrosheets") {
			hasMacros = true
		}
	}

	// Stream-verify actual decompressed byte limit so spoofed zip headers cannot bypass check!
	var actualRead int64
	for _, zf := range zr.File {
		rc, err := zf.Open()
		if err != nil {
			continue
		}
		n, _ := io.Copy(io.Discard, io.LimitReader(rc, MaxZipDecompressedBytes-actualRead+1))
		_ = rc.Close()
		actualRead += n
		if actualRead > MaxZipDecompressedBytes {
			return nil, false, nil, &AttachmentParseError{
				Code:            "ZIP_BOMB_DETECTED",
				Filename:        filename,
				Message:         "实际解压数据流超过 120MB 安全限额",
				AlternativeHint: "请拆分文件后重新上传。",
			}
		}
	}

	if hasMacros {
		warnings = append(warnings, "检测到嵌入的 Office VBA 宏脚本 (vbaProject.bin)，已强制剥离执行权限并仅以纯数据只读提取。")
	}
	return zr, hasMacros, warnings, nil
}

func parseXLSXAttachment(filename, ext string, data []byte) (*ParsedAttachment, error) {
	zr, hasMacros, warnings, err := openSafeOfficeZip(filename, data)
	if err != nil {
		return nil, err
	}
	files := map[string]*zip.File{}
	for _, f := range zr.File {
		files[f.Name] = f
	}

	shared := parseSharedStrings(files["xl/sharedStrings.xml"])
	sheetEntries := parseWorkbookSheetsWithRel(files["xl/workbook.xml"], files["xl/_rels/workbook.xml.rels"])
	if len(sheetEntries) == 0 {
		// Fallback to scanning xl/worksheets/sheet*.xml
		for _, f := range zr.File {
			if strings.HasPrefix(f.Name, "xl/worksheets/sheet") && strings.HasSuffix(f.Name, ".xml") {
				sheetEntries = append(sheetEntries, wbSheetTarget{Name: filepath.Base(f.Name), Path: f.Name})
			}
		}
	}

	var sheets []ParsedSheet
	var sections []ParsedSection
	var textBuf strings.Builder

	for _, se := range sheetEntries {
		zf := files[se.Path]
		if zf == nil {
			continue
		}
		matrix, _, err := inspectWorksheetCells(zf, shared)
		if err != nil {
			continue
		}
		rowCnt := len(matrix)
		colCnt := 0
		for _, r := range matrix {
			if len(r) > colCnt {
				colCnt = len(r)
			}
		}
		cellRange := fmt.Sprintf("%s!A1:A1", se.Name)
		if rowCnt > 0 && colCnt > 0 {
			cellRange = fmt.Sprintf("%s!A1:%s%d", se.Name, excelColName(colCnt-1), rowCnt)
		}
		var headers []string
		if rowCnt > 0 {
			headers = matrix[0]
		}
		previewLimit := minInt(rowCnt, 25)
		ps := ParsedSheet{
			Name:        se.Name,
			CellRange:   cellRange,
			RowCount:    rowCnt,
			ColCount:    colCnt,
			Headers:     headers,
			PreviewRows: matrix[:previewLimit],
		}
		sheets = append(sheets, ps)

		var secText strings.Builder
		secText.WriteString(fmt.Sprintf("### 工作表：%s (%s · %d 行 × %d 列)\n", se.Name, cellRange, rowCnt, colCnt))
		for rIdx := 0; rIdx < previewLimit; rIdx++ {
			secText.WriteString("| " + strings.Join(matrix[rIdx], " | ") + " |\n")
		}
		sections = append(sections, ParsedSection{
			Locator: cellRange,
			Title:   se.Name,
			Content: secText.String(),
		})
		textBuf.WriteString(secText.String() + "\n")
	}

	return &ParsedAttachment{
		Filename:      filename,
		Format:        "xlsx",
		MIME:          mimeForFormat("xlsx"),
		SizeBytes:     int64(len(data)),
		HasMacros:     hasMacros || ext == "xlsm",
		Warnings:      warnings,
		Sheets:        sheets,
		Sections:      sections,
		ExtractedText: strings.TrimSpace(textBuf.String()),
	}, nil
}

type wbSheetTarget struct {
	Name string
	Path string
}

func parseWorkbookSheetsWithRel(wbFile, relFile *zip.File) []wbSheetTarget {
	if wbFile == nil {
		return nil
	}
	relMap := map[string]string{}
	if relFile != nil {
		if rc, err := relFile.Open(); err == nil {
			var rels struct {
				Items []struct {
					ID     string `xml:"Id,attr"`
					Target string `xml:"Target,attr"`
				} `xml:"Relationship"`
			}
			if xml.NewDecoder(io.LimitReader(rc, 4*1024*1024)).Decode(&rels) == nil {
				for _, it := range rels.Items {
					t := strings.TrimPrefix(it.Target, "/")
					if !strings.HasPrefix(t, "xl/") {
						t = "xl/" + t
					}
					relMap[it.ID] = t
				}
			}
			_ = rc.Close()
		}
	}

	rc, err := wbFile.Open()
	if err != nil {
		return nil
	}
	defer rc.Close()
	dec := xml.NewDecoder(io.LimitReader(rc, 4*1024*1024))
	var out []wbSheetTarget
	sheetIdx := 0
	for {
		tok, err := dec.Token()
		if err != nil {
			break
		}
		if se, ok := tok.(xml.StartElement); ok && se.Name.Local == "sheet" {
			sheetIdx++
			var name, rid string
			for _, a := range se.Attr {
				if a.Name.Local == "name" {
					name = a.Value
				} else if a.Name.Local == "id" {
					rid = a.Value
				}
			}
			p := relMap[rid]
			if p == "" {
				p = fmt.Sprintf("xl/worksheets/sheet%d.xml", sheetIdx)
			}
			out = append(out, wbSheetTarget{Name: name, Path: p})
		}
	}
	return out
}

func parseDOCXAttachment(filename, ext string, data []byte) (*ParsedAttachment, error) {
	zr, hasMacros, warnings, err := openSafeOfficeZip(filename, data)
	if err != nil {
		return nil, err
	}
	var docFile *zip.File
	for _, f := range zr.File {
		if f.Name == "word/document.xml" {
			docFile = f
			break
		}
	}
	if docFile == nil {
		return nil, &AttachmentParseError{
			Code:            "CORRUPTED_DOCX",
			Filename:        filename,
			Message:         "DOCX 文件缺少 word/document.xml 正文节点",
			AlternativeHint: "请另存为标准 .docx 或 .pdf 后重试。",
		}
	}

	rc, err := docFile.Open()
	if err != nil {
		return nil, err
	}
	defer rc.Close()

	dec := xml.NewDecoder(io.LimitReader(rc, 24*1024*1024))
	var sections []ParsedSection
	var fullBuf strings.Builder
	paraIdx := 0
	tblIdx := 0

	for {
		tok, err := dec.Token()
		if err != nil {
			break
		}
		se, ok := tok.(xml.StartElement)
		if !ok {
			continue
		}
		if se.Name.Local == "p" {
			txt := collectElementText(dec, se.Name.Local)
			if txt != "" {
				paraIdx++
				sections = append(sections, ParsedSection{
					Locator: fmt.Sprintf("Paragraph %d", paraIdx),
					Content: txt,
				})
				fullBuf.WriteString(txt + "\n\n")
			}
		} else if se.Name.Local == "tbl" {
			tblIdx++
			rows := collectDocxTable(dec)
			if len(rows) > 0 {
				var tb strings.Builder
				for _, r := range rows {
					tb.WriteString("| " + strings.Join(r, " | ") + " |\n")
				}
				sections = append(sections, ParsedSection{
					Locator: fmt.Sprintf("Table %d", tblIdx),
					Title:   fmt.Sprintf("文档内嵌表格 %d", tblIdx),
					Content: tb.String(),
				})
				fullBuf.WriteString(tb.String() + "\n")
			}
		}
	}

	return &ParsedAttachment{
		Filename:      filename,
		Format:        "docx",
		MIME:          mimeForFormat("docx"),
		SizeBytes:     int64(len(data)),
		HasMacros:     hasMacros || ext == "docm",
		Warnings:      warnings,
		Sections:      sections,
		ExtractedText: strings.TrimSpace(fullBuf.String()),
	}, nil
}

func collectElementText(dec *xml.Decoder, endLocal string) string {
	var sb strings.Builder
	depth := 1
	for depth > 0 {
		tok, err := dec.Token()
		if err != nil {
			break
		}
		switch t := tok.(type) {
		case xml.StartElement:
			depth++
			if t.Name.Local == "tab" {
				sb.WriteByte('\t')
			} else if t.Name.Local == "br" {
				sb.WriteByte('\n')
			}
		case xml.EndElement:
			depth--
			if depth == 0 && t.Name.Local == endLocal {
				return strings.TrimSpace(sb.String())
			}
		case xml.CharData:
			sb.Write(t)
		}
	}
	return strings.TrimSpace(sb.String())
}

func collectDocxTable(dec *xml.Decoder) [][]string {
	var rows [][]string
	var curRow []string
	var curCell strings.Builder
	inCell := false
	depth := 1
	for depth > 0 {
		tok, err := dec.Token()
		if err != nil {
			break
		}
		switch t := tok.(type) {
		case xml.StartElement:
			depth++
			if t.Name.Local == "tr" {
				curRow = nil
			} else if t.Name.Local == "tc" {
				inCell = true
				curCell.Reset()
			}
		case xml.EndElement:
			if t.Name.Local == "tc" && inCell {
				curRow = append(curRow, strings.Join(strings.Fields(curCell.String()), " "))
				inCell = false
			} else if t.Name.Local == "tr" && len(curRow) > 0 {
				rows = append(rows, curRow)
			}
			depth--
		case xml.CharData:
			if inCell {
				curCell.Write(t)
			}
		}
	}
	return rows
}

func parsePPTXAttachment(filename, ext string, data []byte) (*ParsedAttachment, error) {
	zr, hasMacros, warnings, err := openSafeOfficeZip(filename, data)
	if err != nil {
		return nil, err
	}
	var slideFiles []*zip.File
	for _, f := range zr.File {
		if strings.HasPrefix(f.Name, "ppt/slides/slide") && strings.HasSuffix(f.Name, ".xml") {
			slideFiles = append(slideFiles, f)
		}
	}
	sort.Slice(slideFiles, func(i, j int) bool {
		return slideFiles[i].Name < slideFiles[j].Name
	})
	var sections []ParsedSection
	var fullBuf strings.Builder
	for idx, sf := range slideFiles {
		rc, err := sf.Open()
		if err != nil {
			continue
		}
		dec := xml.NewDecoder(io.LimitReader(rc, 8*1024*1024))
		var lines []string
		for {
			tok, err := dec.Token()
			if err != nil {
				break
			}
			if se, ok := tok.(xml.StartElement); ok && se.Name.Local == "t" {
				var s string
				if dec.DecodeElement(&s, &se) == nil && strings.TrimSpace(s) != "" {
					lines = append(lines, strings.TrimSpace(s))
				}
			}
		}
		_ = rc.Close()
		loc := fmt.Sprintf("Slide %d", idx+1)
		content := strings.Join(lines, "\n")
		sections = append(sections, ParsedSection{
			Locator: loc,
			Title:   firstOrEmpty(lines),
			Content: content,
		})
		fullBuf.WriteString(fmt.Sprintf("### %s\n%s\n\n", loc, content))
	}
	return &ParsedAttachment{
		Filename:      filename,
		Format:        "pptx",
		MIME:          mimeForFormat("pptx"),
		SizeBytes:     int64(len(data)),
		HasMacros:     hasMacros || ext == "pptm",
		Warnings:      warnings,
		Sections:      sections,
		ExtractedText: strings.TrimSpace(fullBuf.String()),
	}, nil
}

var (
	rePDFPageCount = regexp.MustCompile(`/Type\s*/Page\b`)
	rePDFStream    = regexp.MustCompile(`(?s)<<(.*?)>>\s*stream\r?\n(.*?)\r?\nendstream`)
	rePDFParenTj   = regexp.MustCompile(`\(([^()\\]*(?:\\.[^()\\]*)*)\)\s*Tj`)
	rePDFHexTj     = regexp.MustCompile(`<([0-9A-Fa-f\s]+)>\s*Tj`)
)

func parsePDFAttachment(filename string, data []byte) (*ParsedAttachment, error) {
	if !bytes.HasPrefix(data, []byte("%PDF-")) {
		return nil, &AttachmentParseError{
			Code:            "INVALID_PDF",
			Filename:        filename,
			Message:         "文件缺少标准 %PDF- 头部标识",
			AlternativeHint: "请确认 PDF 未被加密或损坏。",
		}
	}
	rawStr := string(data)
	pageMatches := rePDFPageCount.FindAllStringIndex(rawStr, -1)
	pageCount := len(pageMatches)
	if pageCount == 0 {
		pageCount = 1
	}

	var sections []ParsedSection
	var fullText strings.Builder
	streamMatches := rePDFStream.FindAllSubmatch(data, 200)
	pageIdx := 0

	for _, sm := range streamMatches {
		if len(sm) < 3 {
			continue
		}
		dict := string(sm[1])
		streamBytes := sm[2]
		if strings.Contains(dict, "/FlateDecode") {
			if zr, err := zlib.NewReader(bytes.NewReader(streamBytes)); err == nil {
				inflated, rErr := io.ReadAll(io.LimitReader(zr, 8*1024*1024))
				_ = zr.Close()
				if rErr == nil && len(inflated) > 0 {
					streamBytes = inflated
				}
			}
		}
		txt := extractPDFTextOperators(string(streamBytes))
		if strings.TrimSpace(txt) != "" {
			pageIdx++
			loc := fmt.Sprintf("Page %d", pageIdx)
			sections = append(sections, ParsedSection{
				Locator: loc,
				Content: txt,
			})
			fullText.WriteString(fmt.Sprintf("[%s]\n%s\n\n", loc, txt))
		}
	}

	extracted := strings.TrimSpace(fullText.String())
	needsOCR := false
	var warnings []string
	hint := ""
	if len([]rune(extracted)) < 12 {
		needsOCR = true
		warnings = append(warnings, fmt.Sprintf("该 PDF（共 %d 页）未包含可提取文本图层（疑似扫描件或图片型 PDF），文字位置存在不确定性，需结合视觉多模态 OCR 识别。", pageCount))
		hint = "可将关键页截图上传以触发多模态高精度图表/OCR 解析。"
	}

	return &ParsedAttachment{
		Filename:        filename,
		Format:          "pdf",
		MIME:            "application/pdf",
		SizeBytes:       int64(len(data)),
		NeedsOCR:        needsOCR,
		Warnings:        warnings,
		Sections:        sections,
		ExtractedText:   extracted,
		RemediationHint: hint,
	}, nil
}

func extractPDFTextOperators(content string) string {
	var parts []string
	for _, m := range rePDFParenTj.FindAllStringSubmatch(content, 500) {
		if len(m) == 2 {
			unesc := strings.NewReplacer(`\(`, `(`, `\)`, `)`, `\\`, `\`, `\n`, "\n").Replace(m[1])
			if strings.TrimSpace(unesc) != "" {
				parts = append(parts, unesc)
			}
		}
	}
	for _, m := range rePDFHexTj.FindAllStringSubmatch(content, 500) {
		if len(m) == 2 {
			hexClean := strings.Join(strings.Fields(m[1]), "")
			if decoded, err := hex.DecodeString(hexClean); err == nil && len(decoded) > 0 {
				if len(decoded)%2 == 0 {
					u16 := make([]uint16, len(decoded)/2)
					for i := 0; i < len(u16); i++ {
						u16[i] = uint16(decoded[i*2])<<8 | uint16(decoded[i*2+1])
					}
					s := strings.TrimSpace(string(utf16.Decode(u16)))
					if s != "" {
						parts = append(parts, s)
					}
				}
			}
		}
	}
	return strings.Join(parts, "\n")
}

func parseCSVAttachment(filename, ext string, data []byte) (*ParsedAttachment, error) {
	decoded := knowledge.DecodeTextBytes(data, "text/csv")
	cr := csv.NewReader(strings.NewReader(decoded))
	if ext == "tsv" {
		cr.Comma = '\t'
	}
	cr.FieldsPerRecord = -1
	rows, err := cr.ReadAll()
	if err != nil || len(rows) == 0 {
		return nil, &AttachmentParseError{
			Code:            "INVALID_CSV",
			Filename:        filename,
			Message:         "CSV 表格格式无法解析或内容为空",
			AlternativeHint: "请检查分隔符与引号闭合后重新上传。",
		}
	}
	colCnt := 0
	for _, r := range rows {
		if len(r) > colCnt {
			colCnt = len(r)
		}
	}
	cellRange := fmt.Sprintf("CSV!A1:%s%d", excelColName(maxInt(colCnt-1, 0)), len(rows))
	preview := rows[:minInt(len(rows), 30)]
	var md strings.Builder
	for _, r := range preview {
		md.WriteString("| " + strings.Join(r, " | ") + " |\n")
	}
	sh := ParsedSheet{
		Name:        "CSV",
		CellRange:   cellRange,
		RowCount:    len(rows),
		ColCount:    colCnt,
		Headers:     rows[0],
		PreviewRows: preview,
	}
	return &ParsedAttachment{
		Filename:      filename,
		Format:        "csv",
		MIME:          mimeForFormat("csv"),
		SizeBytes:     int64(len(data)),
		Sheets:        []ParsedSheet{sh},
		Sections:      []ParsedSection{{Locator: cellRange, Title: filename, Content: md.String()}},
		ExtractedText: md.String(),
	}, nil
}

func parseImageAttachment(filename, ext, mimeHint string, data []byte) (*ParsedAttachment, error) {
	cfg, fmtName, err := image.DecodeConfig(bytes.NewReader(data))
	w, h := 0, 0
	var warnings []string
	if err == nil {
		w, h = cfg.Width, cfg.Height
		if fmtName != "" {
			ext = fmtName
		}
	} else {
		warnings = append(warnings, "图片尺寸头采用原始流透传至视觉模型，复杂手写/模糊区域将在识别结果中标注不确定位置。")
	}
	mime := mimeHint
	if mime == "" {
		mime = "image/" + ext
	}
	desc := fmt.Sprintf("[图片附件：%s · 尺寸 %d×%d · %.1f KB]", filename, w, h, float64(len(data))/1024.0)
	return &ParsedAttachment{
		Filename:      filename,
		Format:        ext,
		MIME:          mime,
		SizeBytes:     int64(len(data)),
		ImageWidth:    w,
		ImageHeight:   h,
		NeedsOCR:      true,
		Warnings:      warnings,
		Sections:      []ParsedSection{{Locator: "Image Canvas", Title: filename, Content: desc}},
		ExtractedText: desc,
	}, nil
}

func parseTextAttachment(filename, ext string, data []byte) *ParsedAttachment {
	txt := knowledge.DecodeTextBytes(data, "text/plain")
	runes := []rune(txt)
	var warnings []string
	if len(runes) > 80000 {
		txt = string(runes[:80000])
		warnings = append(warnings, "纯文本长度超过 8 万字符，已按前 80,000 字符提取索引。")
	}
	return &ParsedAttachment{
		Filename:      filename,
		Format:        ext,
		MIME:          "text/plain; charset=utf-8",
		SizeBytes:     int64(len(data)),
		Warnings:      warnings,
		Sections:      []ParsedSection{{Locator: "Lines 1+", Title: filename, Content: txt}},
		ExtractedText: txt,
	}
}

func firstOrEmpty(s []string) string {
	if len(s) > 0 {
		return s[0]
	}
	return ""
}

func minInt(a, b int) int {
	if a < b {
		return a
	}
	return b
}
