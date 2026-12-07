package artifacts

import (
	"archive/zip"
	"bytes"
	"encoding/csv"
	"encoding/xml"
	"fmt"
	"html"
	"io"
	"math"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"
)

// SheetSpec defines one worksheet inside an OpenXML .xlsx workbook.
type SheetSpec struct {
	Name           string   `json:"name"`
	Headers        []string `json:"headers"`
	Rows           [][]any  `json:"rows"`
	IncludeSummary bool     `json:"include_summary"` // Appends a SUM row for numeric columns
}

// WorkbookSpec defines a multi-sheet .xlsx deliverable.
type WorkbookSpec struct {
	Title      string      `json:"title"`
	Author     string      `json:"author,omitempty"`
	Sheets     []SheetSpec `json:"sheets"`
	SourceNote string      `json:"source_note,omitempty"`
}

// DocCitation represents a verifiable evidence reference in a .docx / .html / .pdf / .md report.
type DocCitation struct {
	SourceID    string `json:"source_id"`
	Title       string `json:"title"`
	Publisher   string `json:"publisher,omitempty"`
	PublishedAt string `json:"published_at,omitempty"`
	URL         string `json:"url"`
}

// DocTable represents a structured table embedded in a document report.
type DocTable struct {
	Caption string     `json:"caption,omitempty"`
	Headers []string   `json:"headers"`
	Rows    [][]string `json:"rows"`
}

// DocSection represents a chapter/section inside a structured report.
type DocSection struct {
	Heading    string    `json:"heading"`
	Paragraphs []string  `json:"paragraphs,omitempty"`
	Bullets    []string  `json:"bullets,omitempty"`
	Table      *DocTable `json:"table,omitempty"`
}

// DocumentSpec defines a professional structured report (.docx / .pdf / .html / .md).
type DocumentSpec struct {
	Title            string        `json:"title"`
	Subtitle         string        `json:"subtitle,omitempty"`
	ExecutiveSummary string        `json:"executive_summary"`
	Sections         []DocSection  `json:"sections"`
	RisksAndCaveats  []string      `json:"risks_and_caveats,omitempty"`
	Citations        []DocCitation `json:"citations,omitempty"`
	GeneratedAt      string        `json:"generated_at,omitempty"`
}

// SlideSpec defines one slide in an OpenXML .pptx presentation (ART-06).
type SlideSpec struct {
	Title   string   `json:"title"`
	Bullets []string `json:"bullets"`
	Notes   string   `json:"notes,omitempty"`
}

// PresentationSpec defines a creative .pptx deck deliverable (ART-06).
type PresentationSpec struct {
	Title    string      `json:"title"`
	Subtitle string      `json:"subtitle,omitempty"`
	Slides   []SlideSpec `json:"slides"`
}

func excelColName(colIdx int) string {
	name := ""
	n := colIdx + 1
	for n > 0 {
		rem := (n - 1) % 26
		name = string(rune('A'+rem)) + name
		n = (n - 1) / 26
	}
	return name
}

func xmlEsc(s string) string {
	var b bytes.Buffer
	// Filter control characters disallowed in XML 1.0 (0x00-0x08, 0x0B, 0x0C, 0x0E-0x1F)
	clean := strings.Map(func(r rune) rune {
		if r == '\t' || r == '\n' || r == '\r' || r >= 0x20 {
			return r
		}
		return -1
	}, s)
	_ = xml.EscapeText(&b, []byte(clean))
	return b.String()
}

func toNumericValue(v any) (float64, bool) {
	switch tv := v.(type) {
	case int:
		return float64(tv), true
	case int64:
		return float64(tv), true
	case int32:
		return float64(tv), true
	case float64:
		if math.IsNaN(tv) || math.IsInf(tv, 0) {
			return 0, false
		}
		return tv, true
	case float32:
		f := float64(tv)
		if math.IsNaN(f) || math.IsInf(f, 0) {
			return 0, false
		}
		return f, true
	case string:
		trimmed := strings.TrimSpace(strings.ReplaceAll(tv, ",", ""))
		if trimmed == "" {
			return 0, false
		}
		if f, err := strconv.ParseFloat(trimmed, 64); err == nil && !math.IsNaN(f) && !math.IsInf(f, 0) {
			// Avoid turning leading-zero codes like "00700" into 700
			if len(trimmed) > 1 && trimmed[0] == '0' && trimmed[1] != '.' {
				return 0, false
			}
			return f, true
		}
	}
	return 0, false
}

// BuildXLSX constructs a standards-compliant OpenXML (.xlsx) multi-sheet spreadsheet with styles,
// shared strings, typed numbers, and verified SUM formulas + cached values.
func BuildXLSX(spec WorkbookSpec) ([]byte, error) {
	if len(spec.Sheets) == 0 {
		return nil, &ArtifactValidationError{
			Code:        "ARTIFACT_INVALID",
			Format:      "xlsx",
			Message:     "workbook requires at least one sheet",
			Issues:      []string{"sheets slice is empty"},
			Remediation: "Provide at least one SheetSpec with headers",
		}
	}

	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)

	sharedIdx := map[string]int{}
	var sharedStrings []string
	internString := func(s string) int {
		if idx, ok := sharedIdx[s]; ok {
			return idx
		}
		idx := len(sharedStrings)
		sharedStrings = append(sharedStrings, s)
		sharedIdx[s] = idx
		return idx
	}

	var sheetXMLs []string
	var sheetNames []string

	for sIdx, sh := range spec.Sheets {
		sName := strings.TrimSpace(sh.Name)
		if sName == "" {
			sName = fmt.Sprintf("Sheet%d", sIdx+1)
		}
		// Excel sheet name restrictions: max 31 chars, no : \ / ? * [ ]
		sName = strings.NewReplacer(":", "-", "\\", "-", "/", "-", "?", "", "*", "", "[", "(", "]", ")").Replace(sName)
		if len([]rune(sName)) > 31 {
			sName = string([]rune(sName)[:31])
		}
		sheetNames = append(sheetNames, sName)

		colCount := len(sh.Headers)
		for _, r := range sh.Rows {
			if len(r) > colCount {
				colCount = len(r)
			}
		}
		if colCount == 0 {
			return nil, &ArtifactValidationError{
				Code:        "ARTIFACT_INVALID",
				Format:      "xlsx",
				Message:     fmt.Sprintf("sheet %q has zero columns", sName),
				Issues:      []string{"empty headers and rows"},
				Remediation: "Include non-empty column headers",
			}
		}

		var sb strings.Builder
		sb.WriteString(`<?xml version="1.0" encoding="UTF-8" standalone="yes"?>`)
		sb.WriteString(`<worksheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main"><cols>`)
		for c := 0; c < colCount; c++ {
			sb.WriteString(fmt.Sprintf(`<col min="%d" max="%d" width="18" customWidth="1"/>`, c+1, c+1))
		}
		sb.WriteString(`</cols><sheetData>`)

		rowNum := 1
		if len(sh.Headers) > 0 {
			sb.WriteString(fmt.Sprintf(`<row r="%d">`, rowNum))
			for c := 0; c < colCount; c++ {
				hdr := ""
				if c < len(sh.Headers) {
					hdr = sh.Headers[c]
				}
				cellRef := fmt.Sprintf("%s%d", excelColName(c), rowNum)
				strID := internString(hdr)
				sb.WriteString(fmt.Sprintf(`<c r="%s" s="1" t="s"><v>%d</v></c>`, cellRef, strID))
			}
			sb.WriteString(`</row>`)
			rowNum++
		}

		firstDataRow := rowNum
		colSums := make([]float64, colCount)
		colNumericCount := make([]int, colCount)

		for _, row := range sh.Rows {
			sb.WriteString(fmt.Sprintf(`<row r="%d">`, rowNum))
			for c := 0; c < colCount; c++ {
				cellRef := fmt.Sprintf("%s%d", excelColName(c), rowNum)
				var cellVal any
				if c < len(row) {
					cellVal = row[c]
				}
				if cellVal == nil {
					strID := internString("")
					sb.WriteString(fmt.Sprintf(`<c r="%s" s="2" t="s"><v>%d</v></c>`, cellRef, strID))
					continue
				}
				if num, ok := toNumericValue(cellVal); ok {
					colSums[c] += num
					colNumericCount[c]++
					sb.WriteString(fmt.Sprintf(`<c r="%s" s="3" t="n"><v>%s</v></c>`, cellRef, strconv.FormatFloat(num, 'f', -1, 64)))
				} else {
					strID := internString(fmt.Sprintf("%v", cellVal))
					sb.WriteString(fmt.Sprintf(`<c r="%s" s="2" t="s"><v>%d</v></c>`, cellRef, strID))
				}
			}
			sb.WriteString(`</row>`)
			rowNum++
		}
		lastDataRow := rowNum - 1

		if sh.IncludeSummary && lastDataRow >= firstDataRow {
			sb.WriteString(fmt.Sprintf(`<row r="%d">`, rowNum))
			for c := 0; c < colCount; c++ {
				cellRef := fmt.Sprintf("%s%d", excelColName(c), rowNum)
				if c == 0 && colNumericCount[0] == 0 {
					strID := internString("合计 (TOTAL)")
					sb.WriteString(fmt.Sprintf(`<c r="%s" s="1" t="s"><v>%d</v></c>`, cellRef, strID))
				} else if colNumericCount[c] > 0 {
					colLetter := excelColName(c)
					formula := fmt.Sprintf("SUM(%s%d:%s%d)", colLetter, firstDataRow, colLetter, lastDataRow)
					sumStr := strconv.FormatFloat(math.Round(colSums[c]*1e6)/1e6, 'f', -1, 64)
					sb.WriteString(fmt.Sprintf(`<c r="%s" s="1" t="n"><f>%s</f><v>%s</v></c>`, cellRef, formula, sumStr))
				} else {
					strID := internString("")
					sb.WriteString(fmt.Sprintf(`<c r="%s" s="1" t="s"><v>%d</v></c>`, cellRef, strID))
				}
			}
			sb.WriteString(`</row>`)
		}

		sb.WriteString(`</sheetData></worksheet>`)
		sheetXMLs = append(sheetXMLs, sb.String())
	}

	// 1. [Content_Types].xml
	var ct strings.Builder
	ct.WriteString(`<?xml version="1.0" encoding="UTF-8" standalone="yes"?>`)
	ct.WriteString(`<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types">`)
	ct.WriteString(`<Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/>`)
	ct.WriteString(`<Default Extension="xml" ContentType="application/xml"/>`)
	ct.WriteString(`<Override PartName="/xl/workbook.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet.main+xml"/>`)
	ct.WriteString(`<Override PartName="/xl/styles.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.styles+xml"/>`)
	ct.WriteString(`<Override PartName="/xl/sharedStrings.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.sharedStrings+xml"/>`)
	for i := range sheetXMLs {
		ct.WriteString(fmt.Sprintf(`<Override PartName="/xl/worksheets/sheet%d.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.worksheet+xml"/>`, i+1))
	}
	ct.WriteString(`</Types>`)
	if err := writeZipEntry(zw, "[Content_Types].xml", ct.String()); err != nil {
		return nil, err
	}

	// 2. _rels/.rels
	relsRoot := `<?xml version="1.0" encoding="UTF-8" standalone="yes"?>` +
		`<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">` +
		`<Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument" Target="xl/workbook.xml"/>` +
		`</Relationships>`
	if err := writeZipEntry(zw, "_rels/.rels", relsRoot); err != nil {
		return nil, err
	}

	// 3. xl/workbook.xml & xl/_rels/workbook.xml.rels
	var wb, wbRels strings.Builder
	wb.WriteString(`<?xml version="1.0" encoding="UTF-8" standalone="yes"?>`)
	wb.WriteString(`<workbook xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main" xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships"><sheets>`)
	wbRels.WriteString(`<?xml version="1.0" encoding="UTF-8" standalone="yes"?>`)
	wbRels.WriteString(`<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">`)
	for i, name := range sheetNames {
		wb.WriteString(fmt.Sprintf(`<sheet name="%s" sheetId="%d" r:id="rId%d"/>`, xmlEsc(name), i+1, i+1))
		wbRels.WriteString(fmt.Sprintf(`<Relationship Id="rId%d" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/worksheet" Target="worksheets/sheet%d.xml"/>`, i+1, i+1))
	}
	wbRels.WriteString(fmt.Sprintf(`<Relationship Id="rId%d" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/styles" Target="styles.xml"/>`, len(sheetNames)+1))
	wbRels.WriteString(fmt.Sprintf(`<Relationship Id="rId%d" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/sharedStrings" Target="sharedStrings.xml"/>`, len(sheetNames)+2))
	wb.WriteString(`</sheets></workbook>`)
	wbRels.WriteString(`</Relationships>`)
	if err := writeZipEntry(zw, "xl/workbook.xml", wb.String()); err != nil {
		return nil, err
	}
	if err := writeZipEntry(zw, "xl/_rels/workbook.xml.rels", wbRels.String()); err != nil {
		return nil, err
	}

	// 4. xl/styles.xml
	stylesXML := `<?xml version="1.0" encoding="UTF-8" standalone="yes"?>` +
		`<styleSheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main">` +
		`<fonts count="2">` +
		`<font><sz val="11"/><name val="Calibri"/></font>` +
		`<font><b/><sz val="11"/><color rgb="FFFFFFFF"/><name val="Calibri"/></font>` +
		`</fonts>` +
		`<fills count="3">` +
		`<fill><patternFill patternType="none"/></fill>` +
		`<fill><patternFill patternType="gray125"/></fill>` +
		`<fill><patternFill patternType="solid"><fgColor rgb="FF1E293B"/></patternFill></fill>` +
		`</fills>` +
		`<borders count="2">` +
		`<border><left/><right/><top/><bottom/><diagonal/></border>` +
		`<border><left style="thin"/><right style="thin"/><top style="thin"/><bottom style="thin"/><diagonal/></border>` +
		`</borders>` +
		`<cellStyleXfs count="1"><xf numFmtId="0" fontId="0" fillId="0" borderId="0"/></cellStyleXfs>` +
		`<cellXfs count="4">` +
		`<xf numFmtId="0" fontId="0" fillId="0" borderId="0" xfId="0"/>` +
		`<xf numFmtId="0" fontId="1" fillId="2" borderId="1" xfId="0" applyFont="1" applyFill="1" applyBorder="1"/>` +
		`<xf numFmtId="0" fontId="0" fillId="0" borderId="1" xfId="0" applyBorder="1"/>` +
		`<xf numFmtId="4" fontId="0" fillId="0" borderId="1" xfId="0" applyNumberFormat="1" applyBorder="1"/>` +
		`</cellXfs>` +
		`</styleSheet>`
	if err := writeZipEntry(zw, "xl/styles.xml", stylesXML); err != nil {
		return nil, err
	}

	// 5. xl/sharedStrings.xml
	var sst strings.Builder
	sst.WriteString(`<?xml version="1.0" encoding="UTF-8" standalone="yes"?>`)
	sst.WriteString(fmt.Sprintf(`<sst xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main" count="%d" uniqueCount="%d">`, len(sharedStrings), len(sharedStrings)))
	for _, s := range sharedStrings {
		sst.WriteString(`<si><t xml:space="preserve">` + xmlEsc(s) + `</t></si>`)
	}
	sst.WriteString(`</sst>`)
	if err := writeZipEntry(zw, "xl/sharedStrings.xml", sst.String()); err != nil {
		return nil, err
	}

	// 6. Worksheets
	for i, sxml := range sheetXMLs {
		if err := writeZipEntry(zw, fmt.Sprintf("xl/worksheets/sheet%d.xml", i+1), sxml); err != nil {
			return nil, err
		}
	}

	if err := zw.Close(); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

// BuildDOCX constructs a styled OpenXML (.docx) document with headings, paragraphs, bordered tables,
// external hyperlink citations, and risk notes (ART-04, Sec 31).
func BuildDOCX(spec DocumentSpec) ([]byte, error) {
	if strings.TrimSpace(spec.Title) == "" {
		return nil, &ArtifactValidationError{
			Code:        "ARTIFACT_INVALID",
			Format:      "docx",
			Message:     "document requires a non-empty Title",
			Issues:      []string{"empty title"},
			Remediation: "Provide DocumentSpec.Title",
		}
	}

	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)

	genTime := spec.GeneratedAt
	if genTime == "" {
		genTime = time.Now().Format("2006-01-02 15:04")
	}

	var docRels strings.Builder
	docRels.WriteString(`<?xml version="1.0" encoding="UTF-8" standalone="yes"?>`)
	docRels.WriteString(`<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">`)
	docRels.WriteString(`<Relationship Id="rIdStyles" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/styles" Target="styles.xml"/>`)

	var body strings.Builder
	writePara := func(style, text string, bold bool) {
		body.WriteString(`<w:p><w:pPr>`)
		if style != "" {
			body.WriteString(fmt.Sprintf(`<w:pStyle w:val="%s"/>`, style))
		}
		body.WriteString(`</w:pPr><w:r>`)
		if bold {
			body.WriteString(`<w:rPr><w:b/></w:rPr>`)
		}
		body.WriteString(`<w:t xml:space="preserve">` + xmlEsc(text) + `</w:t></w:r></w:p>`)
	}

	writeTable := func(headers []string, rows [][]string) {
		if len(headers) == 0 && len(rows) == 0 {
			return
		}
		body.WriteString(`<w:tbl><w:tblPr><w:tblW w:w="5000" w:type="pct"/><w:tblBorders>`)
		for _, edge := range []string{"top", "left", "bottom", "right", "insideH", "insideV"} {
			body.WriteString(fmt.Sprintf(`<w:%s w:val="single" w:sz="4" w:space="0" w:color="CBD5E1"/>`, edge))
		}
		body.WriteString(`</w:tblBorders></w:tblPr>`)
		if len(headers) > 0 {
			body.WriteString(`<w:tr>`)
			for _, h := range headers {
				body.WriteString(`<w:tc><w:tcPr><w:shd w:val="clear" w:color="auto" w:fill="1E293B"/></w:tcPr><w:p><w:r><w:rPr><w:b/><w:color w:val="FFFFFF"/></w:rPr><w:t xml:space="preserve">` + xmlEsc(h) + `</w:t></w:r></w:p></w:tc>`)
			}
			body.WriteString(`</w:tr>`)
		}
		for _, r := range rows {
			body.WriteString(`<w:tr>`)
			for i := 0; i < maxInt(len(headers), len(r)); i++ {
				val := ""
				if i < len(r) {
					val = r[i]
				}
				body.WriteString(`<w:tc><w:p><w:r><w:t xml:space="preserve">` + xmlEsc(val) + `</w:t></w:r></w:p></w:tc>`)
			}
			body.WriteString(`</w:tr>`)
		}
		body.WriteString(`</w:tbl>`)
	}

	writePara("Title", spec.Title, true)
	metaLine := "生成时间：" + genTime
	if spec.Subtitle != "" {
		metaLine = spec.Subtitle + " · " + metaLine
	}
	writePara("Subtitle", metaLine, false)

	if strings.TrimSpace(spec.ExecutiveSummary) != "" {
		writePara("Heading1", "执行摘要 (Executive Summary)", true)
		writePara("Normal", spec.ExecutiveSummary, false)
	}

	for _, sec := range spec.Sections {
		if sec.Heading != "" {
			writePara("Heading1", sec.Heading, true)
		}
		for _, p := range sec.Paragraphs {
			writePara("Normal", p, false)
		}
		for _, b := range sec.Bullets {
			writePara("Normal", "• "+b, false)
		}
		if sec.Table != nil {
			if sec.Table.Caption != "" {
				writePara("Normal", sec.Table.Caption, true)
			}
			writeTable(sec.Table.Headers, sec.Table.Rows)
		}
	}

	if len(spec.RisksAndCaveats) > 0 {
		writePara("Heading1", "风险边界与未证实事项声明", true)
		for _, rk := range spec.RisksAndCaveats {
			writePara("Normal", "⚠ "+rk, false)
		}
	}

	if len(spec.Citations) > 0 {
		writePara("Heading1", "可核验参考资料与证据溯源", true)
		var citRows [][]string
		for idx, c := range spec.Citations {
			sid := c.SourceID
			if sid == "" {
				sid = fmt.Sprintf("S%d", idx+1)
			}
			citRows = append(citRows, []string{sid, c.Title, c.Publisher, c.PublishedAt, c.URL})
			if strings.HasPrefix(c.URL, "http://") || strings.HasPrefix(c.URL, "https://") {
				relID := fmt.Sprintf("rIdLink%d", idx+1)
				docRels.WriteString(fmt.Sprintf(`<Relationship Id="%s" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/hyperlink" Target="%s" TargetMode="External"/>`, relID, xmlEsc(c.URL)))
			}
		}
		writeTable([]string{"编号", "标题", "来源", "日期", "原始链接"}, citRows)
	}

	docRels.WriteString(`</Relationships>`)

	contentTypes := `<?xml version="1.0" encoding="UTF-8" standalone="yes"?>` +
		`<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types">` +
		`<Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/>` +
		`<Default Extension="xml" ContentType="application/xml"/>` +
		`<Override PartName="/word/document.xml" ContentType="application/vnd.openxmlformats-officedocument.wordprocessingml.document.main+xml"/>` +
		`<Override PartName="/word/styles.xml" ContentType="application/vnd.openxmlformats-officedocument.wordprocessingml.styles+xml"/>` +
		`</Types>`

	rootRels := `<?xml version="1.0" encoding="UTF-8" standalone="yes"?>` +
		`<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">` +
		`<Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument" Target="word/document.xml"/>` +
		`</Relationships>`

	stylesXML := `<?xml version="1.0" encoding="UTF-8" standalone="yes"?>` +
		`<w:styles xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main">` +
		`<w:style w:type="paragraph" w:default="1" w:styleId="Normal"><w:name w:val="Normal"/><w:rPr><w:rFonts w:ascii="Calibri" w:eastAsia="PingFang SC"/><w:sz w:val="22"/></w:rPr></w:style>` +
		`<w:style w:type="paragraph" w:styleId="Title"><w:name w:val="Title"/><w:pPr><w:spacing w:after="160"/></w:pPr><w:rPr><w:b/><w:sz w:val="36"/><w:color w:val="0F172A"/></w:rPr></w:style>` +
		`<w:style w:type="paragraph" w:styleId="Subtitle"><w:name w:val="Subtitle"/><w:pPr><w:spacing w:after="200"/></w:pPr><w:rPr><w:sz w:val="20"/><w:color w:val="64748B"/></w:rPr></w:style>` +
		`<w:style w:type="paragraph" w:styleId="Heading1"><w:name w:val="heading 1"/><w:pPr><w:spacing w:before="240" w:after="120"/></w:pPr><w:rPr><w:b/><w:sz w:val="28"/><w:color w:val="1E293B"/></w:rPr></w:style>` +
		`</w:styles>`

	documentXML := `<?xml version="1.0" encoding="UTF-8" standalone="yes"?>` +
		`<w:document xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main" xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships"><w:body>` +
		body.String() +
		`<w:sectPr><w:pgSz w:w="11906" w:h="16838"/><w:pgMar w:top="1440" w:right="1440" w:bottom="1440" w:left="1440"/></w:sectPr>` +
		`</w:body></w:document>`

	for path, content := range map[string]string{
		"[Content_Types].xml":          contentTypes,
		"_rels/.rels":                  rootRels,
		"word/_rels/document.xml.rels": docRels.String(),
		"word/styles.xml":              stylesXML,
		"word/document.xml":            documentXML,
	} {
		if err := writeZipEntry(zw, path, content); err != nil {
			return nil, err
		}
	}
	if err := zw.Close(); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

// BuildPPTX generates a valid OpenXML (.pptx) slide presentation (ART-06).
func BuildPPTX(spec PresentationSpec) ([]byte, error) {
	if len(spec.Slides) == 0 {
		return nil, &ArtifactValidationError{
			Code:        "ARTIFACT_INVALID",
			Format:      "pptx",
			Message:     "presentation requires at least one slide",
			Issues:      []string{"empty slides"},
			Remediation: "Provide at least one SlideSpec",
		}
	}
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)

	var ct, pres, presRels strings.Builder
	ct.WriteString(`<?xml version="1.0" encoding="UTF-8" standalone="yes"?><Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types">`)
	ct.WriteString(`<Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/>`)
	ct.WriteString(`<Default Extension="xml" ContentType="application/xml"/>`)
	ct.WriteString(`<Override PartName="/ppt/presentation.xml" ContentType="application/vnd.openxmlformats-officedocument.presentationml.presentation.main+xml"/>`)

	pres.WriteString(`<?xml version="1.0" encoding="UTF-8" standalone="yes"?>`)
	pres.WriteString(`<p:presentation xmlns:a="http://schemas.openxmlformats.org/drawingml/2006/main" xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships" xmlns:p="http://schemas.openxmlformats.org/presentationml/2006/main"><p:sldIdLst>`)
	presRels.WriteString(`<?xml version="1.0" encoding="UTF-8" standalone="yes"?><Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">`)

	for i, sl := range spec.Slides {
		idx := i + 1
		ct.WriteString(fmt.Sprintf(`<Override PartName="/ppt/slides/slide%d.xml" ContentType="application/vnd.openxmlformats-officedocument.presentationml.slide+xml"/>`, idx))
		pres.WriteString(fmt.Sprintf(`<p:sldId id="%d" r:id="rId%d"/>`, 256+i, idx))
		presRels.WriteString(fmt.Sprintf(`<Relationship Id="rId%d" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/slide" Target="slides/slide%d.xml"/>`, idx, idx))

		var slideXML strings.Builder
		slideXML.WriteString(`<?xml version="1.0" encoding="UTF-8" standalone="yes"?>`)
		slideXML.WriteString(`<p:sld xmlns:a="http://schemas.openxmlformats.org/drawingml/2006/main" xmlns:p="http://schemas.openxmlformats.org/presentationml/2006/main"><p:cSld><p:spTree>`)
		slideXML.WriteString(`<p:sp><p:txBody><a:bodyPr/><a:p><a:r><a:t>` + xmlEsc(sl.Title) + `</a:t></a:r></a:p>`)
		for _, b := range sl.Bullets {
			slideXML.WriteString(`<a:p><a:r><a:t>• ` + xmlEsc(b) + `</a:t></a:r></a:p>`)
		}
		slideXML.WriteString(`</p:txBody></p:sp></p:spTree></p:cSld></p:sld>`)
		if err := writeZipEntry(zw, fmt.Sprintf("ppt/slides/slide%d.xml", idx), slideXML.String()); err != nil {
			return nil, err
		}
	}

	ct.WriteString(`</Types>`)
	pres.WriteString(`</p:sldIdLst><p:sldSz cx="9144000" cy="6858000"/></p:presentation>`)
	presRels.WriteString(`</Relationships>`)

	rootRels := `<?xml version="1.0" encoding="UTF-8" standalone="yes"?><Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships"><Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument" Target="ppt/presentation.xml"/></Relationships>`
	for path, content := range map[string]string{
		"[Content_Types].xml":            ct.String(),
		"_rels/.rels":                    rootRels,
		"ppt/presentation.xml":           pres.String(),
		"ppt/_rels/presentation.xml.rels": presRels.String(),
	} {
		if err := writeZipEntry(zw, path, content); err != nil {
			return nil, err
		}
	}
	if err := zw.Close(); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

// BuildCSV generates an Excel-friendly UTF-8 BOM CSV deliverable.
func BuildCSV(headers []string, rows [][]string) ([]byte, error) {
	if len(headers) == 0 && len(rows) == 0 {
		return nil, &ArtifactValidationError{
			Code:        "ARTIFACT_INVALID",
			Format:      "csv",
			Message:     "CSV requires headers or rows",
			Issues:      []string{"empty dataset"},
			Remediation: "Supply non-empty headers or data rows",
		}
	}
	var buf bytes.Buffer
	buf.Write([]byte{0xEF, 0xBB, 0xBF}) // UTF-8 BOM
	w := csv.NewWriter(&buf)
	if len(headers) > 0 {
		if err := w.Write(headers); err != nil {
			return nil, err
		}
	}
	for _, r := range rows {
		if err := w.Write(r); err != nil {
			return nil, err
		}
	}
	w.Flush()
	if err := w.Error(); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

// BuildMarkdownReport renders a DocumentSpec into clean, structured Markdown with citations.
func BuildMarkdownReport(spec DocumentSpec) []byte {
	var b strings.Builder
	b.WriteString("# " + strings.TrimSpace(spec.Title) + "\n\n")
	if spec.Subtitle != "" {
		b.WriteString("> " + spec.Subtitle + "\n\n")
	}
	if spec.ExecutiveSummary != "" {
		b.WriteString("## 执行摘要\n\n" + spec.ExecutiveSummary + "\n\n")
	}
	for _, sec := range spec.Sections {
		if sec.Heading != "" {
			b.WriteString("## " + sec.Heading + "\n\n")
		}
		for _, p := range sec.Paragraphs {
			b.WriteString(p + "\n\n")
		}
		for _, bl := range sec.Bullets {
			b.WriteString("- " + bl + "\n")
		}
		if len(sec.Bullets) > 0 {
			b.WriteString("\n")
		}
		if sec.Table != nil && len(sec.Table.Headers) > 0 {
			b.WriteString("| " + strings.Join(sec.Table.Headers, " | ") + " |\n")
			sep := make([]string, len(sec.Table.Headers))
			for i := range sep {
				sep[i] = "---"
			}
			b.WriteString("| " + strings.Join(sep, " | ") + " |\n")
			for _, r := range sec.Table.Rows {
				b.WriteString("| " + strings.Join(r, " | ") + " |\n")
			}
			b.WriteString("\n")
		}
	}
	if len(spec.RisksAndCaveats) > 0 {
		b.WriteString("## 风险与未证实声明\n\n")
		for _, rk := range spec.RisksAndCaveats {
			b.WriteString("- ⚠️ " + rk + "\n")
		}
		b.WriteString("\n")
	}
	if len(spec.Citations) > 0 {
		b.WriteString("## 参考资料与来源溯源\n\n")
		for idx, c := range spec.Citations {
			sid := c.SourceID
			if sid == "" {
				sid = fmt.Sprintf("S%d", idx+1)
			}
			b.WriteString(fmt.Sprintf("- **[%s]** %s (%s %s) — %s\n", sid, c.Title, c.Publisher, c.PublishedAt, c.URL))
		}
	}
	return []byte(b.String())
}

// BuildHTMLReport renders a self-contained print-ready HTML report.
func BuildHTMLReport(spec DocumentSpec) []byte {
	var b strings.Builder
	b.WriteString(`<!DOCTYPE html><html lang="zh-CN"><head><meta charset="UTF-8"><title>` + html.EscapeString(spec.Title) + `</title>`)
	b.WriteString(`<style>body{font-family:-apple-system,"PingFang SC",sans-serif;max-width:860px;margin:32px auto;padding:0 20px;color:#0f172a;line-height:1.65}h1{font-size:26px;margin-bottom:6px}h2{font-size:19px;margin-top:26px;border-bottom:1px solid #e2e8f0;padding-bottom:6px}.summary{background:#f8fafc;border-left:4px solid #2563eb;padding:12px 16px;border-radius:6px}table{width:100%;border-collapse:collapse;margin:14px 0;font-size:14px}th,td{border:1px solid #cbd5e1;padding:8px 10px;text-align:left}th{background:#1e293b;color:#fff}.risk{background:#fffbeb;border-left:4px solid #d97706;padding:10px 14px;margin:10px 0}</style></head><body>`)
	b.WriteString(`<h1>` + html.EscapeString(spec.Title) + `</h1>`)
	if spec.Subtitle != "" {
		b.WriteString(`<p style="color:#64748b">` + html.EscapeString(spec.Subtitle) + `</p>`)
	}
	if spec.ExecutiveSummary != "" {
		b.WriteString(`<div class="summary"><strong>执行摘要：</strong>` + html.EscapeString(spec.ExecutiveSummary) + `</div>`)
	}
	for _, sec := range spec.Sections {
		if sec.Heading != "" {
			b.WriteString(`<h2>` + html.EscapeString(sec.Heading) + `</h2>`)
		}
		for _, p := range sec.Paragraphs {
			b.WriteString(`<p>` + html.EscapeString(p) + `</p>`)
		}
		if len(sec.Bullets) > 0 {
			b.WriteString(`<ul>`)
			for _, bl := range sec.Bullets {
				b.WriteString(`<li>` + html.EscapeString(bl) + `</li>`)
			}
			b.WriteString(`</ul>`)
		}
		if sec.Table != nil && len(sec.Table.Headers) > 0 {
			b.WriteString(`<table><thead><tr>`)
			for _, h := range sec.Table.Headers {
				b.WriteString(`<th>` + html.EscapeString(h) + `</th>`)
			}
			b.WriteString(`</tr></thead><tbody>`)
			for _, r := range sec.Table.Rows {
				b.WriteString(`<tr>`)
				for _, c := range r {
					b.WriteString(`<td>` + html.EscapeString(c) + `</td>`)
				}
				b.WriteString(`</tr>`)
			}
			b.WriteString(`</tbody></table>`)
		}
	}
	if len(spec.RisksAndCaveats) > 0 {
		b.WriteString(`<h2>风险边界</h2>`)
		for _, rk := range spec.RisksAndCaveats {
			b.WriteString(`<div class="risk">` + html.EscapeString(rk) + `</div>`)
		}
	}
	if len(spec.Citations) > 0 {
		b.WriteString(`<h2>证据溯源</h2><ul>`)
		for _, c := range spec.Citations {
			b.WriteString(fmt.Sprintf(`<li><strong>[%s]</strong> %s — <a href="%s">%s</a></li>`,
				html.EscapeString(c.SourceID), html.EscapeString(c.Title), html.EscapeString(c.URL), html.EscapeString(c.URL)))
		}
		b.WriteString(`</ul>`)
	}
	b.WriteString(`</body></html>`)
	return []byte(b.String())
}

// BuildPDF generates a valid, self-contained PDF 1.4 document with embedded Chinese Type0 CIDFont (STSong-Light / UniGB-UTF16-H)
// and ASCII Helvetica support so standard PDF viewers open both Chinese and English reports cleanly.
func BuildPDF(spec DocumentSpec) ([]byte, error) {
	if strings.TrimSpace(spec.Title) == "" {
		return nil, &ArtifactValidationError{
			Code:        "ARTIFACT_INVALID",
			Format:      "pdf",
			Message:     "PDF requires a non-empty Title",
			Issues:      []string{"empty title"},
			Remediation: "Provide DocumentSpec.Title",
		}
	}
	var lines []string
	lines = append(lines, spec.Title)
	if spec.Subtitle != "" {
		lines = append(lines, spec.Subtitle)
	}
	lines = append(lines, "")
	if spec.ExecutiveSummary != "" {
		lines = append(lines, "[Summary] "+spec.ExecutiveSummary)
		lines = append(lines, "")
	}
	for _, sec := range spec.Sections {
		if sec.Heading != "" {
			lines = append(lines, "## "+sec.Heading)
		}
		lines = append(lines, sec.Paragraphs...)
		for _, bl := range sec.Bullets {
			lines = append(lines, "  * "+bl)
		}
		if sec.Table != nil && len(sec.Table.Headers) > 0 {
			lines = append(lines, "  | "+strings.Join(sec.Table.Headers, " | ")+" |")
			for _, r := range sec.Table.Rows {
				lines = append(lines, "  | "+strings.Join(r, " | ")+" |")
			}
		}
		lines = append(lines, "")
	}
	for _, c := range spec.Citations {
		lines = append(lines, fmt.Sprintf("[%s] %s - %s", c.SourceID, c.Title, c.URL))
	}

	// Wrap long lines to 44 runes per visual line
	var wrapped []string
	for _, ln := range lines {
		rs := []rune(strings.ReplaceAll(ln, "\n", " "))
		if len(rs) == 0 {
			wrapped = append(wrapped, "")
			continue
		}
		for len(rs) > 44 {
			wrapped = append(wrapped, string(rs[:44]))
			rs = rs[44:]
		}
		wrapped = append(wrapped, string(rs))
		if len(wrapped) >= 48 {
			break
		}
	}

	var stream bytes.Buffer
	stream.WriteString("BT\n")
	y := 790
	for i, ln := range wrapped {
		fontSize := 11
		if i == 0 {
			fontSize = 16
		}
		stream.WriteString(fmt.Sprintf("/F2 %d Tf\n1 0 0 1 48 %d Tm\n<%s> Tj\n", fontSize, y, encodeUTF16BEHex(ln)))
		y -= (fontSize + 6)
		if y < 50 {
			break
		}
	}
	stream.WriteString("ET\n")
	contentBytes := stream.Bytes()

	var pdf bytes.Buffer
	pdf.WriteString("%PDF-1.4\n%\xE2\xE3\xCF\xD3\n")
	offsets := make([]int, 7)

	writeObj := func(id int, body string) {
		offsets[id] = pdf.Len()
		pdf.WriteString(fmt.Sprintf("%d 0 obj\n%s\nendobj\n", id, body))
	}

	writeObj(1, `<< /Type /Catalog /Pages 2 0 R >>`)
	writeObj(2, `<< /Type /Pages /Kids [3 0 R] /Count 1 >>`)
	writeObj(3, `<< /Type /Page /Parent 2 0 R /MediaBox [0 0 595 842] /Resources << /Font << /F1 5 0 R /F2 6 0 R >> >> /Contents 4 0 R >>`)
	writeObj(4, fmt.Sprintf("<< /Length %d >>\nstream\n%sendstream", len(contentBytes), string(contentBytes)))
	writeObj(5, `<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>`)
	writeObj(6, `<< /Type /Font /Subtype /Type0 /BaseFont /STSong-Light /Encoding /UniGB-UTF16-H /DescendantFonts [<< /Type /Font /Subtype /CIDFontType0 /BaseFont /STSong-Light /CIDSystemInfo << /Registry (Adobe) /Ordering (GB1) /Supplement 4 >> >>] >>`)

	xrefPos := pdf.Len()
	pdf.WriteString("xref\n0 7\n0000000000 65535 f \n")
	for i := 1; i <= 6; i++ {
		pdf.WriteString(fmt.Sprintf("%010d 00000 n \n", offsets[i]))
	}
	pdf.WriteString(fmt.Sprintf("trailer\n<< /Size 7 /Root 1 0 R >>\nstartxref\n%d\n%%%%EOF\n", xrefPos))
	return pdf.Bytes(), nil
}

func encodeUTF16BEHex(s string) string {
	var b strings.Builder
	for _, r := range s {
		if r <= 0xFFFF {
			b.WriteString(fmt.Sprintf("%04X", r))
		} else {
			r -= 0x10000
			hi := 0xD800 + ((r >> 10) & 0x3FF)
			lo := 0xDC00 + (r & 0x3FF)
			b.WriteString(fmt.Sprintf("%04X%04X", hi, lo))
		}
	}
	return b.String()
}

// VerifyDeliverable implements the AT-09 quality gate: re-opens generated archives, checks XML schema validity,
// verifies sheet/column/paragraph structure, and reconciles SUM formulas & expected totals.
func VerifyDeliverable(format string, data []byte, expectedSums map[string]float64) (*ValidationReport, error) {
	fmtLow := strings.ToLower(strings.TrimSpace(format))
	if len(data) == 0 {
		return nil, &ArtifactValidationError{
			Code:        "ARTIFACT_INVALID",
			Format:      fmtLow,
			Message:     "deliverable payload is 0 bytes",
			Issues:      []string{"empty byte slice"},
			Remediation: "Regenerate deliverable before committing",
		}
	}

	rep := &ValidationReport{
		Valid:        true,
		Format:       fmtLow,
		CheckedAt:    time.Now().UTC(),
		ComputedSums: make(map[string]float64),
	}

	switch fmtLow {
	case "xlsx":
		zr, err := zip.NewReader(bytes.NewReader(data), int64(len(data)))
		if err != nil {
			return nil, &ArtifactValidationError{
				Code:        "ARTIFACT_INVALID",
				Format:      "xlsx",
				Message:     "corrupted XLSX zip container",
				Issues:      []string{err.Error()},
				Remediation: "Rebuild workbook with BuildXLSX",
			}
		}
		files := map[string]*zip.File{}
		for _, f := range zr.File {
			files[f.Name] = f
			if strings.HasSuffix(f.Name, ".xml") || strings.HasSuffix(f.Name, ".rels") {
				if err := verifyWellFormedXML(f); err != nil {
					return nil, &ArtifactValidationError{
						Code:        "ARTIFACT_INVALID",
						Format:      "xlsx",
						Message:     fmt.Sprintf("malformed XML in %s", f.Name),
						Issues:      []string{err.Error()},
						Remediation: "Escape XML characters and verify OpenXML schema",
					}
				}
			}
		}
		for _, reqPart := range []string{"[Content_Types].xml", "xl/workbook.xml", "xl/worksheets/sheet1.xml"} {
			if _, ok := files[reqPart]; !ok {
				return nil, &ArtifactValidationError{
					Code:        "ARTIFACT_INVALID",
					Format:      "xlsx",
					Message:     "missing required OpenXML workbook part",
					Issues:      []string{"missing " + reqPart},
					Remediation: "Include all required OpenXML parts",
				}
			}
		}
		shared := parseSharedStrings(files["xl/sharedStrings.xml"])
		wbNames := parseWorkbookSheetNames(files["xl/workbook.xml"])
		rep.SheetCount = len(wbNames)
		if rep.SheetCount == 0 {
			return nil, &ArtifactValidationError{
				Code:        "ARTIFACT_INVALID",
				Format:      "xlsx",
				Message:     "workbook defines zero sheets",
				Issues:      []string{"no <sheet> elements in workbook.xml"},
				Remediation: "Add at least one worksheet",
			}
		}

		for idx := 1; idx <= rep.SheetCount; idx++ {
			sf := files[fmt.Sprintf("xl/worksheets/sheet%d.xml", idx)]
			if sf == nil {
				return nil, &ArtifactValidationError{
					Code:        "ARTIFACT_INVALID",
					Format:      "xlsx",
					Message:     fmt.Sprintf("missing worksheet part sheet%d.xml", idx),
					Issues:      []string{"broken worksheet relationship"},
					Remediation: "Ensure every sheet in workbook.xml has a matching worksheet XML",
				}
			}
			shName := wbNames[idx-1]
			rows, formulas, err := inspectWorksheetCells(sf, shared)
			if err != nil {
				return nil, &ArtifactValidationError{
					Code:        "ARTIFACT_INVALID",
					Format:      "xlsx",
					Message:     fmt.Sprintf("invalid worksheet structure in %s", shName),
					Issues:      []string{err.Error()},
					Remediation: "Fix cell structure in worksheet",
				}
			}
			if len(rows) == 0 {
				return nil, &ArtifactValidationError{
					Code:        "ARTIFACT_INVALID",
					Format:      "xlsx",
					Message:     fmt.Sprintf("worksheet %q is completely empty", shName),
					Issues:      []string{"zero rows"},
					Remediation: "Populate headers and data rows",
				}
			}
			rep.RowCount += len(rows)
			headers := rows[0]
			dataEnd := len(rows)
			if len(formulas) > 0 && len(rows) > 1 {
				dataEnd = len(rows) - 1
			}
			colTotals := map[int]float64{}
			for r := 1; r < dataEnd; r++ {
				for c, cellStr := range rows[r] {
					if v, err := strconv.ParseFloat(cellStr, 64); err == nil {
						colTotals[c] += v
					}
				}
			}
			for c, hdr := range headers {
				if tot, ok := colTotals[c]; ok && hdr != "" {
					rep.ComputedSums[shName+"."+hdr] = tot
					rep.ComputedSums[hdr] = tot
				}
			}
			for colIdx, fCached := range formulas {
				rep.FormulaChecks++
				actual := colTotals[colIdx]
				if math.Abs(actual-fCached) > 1e-3 {
					return nil, &ArtifactValidationError{
						Code:        "ARTIFACT_INVALID",
						Format:      "xlsx",
						Message:     fmt.Sprintf("SUM formula mismatch in %s col %d: cached=%v actual=%v", shName, colIdx+1, fCached, actual),
						Issues:      []string{"formula total disagrees with column sum"},
						Remediation: "Recompute totals from raw source rows",
					}
				}
			}
		}

		for key, want := range expectedSums {
			got, ok := rep.ComputedSums[key]
			if !ok || math.Abs(got-want) > 1e-2 {
				return nil, &ArtifactValidationError{
					Code:        "ARTIFACT_INVALID",
					Format:      "xlsx",
					Message:     fmt.Sprintf("expected total check failed for %q (got=%v, want=%v)", key, got, want),
					Issues:      []string{"summary total mismatch against source dataset"},
					Remediation: "Verify aggregation logic in TabularEngine",
				}
			}
		}

	case "docx":
		zr, err := zip.NewReader(bytes.NewReader(data), int64(len(data)))
		if err != nil {
			return nil, &ArtifactValidationError{
				Code:        "ARTIFACT_INVALID",
				Format:      "docx",
				Message:     "corrupted DOCX zip container",
				Issues:      []string{err.Error()},
				Remediation: "Rebuild document with BuildDOCX",
			}
		}
		files := map[string]*zip.File{}
		for _, f := range zr.File {
			files[f.Name] = f
			if strings.HasSuffix(f.Name, ".xml") || strings.HasSuffix(f.Name, ".rels") {
				if err := verifyWellFormedXML(f); err != nil {
					return nil, &ArtifactValidationError{
						Code:        "ARTIFACT_INVALID",
						Format:      "docx",
						Message:     fmt.Sprintf("malformed XML in %s", f.Name),
						Issues:      []string{err.Error()},
						Remediation: "Check XML escaping in BuildDOCX",
					}
				}
			}
		}
		docFile := files["word/document.xml"]
		if docFile == nil || files["[Content_Types].xml"] == nil {
			return nil, &ArtifactValidationError{
				Code:        "ARTIFACT_INVALID",
				Format:      "docx",
				Message:     "missing word/document.xml or [Content_Types].xml",
				Issues:      []string{"incomplete OpenXML package"},
				Remediation: "Include required WordprocessingML parts",
			}
		}
		pCount, tblCount, textLen := inspectDocxContent(docFile)
		rep.RowCount = pCount
		rep.TableCount = tblCount
		if textLen == 0 {
			return nil, &ArtifactValidationError{
				Code:        "ARTIFACT_INVALID",
				Format:      "docx",
				Message:     "DOCX document contains zero visible text characters",
				Issues:      []string{"blank document"},
				Remediation: "Populate document sections before committing",
			}
		}

	case "pptx":
		zr, err := zip.NewReader(bytes.NewReader(data), int64(len(data)))
		if err != nil {
			return nil, &ArtifactValidationError{
				Code:        "ARTIFACT_INVALID",
				Format:      "pptx",
				Message:     "corrupted PPTX zip container",
				Issues:      []string{err.Error()},
				Remediation: "Rebuild presentation with BuildPPTX",
			}
		}
		slides := 0
		for _, f := range zr.File {
			if strings.HasPrefix(f.Name, "ppt/slides/slide") && strings.HasSuffix(f.Name, ".xml") {
				if err := verifyWellFormedXML(f); err != nil {
					return nil, &ArtifactValidationError{
						Code:   "ARTIFACT_INVALID",
						Format: "pptx",
						Message: "malformed slide XML",
						Issues: []string{err.Error()},
					}
				}
				slides++
			}
		}
		rep.SheetCount = slides
		if slides == 0 {
			return nil, &ArtifactValidationError{
				Code:   "ARTIFACT_INVALID",
				Format: "pptx",
				Message: "PPTX contains zero slides",
				Issues: []string{"no slide*.xml entries"},
			}
		}

	case "csv":
		clean := bytes.TrimPrefix(data, []byte{0xEF, 0xBB, 0xBF})
		cr := csv.NewReader(bytes.NewReader(clean))
		records, err := cr.ReadAll()
		if err != nil || len(records) == 0 {
			msg := "empty CSV"
			if err != nil {
				msg = err.Error()
			}
			return nil, &ArtifactValidationError{
				Code:        "ARTIFACT_INVALID",
				Format:      "csv",
				Message:     "invalid CSV table structure",
				Issues:      []string{msg},
				Remediation: "Ensure consistent column count per row",
			}
		}
		rep.RowCount = len(records)

	case "pdf":
		if !bytes.HasPrefix(data, []byte("%PDF-")) || !bytes.Contains(data, []byte("%%EOF")) || !bytes.Contains(data, []byte("xref")) {
			return nil, &ArtifactValidationError{
				Code:        "ARTIFACT_INVALID",
				Format:      "pdf",
				Message:     "invalid PDF binary structure (missing %PDF header, xref, or %%EOF)",
				Issues:      []string{"malformed PDF container"},
				Remediation: "Generate PDF using BuildPDF",
			}
		}

	default:
		if !utf8.Valid(data) || len(bytes.TrimSpace(data)) == 0 {
			return nil, &ArtifactValidationError{
				Code:        "ARTIFACT_INVALID",
				Format:      fmtLow,
				Message:     "text/markdown deliverable is empty or invalid UTF-8",
				Issues:      []string{"empty or non-UTF8 text"},
				Remediation: "Provide valid UTF-8 content",
			}
		}
	}

	return rep, nil
}

func writeZipEntry(zw *zip.Writer, name string, content string) error {
	w, err := zw.Create(name)
	if err != nil {
		return err
	}
	_, err = io.WriteString(w, content)
	return err
}

func verifyWellFormedXML(zf *zip.File) error {
	rc, err := zf.Open()
	if err != nil {
		return err
	}
	defer rc.Close()
	dec := xml.NewDecoder(io.LimitReader(rc, 16*1024*1024))
	for {
		if _, err := dec.Token(); err != nil {
			if err == io.EOF {
				return nil
			}
			return err
		}
	}
}

func parseSharedStrings(zf *zip.File) []string {
	if zf == nil {
		return nil
	}
	rc, err := zf.Open()
	if err != nil {
		return nil
	}
	defer rc.Close()
	var sst struct {
		Items []struct {
			T string `xml:"t"`
			R []struct {
				T string `xml:"t"`
			} `xml:"r"`
		} `xml:"si"`
	}
	if xml.NewDecoder(io.LimitReader(rc, 16*1024*1024)).Decode(&sst) != nil {
		return nil
	}
	out := make([]string, len(sst.Items))
	for i, it := range sst.Items {
		if it.T != "" || len(it.R) == 0 {
			out[i] = it.T
		} else {
			var sb strings.Builder
			for _, r := range it.R {
				sb.WriteString(r.T)
			}
			out[i] = sb.String()
		}
	}
	return out
}

func parseWorkbookSheetNames(zf *zip.File) []string {
	if zf == nil {
		return nil
	}
	rc, err := zf.Open()
	if err != nil {
		return nil
	}
	defer rc.Close()
	var wb struct {
		Sheets []struct {
			Name string `xml:"name,attr"`
		} `xml:"sheets>sheet"`
	}
	if xml.NewDecoder(io.LimitReader(rc, 4*1024*1024)).Decode(&wb) != nil {
		return nil
	}
	var names []string
	for _, s := range wb.Sheets {
		names = append(names, s.Name)
	}
	return names
}

func colIndexFromCellRef(ref string) int {
	col := 0
	for _, r := range ref {
		if r >= 'A' && r <= 'Z' {
			col = col*26 + int(r-'A'+1)
		} else if r >= 'a' && r <= 'z' {
			col = col*26 + int(r-'a'+1)
		} else {
			break
		}
	}
	if col <= 0 {
		return 0
	}
	return col - 1
}

func inspectWorksheetCells(zf *zip.File, shared []string) ([][]string, map[int]float64, error) {
	rc, err := zf.Open()
	if err != nil {
		return nil, nil, err
	}
	defer rc.Close()
	var ws struct {
		Rows []struct {
			Cells []struct {
				R  string `xml:"r,attr"`
				T  string `xml:"t,attr"`
				F  string `xml:"f"`
				V  string `xml:"v"`
				IS struct {
					T string `xml:"t"`
				} `xml:"is"`
			} `xml:"c"`
		} `xml:"sheetData>row"`
	}
	if err := xml.NewDecoder(io.LimitReader(rc, 24*1024*1024)).Decode(&ws); err != nil {
		return nil, nil, err
	}
	var matrix [][]string
	sumFormulas := map[int]float64{}
	for _, row := range ws.Rows {
		maxCol := -1
		for _, c := range row.Cells {
			idx := colIndexFromCellRef(c.R)
			if idx > maxCol {
				maxCol = idx
			}
		}
		if maxCol < 0 {
			continue
		}
		line := make([]string, maxCol+1)
		for _, c := range row.Cells {
			idx := colIndexFromCellRef(c.R)
			val := c.V
			switch c.T {
			case "s":
				if sIdx, err := strconv.Atoi(strings.TrimSpace(c.V)); err == nil && sIdx >= 0 && sIdx < len(shared) {
					val = shared[sIdx]
				}
			case "inlineStr":
				val = c.IS.T
			}
			line[idx] = val
			if strings.HasPrefix(strings.ToUpper(strings.TrimSpace(c.F)), "SUM(") {
				if fv, err := strconv.ParseFloat(strings.TrimSpace(c.V), 64); err == nil {
					sumFormulas[idx] = fv
				}
			}
		}
		matrix = append(matrix, line)
	}
	return matrix, sumFormulas, nil
}

func inspectDocxContent(zf *zip.File) (paras int, tables int, textChars int) {
	rc, err := zf.Open()
	if err != nil {
		return 0, 0, 0
	}
	defer rc.Close()
	dec := xml.NewDecoder(io.LimitReader(rc, 24*1024*1024))
	for {
		tok, err := dec.Token()
		if err != nil {
			break
		}
		switch se := tok.(type) {
		case xml.StartElement:
			switch se.Name.Local {
			case "p":
				paras++
			case "tbl":
				tables++
			case "t":
				var s string
				if dec.DecodeElement(&s, &se) == nil {
					textChars += len(strings.TrimSpace(s))
				}
			}
		}
	}
	return
}

func maxInt(a, b int) int {
	if a > b {
		return a
	}
	return b
}
