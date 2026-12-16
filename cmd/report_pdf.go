package cmd

import (
	"bytes"
	"fmt"
	"strings"
	"sync"

	"codeberg.org/go-pdf/fpdf"
	"golang.org/x/image/font/gofont/gobold"
	"golang.org/x/image/font/gofont/goitalic"
	"golang.org/x/image/font/gofont/goregular"
	"golang.org/x/image/font/sfnt"
)

// The PDF report embeds the Go fonts, so it renders the same on every platform
// the extension is built for and needs no system fonts or cgo.

type pdfColor struct{ R, G, B int }

var (
	pdfText      = pdfColor{36, 41, 47}
	pdfMuted     = pdfColor{87, 96, 106}
	pdfWhite     = pdfColor{255, 255, 255}
	pdfLink      = pdfColor{9, 105, 218}
	pdfBorder    = pdfColor{208, 215, 222}
	pdfHeaderBG  = pdfColor{234, 238, 242}
	pdfZebra     = pdfColor{246, 248, 250}
	pdfBanner    = pdfColor{36, 41, 47}
	pdfNoteBG    = pdfColor{255, 248, 197}
	pdfNoteLine  = pdfColor{212, 167, 44}
	pdfGreen     = pdfColor{31, 136, 61}
	pdfYellow    = pdfColor{255, 213, 79}
	pdfGray      = pdfColor{208, 215, 222}
	pdfSeverityB = map[Severity]pdfColor{
		severityCritical: {130, 7, 75},
		severityHigh:     {207, 34, 46},
		severityMedium:   {219, 109, 40},
		severityLow:      {9, 105, 218},
		severityInfo:     {110, 119, 129},
	}
)

// toneColors returns the fill and text colors of an optional setting status.
func toneColors(t statusTone) (fill, text pdfColor, ok bool) {
	switch t {
	case toneGood:
		return pdfGreen, pdfWhite, true
	case toneWarn:
		return pdfYellow, pdfText, true
	case toneUnknown:
		return pdfGray, pdfText, true
	}
	return pdfColor{}, pdfText, false
}

const pdfFont = "go"

var (
	glyphOnce sync.Once
	glyphFont *sfnt.Font
)

// pdfSafe replaces characters the embedded font cannot draw (such as emoji in
// a ruleset name) so they show as "?" instead of disappearing.
func pdfSafe(text string) string {
	glyphOnce.Do(func() { glyphFont, _ = sfnt.Parse(goregular.TTF) })
	var buf sfnt.Buffer
	text = strings.ReplaceAll(text, "\r\n", "\n")
	return strings.Map(func(r rune) rune {
		switch {
		case r == '\n':
			return r
		case r == '\t' || r == '\r':
			return ' '
		case r < 0x20:
			return -1
		}
		if glyphFont == nil {
			return r
		}
		if idx, err := glyphFont.GlyphIndex(&buf, r); err != nil || idx == 0 {
			return '?'
		}
		return r
	}, text)
}

type pdfDoc struct {
	f      *fpdf.Fpdf
	r      *Report
	left   float64
	top    float64
	bottom float64
	width  float64
	pageH  float64
	links  map[string]int
}

// Section titles; they are also the contents entries and bookmarks.
const (
	pdfSecSummary      = "Executive summary"
	pdfSecFindings     = "Findings"
	pdfSecPolicies     = "Policy matrix"
	pdfSecInventory    = "Inventory"
	pdfSecOptional     = "Optional monitoring and security settings"
	pdfSecManual       = "Requires manual review"
	pdfSecRulesets     = "Rulesets and repository coverage"
	pdfSecScorecards   = "Organization scorecards"
	pdfSecNotEvaluated = "Checks that could not be evaluated"
	pdfSecAppendixA    = "Appendix A: manual review checklist"
	pdfSecAppendixB    = "Appendix B: access used"
)

// RenderPDF renders the full report as a paginated PDF document.
func RenderPDF(r *Report) ([]byte, error) {
	f := buildPDF(r)
	var buf bytes.Buffer
	if err := f.Output(&buf); err != nil {
		return nil, fmt.Errorf("rendering the PDF report: %w", err)
	}
	return buf.Bytes(), nil
}

func buildPDF(r *Report) *fpdf.Fpdf {
	f := fpdf.New("L", "mm", "Letter", "")
	pageW, pageH := f.GetPageSize()
	p := &pdfDoc{f: f, r: r, left: 12, top: 20, pageH: pageH, links: map[string]int{}}
	p.width = pageW - 2*p.left
	p.bottom = pageH - 16

	f.AddUTF8FontFromBytes(pdfFont, "", goregular.TTF)
	f.AddUTF8FontFromBytes(pdfFont, "B", gobold.TTF)
	f.AddUTF8FontFromBytes(pdfFont, "I", goitalic.TTF)
	f.SetMargins(p.left, p.top, p.left)
	f.SetAutoPageBreak(false, 0)
	f.SetCellMargin(1.5)
	f.AliasNbPages("{nb}")

	m := r.Metadata
	f.SetTitle("GitHub policy review: "+m.Enterprise, true)
	f.SetSubject("Enterprise and organization policy review of "+m.Enterprise+" on "+m.Host, true)
	f.SetAuthor("gh-policy-review", true)
	f.SetCreator("gh-policy-review "+m.Version, true)
	f.SetLang("en-US")
	if !m.GeneratedAt.IsZero() {
		f.SetCreationDate(m.GeneratedAt)
		f.SetModificationDate(m.GeneratedAt)
	}
	f.SetHeaderFunc(p.header)
	f.SetFooterFunc(p.footer)

	for _, s := range p.sections() {
		p.links[s] = f.AddLink()
	}

	p.titlePage()
	p.summary()
	p.findings()
	p.policies()
	p.inventory()
	p.optional()
	p.manualReview()
	p.rulesets()
	p.scorecards()
	p.notEvaluated()
	p.appendix()
	return f
}

func (p *pdfDoc) sections() []string {
	s := []string{pdfSecSummary, pdfSecFindings, pdfSecPolicies, pdfSecInventory, pdfSecOptional, pdfSecManual, pdfSecRulesets}
	if len(p.r.Organizations) > 0 {
		s = append(s, pdfSecScorecards)
	}
	return append(s, pdfSecNotEvaluated, pdfSecAppendixA, pdfSecAppendixB)
}

// -----------------------------------------------------------------------------
// Page furniture and primitives
// -----------------------------------------------------------------------------

func (p *pdfDoc) header() {
	f := p.f
	if f.PageNo() > 1 {
		p.font("B", 8, pdfMuted)
		f.SetXY(p.left, 8)
		f.CellFormat(p.width/2, 5, pdfSafe("GitHub policy review: "+p.r.Metadata.Enterprise), "", 0, "L", false, 0, "")
		p.font("", 8, pdfMuted)
		f.CellFormat(p.width/2, 5, pdfSafe(p.r.Metadata.Host+" · "+p.r.Metadata.Deployment.Label), "", 0, "R", false, 0, "")
		p.draw(pdfBorder)
		f.SetLineWidth(0.2)
		f.Line(p.left, 14, p.left+p.width, 14)
	}
	f.SetXY(p.left, p.top)
}

func (p *pdfDoc) footer() {
	f := p.f
	p.font("", 7.5, pdfMuted)
	f.SetXY(p.left, p.pageH-11)
	generated := ""
	if !p.r.Metadata.GeneratedAt.IsZero() {
		generated = "Generated " + p.r.Metadata.GeneratedAt.UTC().Format("2006-01-02 15:04 MST")
	}
	f.CellFormat(p.width/3, 5, generated, "", 0, "L", false, 0, "")
	f.CellFormat(p.width/3, 5, fmt.Sprintf("Page %d of {nb}", f.PageNo()), "", 0, "C", false, 0, "")
	f.CellFormat(p.width/3, 5, "Read-only review · gh policy-review", "", 0, "R", false, 0, "")
}

func (p *pdfDoc) font(style string, size float64, c pdfColor) {
	p.f.SetFont(pdfFont, style, size)
	p.f.SetTextColor(c.R, c.G, c.B)
}

func (p *pdfDoc) fill(c pdfColor) { p.f.SetFillColor(c.R, c.G, c.B) }
func (p *pdfDoc) draw(c pdfColor) { p.f.SetDrawColor(c.R, c.G, c.B) }

func (p *pdfDoc) newPage() {
	p.f.AddPage()
	p.f.SetXY(p.left, p.top)
}

// ensure starts a new page unless h millimetres fit above the bottom margin.
func (p *pdfDoc) ensure(h float64) {
	if p.f.GetY()+h > p.bottom {
		p.newPage()
	}
}

// split wraps text to a width with the given font; it always returns a line.
func (p *pdfDoc) split(text, style string, size, width float64) []string {
	p.f.SetFont(pdfFont, style, size)
	lines := p.f.SplitText(pdfSafe(text), width)
	if len(lines) == 0 {
		return []string{""}
	}
	return lines
}

// text writes wrapped text at x with the given width, breaking pages as needed.
// A non-empty url makes every line a clickable link.
func (p *pdfDoc) text(x, width float64, text, style string, size, lh float64, c pdfColor, url string) {
	f := p.f
	if url != "" {
		style += "U"
	}
	lines := p.split(text, strings.ReplaceAll(style, "U", ""), size, width)
	for _, line := range lines {
		if f.GetY()+lh > p.bottom {
			p.newPage()
		}
		y := f.GetY()
		p.font(style, size, c)
		f.SetXY(x, y)
		f.CellFormat(width, lh, line, "", 0, "L", false, 0, "")
		if url != "" {
			f.LinkString(x, y, width, lh, url)
		}
		f.SetXY(x, y+lh)
	}
}

func (p *pdfDoc) paragraph(text string) {
	p.text(p.left, p.width, text, "", 9, 4.4, pdfText, "")
	p.f.Ln(2)
}

// section starts a top-level section, registering its contents link and
// bookmark. Sections start on a new page when forced or when little room is left.
func (p *pdfDoc) section(title string, forceNewPage bool) {
	if forceNewPage || p.f.PageCount() == 0 {
		p.newPage()
	} else {
		p.f.Ln(4)
		p.ensure(45)
	}
	f := p.f
	if id, ok := p.links[title]; ok {
		f.SetLink(id, -1, -1)
	}
	f.Bookmark(title, 0, -1)
	p.font("B", 15, pdfText)
	f.SetX(p.left)
	f.CellFormat(p.width, 8, pdfSafe(title), "", 1, "L", false, 0, "")
	p.draw(pdfLink)
	f.SetLineWidth(0.6)
	y := f.GetY()
	f.Line(p.left, y, p.left+30, y)
	f.SetLineWidth(0.2)
	f.SetY(y + 4)
}

func (p *pdfDoc) subsection(title string) {
	// Keep the heading with the start of its first item or table.
	p.ensure(38)
	f := p.f
	f.Ln(1)
	f.Bookmark(title, 1, -1)
	p.font("B", 11.5, pdfText)
	f.SetX(p.left)
	f.CellFormat(p.width, 6.5, pdfSafe(title), "", 1, "L", false, 0, "")
	f.Ln(1.5)
}

// badge draws a filled, centered label.
func (p *pdfDoc) badge(x, y, w, h float64, label string, bg, fg pdfColor) {
	f := p.f
	p.fill(bg)
	f.RoundedRect(x, y, w, h, 1, "1234", "F")
	p.font("B", 7.5, fg)
	f.SetXY(x, y)
	f.CellFormat(w, h, pdfSafe(label), "", 0, "C", false, 0, "")
}

func (p *pdfDoc) severityBadge(x, y float64, sev Severity) {
	p.badge(x, y, 17, 4.6, sev.String(), pdfSeverityB[sev], pdfWhite)
}

// -----------------------------------------------------------------------------
// Tables
// -----------------------------------------------------------------------------

type pdfCol struct {
	Title  string
	Weight float64
	Align  string
}

type pdfCell struct {
	Text  string
	Fill  *pdfColor
	Color *pdfColor
	Bold  bool
}

func cell(text string) pdfCell { return pdfCell{Text: text} }

func statusCell(status string) pdfCell {
	bg, fg, ok := toneColors(optionalTone(status))
	if !ok {
		return cell(status)
	}
	return pdfCell{Text: status, Fill: &bg, Color: &fg, Bold: true}
}

func severityCell(sev Severity) pdfCell {
	bg := pdfSeverityB[sev]
	return pdfCell{Text: sev.String(), Fill: &bg, Color: &pdfWhite, Bold: true}
}

const (
	pdfTableSize = 8.0
	pdfTableLine = 3.8
	pdfTablePad  = 1.2
)

// table draws rows that wrap inside their cells. Rows never split across
// pages, the header repeats on each page, and a row taller than a page is cut
// with an ellipsis.
func (p *pdfDoc) table(cols []pdfCol, rows [][]pdfCell) {
	f := p.f
	total := 0.0
	for _, c := range cols {
		total += c.Weight
	}
	widths := make([]float64, len(cols))
	for i, c := range cols {
		widths[i] = p.width * c.Weight / total
	}

	headerLines := make([][]string, len(cols))
	headerN := 1
	for i, c := range cols {
		headerLines[i] = p.split(c.Title, "B", pdfTableSize, widths[i])
		headerN = max(headerN, len(headerLines[i]))
	}
	headerH := float64(headerN)*pdfTableLine + 2*pdfTablePad

	drawHeader := func() {
		y := f.GetY()
		x := p.left
		for i := range cols {
			p.fill(pdfHeaderBG)
			p.draw(pdfBorder)
			f.Rect(x, y, widths[i], headerH, "FD")
			p.font("B", pdfTableSize, pdfText)
			for n, line := range headerLines[i] {
				f.SetXY(x, y+pdfTablePad+float64(n)*pdfTableLine)
				f.CellFormat(widths[i], pdfTableLine, line, "", 0, align(cols[i].Align), false, 0, "")
			}
			x += widths[i]
		}
		f.SetXY(p.left, y+headerH)
	}

	p.ensure(headerH + pdfTableLine + 2*pdfTablePad)
	drawHeader()
	for r, row := range rows {
		cellLines := make([][]string, len(cols))
		n := 1
		for i := range cols {
			c := pdfCell{}
			if i < len(row) {
				c = row[i]
			}
			style := ""
			if c.Bold {
				style = "B"
			}
			cellLines[i] = p.split(c.Text, style, pdfTableSize, widths[i])
			n = max(n, len(cellLines[i]))
		}
		h := float64(n)*pdfTableLine + 2*pdfTablePad
		if f.GetY()+h > p.bottom {
			p.newPage()
			drawHeader()
		}
		if avail := p.bottom - f.GetY(); h > avail {
			keep := max(1, int((avail-2*pdfTablePad)/pdfTableLine))
			for i := range cellLines {
				if len(cellLines[i]) > keep {
					cellLines[i] = append(cellLines[i][:keep-1:keep-1], cellLines[i][keep-1]+" …")
				}
			}
			h = float64(keep)*pdfTableLine + 2*pdfTablePad
		}

		y := f.GetY()
		x := p.left
		for i := range cols {
			c := pdfCell{}
			if i < len(row) {
				c = row[i]
			}
			p.draw(pdfBorder)
			switch {
			case c.Fill != nil:
				p.fill(*c.Fill)
				f.Rect(x, y, widths[i], h, "FD")
			case r%2 == 1:
				p.fill(pdfZebra)
				f.Rect(x, y, widths[i], h, "FD")
			default:
				f.Rect(x, y, widths[i], h, "D")
			}
			color, style := pdfText, ""
			if c.Color != nil {
				color = *c.Color
			}
			if c.Bold {
				style = "B"
			}
			p.font(style, pdfTableSize, color)
			for k, line := range cellLines[i] {
				f.SetXY(x, y+pdfTablePad+float64(k)*pdfTableLine)
				f.CellFormat(widths[i], pdfTableLine, line, "", 0, align(cols[i].Align), false, 0, "")
			}
			x += widths[i]
		}
		f.SetXY(p.left, y+h)
	}
	f.Ln(4)
}

func align(a string) string {
	if a == "" {
		return "L"
	}
	return a
}

// -----------------------------------------------------------------------------
// Sections
// -----------------------------------------------------------------------------

func (p *pdfDoc) titlePage() {
	f := p.f
	m := p.r.Metadata
	p.newPage()

	p.fill(pdfBanner)
	f.Rect(0, 0, p.width+2*p.left, 46, "F")
	p.font("B", 24, pdfWhite)
	f.SetXY(p.left, 12)
	f.CellFormat(p.width, 11, "GitHub policy review", "", 1, "L", false, 0, "")
	p.font("", 13, pdfWhite)
	f.SetX(p.left)
	name := m.Enterprise
	if m.EnterpriseName != "" && m.EnterpriseName != m.Enterprise {
		name = m.EnterpriseName + " (" + m.Enterprise + ")"
	}
	f.CellFormat(p.width, 7, pdfSafe(name+" · "+m.Host), "", 1, "L", false, 0, "")
	p.font("", 9, pdfColor{200, 205, 210})
	f.SetX(p.left)
	f.CellFormat(p.width, 6, pdfSafe(deploymentSummary(m.Deployment)), "", 1, "L", false, 0, "")
	f.SetY(54)

	half := p.width * 0.55
	p.font("B", 11.5, pdfText)
	f.SetX(p.left)
	f.CellFormat(half, 6.5, "Review details", "", 1, "L", false, 0, "")
	f.Ln(1)
	details := [][2]string{
		{"Enterprise", fmt.Sprintf("%s (%s)", m.Enterprise, m.EnterpriseName)},
		{"Host", m.Host},
		{"Deployment", deploymentSummary(m.Deployment)},
		{"Generated", m.GeneratedAt.UTC().Format("2006-01-02 15:04 MST")},
		{"Tool version", m.Version},
		{"Organizations", fmt.Sprintf("%d reviewed of %d in the enterprise", m.OrgsReviewed, m.OrgsTotal)},
		{"Findings", fmt.Sprintf("%d in total", p.r.Summary.Total)},
	}
	for _, d := range details {
		y := f.GetY()
		p.font("B", 9, pdfMuted)
		f.SetXY(p.left, y)
		f.CellFormat(32, 5, d[0], "", 0, "L", false, 0, "")
		f.SetXY(p.left+32, y)
		p.text(p.left+32, half-32, d[1], "", 9, 5, pdfText, "")
	}
	afterDetails := f.GetY()

	// Contents, on the right.
	cx := p.left + half + 10
	cw := p.width - half - 10
	f.SetXY(cx, 54)
	p.font("B", 11.5, pdfText)
	f.CellFormat(cw, 6.5, "Contents", "", 1, "L", false, 0, "")
	f.SetY(f.GetY() + 1)
	for _, s := range p.sections() {
		f.SetX(cx)
		p.font("U", 9.5, pdfLink)
		f.CellFormat(cw, 5.6, s, "", 1, "L", false, p.links[s], "")
	}
	f.SetY(max(afterDetails, f.GetY()) + 6)

	for _, note := range m.Notes {
		p.note(note)
	}
	p.ensure(20)
	p.text(p.left, p.width, "This review only reads data through the GitHub REST and GraphQL APIs; it never changes a setting. Repository level settings and GitHub Advanced Security features are out of scope.", "I", 8.5, 4.2, pdfMuted, "")
}

func (p *pdfDoc) note(text string) {
	f := p.f
	lines := p.split("Note: "+text, "", 9, p.width-8)
	h := float64(len(lines))*4.4 + 4
	p.ensure(h + 3)
	y := f.GetY()
	p.fill(pdfNoteBG)
	f.Rect(p.left, y, p.width, h, "F")
	p.fill(pdfNoteLine)
	f.Rect(p.left, y, 1.2, h, "F")
	f.SetY(y + 2)
	p.text(p.left+4, p.width-8, "Note: "+text, "", 9, 4.4, pdfText, "")
	f.SetY(y + h + 3)
}

func (p *pdfDoc) summary() {
	f := p.f
	p.section(pdfSecSummary, true)
	gap := 4.0
	w := (p.width - gap*float64(len(severityOrder)-1)) / float64(len(severityOrder))
	y := f.GetY()
	for i, sev := range severityOrder {
		x := p.left + float64(i)*(w+gap)
		p.fill(pdfSeverityB[sev])
		f.RoundedRect(x, y, w, 20, 2, "1234", "F")
		p.font("B", 20, pdfWhite)
		f.SetXY(x, y+2)
		f.CellFormat(w, 10, fmt.Sprint(p.r.Summary.Counts[sev.String()]), "", 0, "C", false, 0, "")
		p.font("", 9, pdfWhite)
		f.SetXY(x, y+12)
		f.CellFormat(w, 6, sev.String(), "", 0, "C", false, 0, "")
	}
	f.SetY(y + 26)

	var urgent []Finding
	for _, finding := range p.r.Findings {
		if finding.Severity >= severityHigh && len(urgent) < 10 {
			urgent = append(urgent, finding)
		}
	}
	if len(urgent) == 0 {
		p.paragraph("No Critical or High findings were raised from the data that could be read. Review the \"not evaluated\" section before relying on that.")
	} else {
		p.subsection("Most urgent findings")
		for _, finding := range urgent {
			lines := p.split(finding.Title+"  ("+finding.Scope+")", "", 9, p.width-21)
			p.ensure(float64(len(lines))*4.4 + 2)
			y := f.GetY()
			p.severityBadge(p.left, y, finding.Severity)
			f.SetY(y)
			p.text(p.left+21, p.width-21, finding.Title+"  ("+finding.Scope+")", "", 9, 4.6, pdfText, "")
			f.Ln(1.4)
		}
		f.Ln(2)
	}
	if n := len(p.r.NotEvaluated); n > 0 {
		p.ensure(6)
		p.font("U", 9, pdfLink)
		f.SetX(p.left)
		f.CellFormat(p.width, 5, fmt.Sprintf("%d check(s) could not be evaluated; see %s.", n, pdfSecNotEvaluated), "", 1, "L", false, p.links[pdfSecNotEvaluated], "")
	}
	if n := len(p.r.ManualReview); n > 0 {
		p.ensure(6)
		p.font("U", 9, pdfLink)
		f.SetX(p.left)
		f.CellFormat(p.width, 5, fmt.Sprintf("%d setting(s) have no API and require manual review; see %s.", n, pdfSecManual), "", 1, "L", false, p.links[pdfSecManual], "")
	}
}

func (p *pdfDoc) findings() {
	f := p.f
	p.section(pdfSecFindings, true)
	if len(p.r.Findings) == 0 {
		p.paragraph("No findings.")
		return
	}
	for _, domain := range allDomains {
		var findings []Finding
		for _, finding := range p.r.Findings {
			if finding.Domain == domain {
				findings = append(findings, finding)
			}
		}
		if len(findings) == 0 {
			continue
		}
		p.subsection(string(domain))
		textX, textW := p.left+21, p.width-21
		for _, finding := range findings {
			meta := finding.ID
			if finding.Scope != "" {
				meta += " · " + finding.Scope
			}
			h := float64(len(p.split(finding.Title, "B", 9.5, textW)))*4.8 +
				float64(len(p.split(meta, "", 8, textW)))*4
			if finding.Detail != "" {
				h += float64(len(p.split(finding.Detail, "", 9, textW))) * 4.4
			}
			if finding.Recommendation != "" {
				h += float64(len(p.split("Recommendation: "+finding.Recommendation, "I", 9, textW))) * 4.4
			}
			if h+4 < p.bottom-p.top {
				p.ensure(h + 4)
			}
			y := f.GetY()
			p.severityBadge(p.left, y+0.2, finding.Severity)
			f.SetY(y)
			p.text(textX, textW, finding.Title, "B", 9.5, 4.8, pdfText, "")
			p.text(textX, textW, meta, "", 8, 4, pdfMuted, "")
			if finding.Detail != "" {
				p.text(textX, textW, finding.Detail, "", 9, 4.4, pdfText, "")
			}
			if finding.Recommendation != "" {
				p.text(textX, textW, "Recommendation: "+finding.Recommendation, "I", 9, 4.4, pdfText, "")
			}
			f.Ln(1.5)
			p.draw(pdfBorder)
			f.Line(p.left, f.GetY(), p.left+p.width, f.GetY())
			f.Ln(2.5)
		}
	}
}

func (p *pdfDoc) policies() {
	p.section(pdfSecPolicies, true)
	p.paragraph("Each policy is read at the enterprise level first. When the enterprise does not enforce it, the organization level values are shown.")
	if len(p.r.Policies) == 0 {
		p.paragraph("No policies were evaluated.")
		return
	}
	var rows [][]pdfCell
	for _, pol := range p.r.Policies {
		rows = append(rows, []pdfCell{cell(string(pol.Domain)), cell(pol.Policy), cell(pol.Enterprise), cell(yesNo(pol.Enforced)), cell(pol.Orgs), cell(pol.Status)})
	}
	p.table([]pdfCol{{"Area", 16, ""}, {"Policy", 24, ""}, {"Enterprise value", 20, ""}, {"Enforced by enterprise", 9, "C"}, {"Organizations", 26, ""}, {"Status", 9, "C"}}, rows)
}

func (p *pdfDoc) inventory() {
	p.section(pdfSecInventory, false)
	if len(p.r.Inventory) == 0 {
		p.paragraph("No inventory data was collected.")
		return
	}
	var rows [][]pdfCell
	for _, i := range p.r.Inventory {
		rows = append(rows, []pdfCell{cell(string(i.Domain)), cell(i.Name), cell(i.Scope), cell(fmt.Sprint(i.Count)), cell(i.Detail)})
	}
	p.table([]pdfCol{{"Area", 20, ""}, {"Item", 30, ""}, {"Scope", 14, ""}, {"Count", 7, "R"}, {"Detail", 29, ""}}, rows)
}

func (p *pdfDoc) optional() {
	f := p.f
	p.section(pdfSecOptional, false)
	p.paragraph("These opt-in settings were read through the API. Settings that no API exposes are listed under Requires manual review instead.")
	legend := []struct {
		status string
		label  string
	}{{statusEnabled, "Enabled"}, {statusNotConfigured, "Not configured or partially enabled"}, {statusNotEvaluated, "Not evaluated"}}
	p.ensure(8)
	x, y := p.left, f.GetY()
	for _, l := range legend {
		bg, fg, _ := toneColors(optionalTone(l.status))
		p.font("B", 7.5, fg)
		w := f.GetStringWidth(l.label) + 6
		p.badge(x, y, w, 4.8, l.label, bg, fg)
		x += w + 3
	}
	f.SetY(y + 8)
	if len(p.r.Optional) == 0 {
		p.paragraph("No optional settings could be read.")
		return
	}
	var rows [][]pdfCell
	for _, o := range p.r.Optional {
		rows = append(rows, []pdfCell{cell(o.Name), statusCell(o.Status), cell(o.Detail)})
	}
	p.table([]pdfCol{{"Setting", 34, ""}, {"Status", 12, "C"}, {"Detail", 54, ""}}, rows)
}

// manualItem draws one manual check with labelled fields and a clickable link.
func (p *pdfDoc) manualItem(m ManualCheck, withApplies bool) {
	f := p.f
	labelW := 20.0
	x := p.left + 6
	valueX, valueW := x+labelW, p.width-6-labelW
	type field struct{ label, value, url, style string }
	var fields []field
	if m.Reason != "" {
		fields = append(fields, field{"Why", m.Reason, "", ""})
	}
	fields = append(fields, field{"Where", m.Where, "", ""})
	if m.URL != "" {
		fields = append(fields, field{"Link", m.URL, m.URL, ""})
		if hint := m.linkHint(); hint != "" {
			fields = append(fields, field{"", "(" + hint + ")", "", "I"})
		}
	} else {
		fields = append(fields, field{"Link", "None (outside GitHub)", "", "I"})
	}
	fields = append(fields, field{"Review", m.Review, "", ""})
	if withApplies && m.AppliesTo != "" {
		fields = append(fields, field{"Applies to", m.AppliesTo, "", ""})
	}

	h := float64(len(p.split(m.Control, "B", 9.5, p.width-6)))*4.8 + 1
	for _, fl := range fields {
		h += float64(len(p.split(fl.value, fl.style, 8.5, valueW))) * 4.2
	}
	if h+4 < p.bottom-p.top {
		p.ensure(h + 4)
	}
	y := f.GetY()
	p.draw(pdfMuted)
	f.SetLineWidth(0.3)
	f.Rect(p.left, y+0.9, 3.2, 3.2, "D")
	f.SetLineWidth(0.2)
	f.SetY(y)
	p.text(x, p.width-6, m.Control, "B", 9.5, 4.8, pdfText, "")
	f.Ln(1)
	for _, fl := range fields {
		p.ensure(4.2)
		fy := f.GetY()
		if fl.label != "" {
			p.font("B", 8.5, pdfMuted)
			f.SetXY(x, fy)
			f.CellFormat(labelW, 4.2, fl.label, "", 0, "L", false, 0, "")
		}
		f.SetY(fy)
		color := pdfText
		switch {
		case fl.url != "":
			color = pdfLink
		case fl.style == "I":
			color = pdfMuted
		}
		p.text(valueX, valueW, fl.value, fl.style, 8.5, 4.2, color, fl.url)
	}
	f.Ln(3)
}

func (p *pdfDoc) manualReview() {
	p.section(pdfSecManual, false)
	if len(p.r.ManualReview) == 0 {
		p.paragraph("No settings needed a manual check.")
		return
	}
	p.paragraph("No REST or GraphQL API exposes these settings, so this review cannot read them and never guesses their state. Confirm each one on the linked page.")
	for _, m := range p.r.ManualReview {
		p.manualItem(m, false)
	}
}

func (p *pdfDoc) rulesets() {
	p.section(pdfSecRulesets, true)
	rs := p.r.Rulesets
	if len(rs.Rulesets) == 0 {
		p.paragraph("No enterprise or organization rulesets were returned.")
	} else {
		var rows [][]pdfCell
		for _, s := range rs.Rulesets {
			rows = append(rows, []pdfCell{cell(s.Level), cell(s.Owner), cell(s.Name), cell(s.Target), cell(s.Enforcement), cell(fmt.Sprint(len(s.Rules))), cell(fmt.Sprint(s.BypassActors)), cell(s.Targeting)})
		}
		p.table([]pdfCol{{"Level", 9, ""}, {"Owner", 13, ""}, {"Ruleset", 19, ""}, {"Target", 8, ""}, {"Enforcement", 9, ""}, {"Rules", 5, "R"}, {"Bypass actors", 6, "R"}, {"Targeting", 31, ""}}, rows)
	}
	if len(rs.Coverage) == 0 {
		return
	}
	p.subsection("Repository targeting by enforced rulesets")
	p.paragraph("Counts use non-archived repositories only. Targeting uses repository names, default branch names and custom property values; repository settings are never inspected. " +
		"Default branch coverage is counted only when the ruleset's ref conditions prove it (~DEFAULT_BRANCH, ~ALL without exclusions, or patterns that match the repository's actual default branch). " +
		"\"Unknown\" means a condition could not be decided and is not treated as a gap.")
	var rows [][]pdfCell
	for _, c := range rs.Coverage {
		var targets []string
		for _, t := range c.Targets {
			text := fmt.Sprintf("%s %s: %d ruleset(s), %d repos", t.Source, strings.ToLower(t.Target), t.Rulesets, t.Targeted)
			if t.Unknown > 0 {
				text += fmt.Sprintf(" (+%d unknown)", t.Unknown)
			}
			targets = append(targets, text)
		}
		uncovered := "n/a"
		if c.confirmedGap() {
			uncovered = fmt.Sprint(c.DefaultBranchUncovered)
		}
		rows = append(rows, []pdfCell{
			cell(c.Org), cell(fmt.Sprint(c.Evaluated)), cell(fmt.Sprint(c.Archived)), cell(fmt.Sprint(c.DefaultBranchProven)),
			cell(fmt.Sprint(c.DefaultBranchUnknown)), cell(uncovered), cell(yesNo(c.Complete)), cell(strings.Join(targets, "\n")),
		})
	}
	p.table([]pdfCol{{"Organization", 14, ""}, {"Repos evaluated", 8, "R"}, {"Archived (excluded)", 8, "R"}, {"Default branch proven", 8, "R"}, {"Unknown", 7, "R"}, {"Confirmed uncovered", 8, "R"}, {"Complete", 7, "C"}, {"Targeting by source and type", 40, ""}}, rows)
	for _, c := range rs.Coverage {
		if len(c.Notes) > 0 {
			p.text(p.left, p.width, c.Org+": "+strings.Join(c.Notes, "; "), "", 8.5, 4.2, pdfMuted, "")
		}
	}
}

func (p *pdfDoc) scorecards() {
	if len(p.r.Organizations) == 0 {
		return
	}
	p.section(pdfSecScorecards, true)
	var rows [][]pdfCell
	for _, o := range p.r.Organizations {
		coverage := "unknown"
		if o.CoverageKnown {
			coverage = fmt.Sprintf("%.0f%%", o.DefaultBranchPct)
		}
		rows = append(rows, []pdfCell{
			cell(o.Org), cell(fmt.Sprint(o.Members)), cell(fmt.Sprint(o.Owners)), cell(fmt.Sprint(o.OutsideCollabs)), cell(fmt.Sprint(o.Repositories)),
			cell(fmt.Sprintf("%d (%d risky)", o.Installations, o.RiskyInstalls)), cell(fmt.Sprint(o.FineGrainedPATs)),
			cell(fmt.Sprint(o.SelfHostedRunners)), cell(fmt.Sprint(o.Webhooks)), cell(coverage),
			cell(fmt.Sprintf("%d / %d / %d", o.Findings["Critical"], o.Findings["High"], o.Findings["Medium"])),
		})
	}
	p.table([]pdfCol{{"Organization", 14, ""}, {"Members", 7, "R"}, {"Owners", 7, "R"}, {"Outside collaborators", 9, "R"}, {"Repositories", 9, "R"}, {"App installations (org level)", 11, "R"}, {"Fine-grained PATs", 10, "R"}, {"Self-hosted runners", 8, "R"}, {"Webhooks", 8, "R"}, {"Default branch ruleset coverage", 9, "R"}, {"Critical / High / Medium", 9, "C"}}, rows)
}

func (p *pdfDoc) notEvaluated() {
	p.section(pdfSecNotEvaluated, false)
	if len(p.r.NotEvaluated) == 0 {
		p.paragraph("Every check ran.")
		return
	}
	p.paragraph("These are unknowns, not findings. Grant the missing permission and run the review again, or verify the setting manually.")
	var rows [][]pdfCell
	for _, n := range p.r.NotEvaluated {
		scope := n.Scope
		if n.OrgCount > 0 {
			scope = fmt.Sprintf("%d organization(s): %s", n.OrgCount, joinLimited(n.Orgs, 6))
		}
		rows = append(rows, []pdfCell{cell(n.Check), cell(scope), cell(n.Reason)})
	}
	p.table([]pdfCol{{"Check", 28, ""}, {"Scope", 28, ""}, {"Reason", 44, ""}}, rows)
}

func (p *pdfDoc) appendix() {
	p.section(pdfSecAppendixA, true)
	p.paragraph(appendixIntro)
	for _, domain := range allDomains {
		items := checklistByDomain(p.r.Checklist, domain)
		if len(items) == 0 {
			continue
		}
		p.subsection(string(domain))
		for _, item := range items {
			p.manualItem(item, true)
		}
	}
	p.section(pdfSecAppendixB, false)
	p.paragraph(accessUsedText)
	if len(p.r.Metadata.TokenScopes) > 0 {
		p.paragraph("Scopes reported for the token used: " + strings.Join(p.r.Metadata.TokenScopes, ", ") + ".")
	}
}
