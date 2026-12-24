package cli

import (
	"io"
	"os"
	"regexp"
	"strings"
	"unicode"
	"unicode/utf8"

	"golang.org/x/term"

	"github.com/6kCraze/lanlord/internal/model"
)

// Colours are entries of the 256-colour palette, which every current terminal
// supports.
const (
	bold   = "1"
	dim    = "2"
	accent = "38;5;80"
	green  = "38;5;114"
	yellow = "38;5;221"
	orange = "38;5;209"
	red    = "38;5;203"
	badge  = "1;38;5;231;48;5;197" // white on red, for critical only
)

// screen is an output stream plus what we know about its display. stdout and
// stderr get one each, because either may be redirected on its own.
type screen struct {
	w     io.Writer
	tty   bool
	color bool
	width int // 0 when not a terminal: never truncate piped output
}

func newScreen(w io.Writer, noColor bool) *screen {
	s := &screen{w: w}
	f, ok := w.(*os.File)
	if !ok || !term.IsTerminal(int(f.Fd())) {
		return s
	}
	s.tty = true
	// https://no-color.org: any non-empty value disables colour.
	s.color = !noColor && os.Getenv("NO_COLOR") == "" && os.Getenv("TERM") != "dumb"
	s.width = 80
	if width, _, err := term.GetSize(int(f.Fd())); err == nil && width > 0 {
		s.width = width
	}
	return s
}

func (s *screen) paint(style, text string) string {
	if !s.color || style == "" || text == "" {
		return text
	}
	return "\x1b[" + style + "m" + text + "\x1b[0m"
}

func (s *screen) severity(sev model.Severity) string {
	switch sev {
	case model.Critical:
		return badge
	case model.High:
		return red
	case model.Medium:
		return orange
	case model.Low:
		return yellow
	default:
		return dim
	}
}

func gradeStyle(letter string) string {
	switch letter {
	case "A", "B":
		return green
	case "C":
		return yellow
	case "D":
		return orange
	case "F":
		return red
	default:
		return dim
	}
}

// escapes matches whole terminal control sequences, so that removing the ESC
// byte does not leave its parameters behind as visible junk. In order: CSI,
// OSC, the other string sequences (DCS, SOS, PM, APC), two-character escapes.
var escapes = regexp.MustCompile(
	`(?:\x1b\[|\x{9b})[0-?]*[ -/]*[@-~]` +
		`|(?:\x1b\]|\x{9d})[^\x07\x1b\x{9c}]*(?:\x07|\x1b\\|\x{9c})?` +
		`|(?:\x1b[PX^_]|[\x{90}\x{98}\x{9e}\x{9f}])[^\x1b\x{9c}]*(?:\x1b\\|\x{9c})?` +
		`|\x1b[ -/]*[0-~]`)

// clean makes text from the network safe to print. A device chooses its own
// hostname and banner, so without this it could recolour the terminal, rewrite
// earlier lines or set the window title. Lanlord's scanner sanitizes too; this
// is the last line of defence and also covers data already in the database.
func clean(s string) string {
	s = escapes.ReplaceAllString(strings.ToValidUTF8(s, ""), "")
	return strings.Map(func(r rune) rune {
		switch {
		case unicode.IsSpace(r):
			return ' ' // a newline would let a banner forge its own output line
		case !unicode.IsPrint(r):
			return -1 // controls, plus invisible and text-direction characters
		}
		return r
	}, s)
}

func truncate(s string, width int) string {
	if width <= 0 || utf8.RuneCountInString(s) <= width {
		return s
	}
	return string([]rune(s)[:width-1]) + "…"
}

func pad(s string, width int) string {
	return s + strings.Repeat(" ", max(0, width-utf8.RuneCountInString(s)))
}

// wrap splits text into lines of at most width runes; 0 means no limit.
func wrap(text string, width int) []string {
	if width <= 0 {
		return []string{text}
	}
	var lines []string
	line := ""
	for word := range strings.FieldsSeq(text) {
		if line != "" && utf8.RuneCountInString(line)+1+utf8.RuneCountInString(word) > width {
			lines = append(lines, line)
			line = ""
		}
		if line != "" {
			line += " "
		}
		line += word
	}
	return append(lines, line)
}

// cell is plain text plus its style. They stay separate until printing so that
// column widths are measured without invisible colour codes.
type cell struct {
	text  string
	style string
}

type table struct {
	head []string
	rows [][]cell
}

func (t *table) add(cells ...cell) { t.rows = append(t.rows, cells) }

const (
	indent    = 2
	columnGap = 2
)

func (t *table) print(s *screen) string {
	widths := make([]int, len(t.head))
	for i, h := range t.head {
		widths[i] = utf8.RuneCountInString(h)
	}
	for _, row := range t.rows {
		for i, c := range row {
			widths[i] = max(widths[i], utf8.RuneCountInString(c.text))
		}
	}
	if s.width > 0 {
		shrink(widths, s.width-indent-columnGap*(len(widths)-1))
	}

	var b strings.Builder
	last := len(widths) - 1
	line := func(row []cell) {
		b.WriteString(strings.Repeat(" ", indent))
		for i, c := range row[:last] {
			text := truncate(c.text, widths[i])
			b.WriteString(s.paint(c.style, text) + pad("", widths[i]-utf8.RuneCountInString(text)+columnGap))
		}
		// The last column holds the open ports. Those wrap instead of being
		// cut, because a hidden port is a hidden risk.
		margin := indent + columnGap*last
		for _, w := range widths[:last] {
			margin += w
		}
		for i, text := range wrap(row[last].text, widths[last]) {
			if i > 0 {
				b.WriteString(pad("", margin))
			}
			b.WriteString(s.paint(row[last].style, truncate(text, widths[last])) + "\n")
		}
	}
	head := make([]cell, len(t.head))
	for i, h := range t.head {
		head[i] = cell{h, dim}
	}
	line(head)
	for _, row := range t.rows {
		line(row)
	}
	return b.String()
}

// shrink reduces the widest column until the row fits, leaving short columns
// such as IP addresses readable for as long as possible.
func shrink(widths []int, available int) {
	const smallest = 3
	for {
		total, widest := 0, 0
		for i, w := range widths {
			total += w
			if w > widths[widest] {
				widest = i
			}
		}
		if total <= available || widths[widest] <= smallest {
			return
		}
		widths[widest]--
	}
}
