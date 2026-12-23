// Package mask replaces real values with their stand-ins in responses, so a
// destination that echoes a real value back does not reveal it to the
// client.
//
// Each real value is recognized in the forms a response is likely to carry
// it in: as is, JSON-escaped (with and without HTML escaping), query- and
// path-escaped, HTML-escaped, as decimal or hexadecimal character
// references, and, for card numbers, grouped by spaces or dashes. Each of
// those forms is also recognized in every character encoding a client may
// decode the response in (see charsets), whatever the response says its
// encoding is. Each form is replaced by the same form of the stand-in, so
// the response stays valid JSON, URL or HTML. Where several forms are the
// same text (a value with no character to escape), the replacement is
// escaped for the Context it is found in, as the request side escapes real
// values: a stand-in with a quote goes into a JSON body JSON-escaped, into a
// Location header query-escaped.
//
// A Writer masks a stream with a bounded window. By default the window is
// Fixed: it always holds back the last bytes it was given, as many as the
// longest form minus one, whether or not they could begin a real value.
// When it passes text on, and how much, then depends only on how much was
// written and on whole forms replaced, never on how much of a real value the
// end of the text matched. A Minimal window holds back only bytes that could
// begin a real value, so streams keep flowing, but gives up that guarantee.
package mask

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"html"
	"io"
	"net/url"
	"sort"
	"strings"
	"sync"
	"unicode/utf8"

	"golang.org/x/text/encoding"
	"golang.org/x/text/encoding/htmlindex"
	"golang.org/x/text/encoding/unicode/utf32"
)

// MinLength is the shortest real value that is masked. Shorter values (a
// CVC, a PIN) would match unrelated text too often: replacing every "123"
// in a page would corrupt it.
const MinLength = 8

// Pair is a real value and the stand-in that replaces it.
type Pair struct {
	Real, StandIn string
}

// Context is where masked text sits, which decides how a replacement that
// could be any of several forms is escaped.
type Context int

// Contexts.
const (
	Text Context = iota // plain bodies, header values, trailers: as is
	JSON                // JSON and JavaScript: JSON-escaped
	URL                 // URLs, form bodies and cookies: query-escaped
	HTML                // HTML and XML: HTML-escaped
	numContexts
)

// encoding indexes, in the order forms tries them.
const (
	encIdentity = iota
	encJSON
	encJSONHTML
	encQuery
	encPath
	encHTML
	encDecimal
	encHex
	encHexUpper
	numEncodings
)

// preferred is the encoding each context uses for an ambiguous form.
var preferred = [numContexts]int{Text: encIdentity, JSON: encJSON, URL: encQuery, HTML: encHTML}

var encodings = [numEncodings]func(string) string{
	encIdentity: func(s string) string { return s },
	encJSON:     func(s string) string { return jsonEscape(s, false) },
	encJSONHTML: func(s string) string { return jsonEscape(s, true) },
	encQuery:    url.QueryEscape,
	encPath:     url.PathEscape,
	encHTML:     html.EscapeString,
	encDecimal:  func(s string) string { return references(s, "&#%d;") },
	encHex:      func(s string) string { return references(s, "&#x%x;") },
	encHexUpper: func(s string) string { return references(s, "&#X%X;") },
}

// ContextOf is the context of a body with this Content-Type.
func ContextOf(contentType string) Context {
	mediaType, _, _ := strings.Cut(contentType, ";")
	mediaType = strings.ToLower(strings.TrimSpace(mediaType))
	switch {
	case mediaType == "application/json", mediaType == "text/json", mediaType == "application/x-ndjson",
		strings.HasSuffix(mediaType, "+json"), strings.HasSuffix(mediaType, "javascript"), strings.HasSuffix(mediaType, "ecmascript"):
		return JSON
	case mediaType == "application/x-www-form-urlencoded":
		return URL
	case mediaType == "text/html", mediaType == "application/xhtml+xml", mediaType == "text/xml",
		mediaType == "application/xml", strings.HasSuffix(mediaType, "+xml"):
		return HTML
	}
	return Text
}

// HeaderContext is the context of a header's value: URLs and cookies are
// query-escaped, so a stand-in cannot add a parameter or attribute.
func HeaderContext(name string) Context {
	switch strings.ToLower(name) {
	case "location", "content-location", "link", "refresh", "set-cookie":
		return URL
	}
	return Text
}

// Window is what a Writer holds back at the end of the text written so far.
// The zero Window is Fixed.
type Window int

// Windows.
const (
	// Fixed holds back the last MaxLength-1 bytes, whatever they are. A
	// stream runs that many bytes behind until it ends.
	Fixed Window = iota
	// Minimal holds back only bytes that could begin a form, so a stream
	// keeps flowing. A client that has a destination reflect its guesses
	// can then tell, from the size or timing of what it gets, how much of
	// a real value each guess matched.
	Minimal
)

var windowNames = [...]string{Fixed: "fixed", Minimal: "minimal"}

func (w Window) String() string {
	if w < 0 || int(w) >= len(windowNames) {
		return fmt.Sprintf("Window(%d)", int(w))
	}
	return windowNames[w]
}

// MarshalText returns the name of w: fixed or minimal.
func (w Window) MarshalText() ([]byte, error) {
	if w < 0 || int(w) >= len(windowNames) {
		return nil, fmt.Errorf("unknown window %d", int(w))
	}
	return []byte(windowNames[w]), nil
}

// UnmarshalText sets w from its name: fixed or minimal.
func (w *Window) UnmarshalText(text []byte) error {
	for i, name := range windowNames {
		if string(text) == name {
			*w = Window(i)
			return nil
		}
	}
	return errors.New("want fixed or minimal")
}

// form is one way a real value can appear, and what replaces it in each
// context.
type form struct {
	from []byte
	to   [numContexts][]byte
}

// Masker replaces real values with stand-ins. A nil Masker masks nothing.
type Masker struct {
	byFirst    [256][]form       // by first byte, longest first
	byPrefix   map[uint32][]form // by first four bytes, longest first
	short      [256][]form       // forms under four bytes, by first byte
	maxLen     int
	sameLength [numContexts]bool
	forms      int
	window     Window
}

// New builds a Masker for pairs. Values shorter than MinLength are skipped.
// It returns nil when nothing is left to mask.
func New(pairs []Pair) *Masker {
	sorted := append([]Pair(nil), pairs...)
	sort.Slice(sorted, func(i, j int) bool {
		if sorted[i].Real != sorted[j].Real {
			return sorted[i].Real < sorted[j].Real
		}
		return sorted[i].StandIn < sorted[j].StandIn
	})
	m := &Masker{sameLength: [numContexts]bool{true, true, true, true}, byPrefix: map[uint32][]form{}}
	seen := map[string]bool{}
	for _, p := range sorted {
		if len(p.Real) < MinLength || p.Real == p.StandIn {
			continue
		}
		for _, f := range forms(p.Real, p.StandIn) {
			if seen[string(f.from)] || f.unchanged() {
				continue
			}
			seen[string(f.from)] = true
			m.byFirst[f.from[0]] = append(m.byFirst[f.from[0]], f)
			if len(f.from) < 4 {
				m.short[f.from[0]] = append(m.short[f.from[0]], f)
			} else {
				m.byPrefix[prefix(f.from)] = append(m.byPrefix[prefix(f.from)], f)
			}
			m.maxLen = max(m.maxLen, len(f.from))
			for c := range f.to {
				m.sameLength[c] = m.sameLength[c] && len(f.from) == len(f.to[c])
			}
			m.forms++
		}
	}
	if m.forms == 0 {
		return nil
	}
	longestFirst := func(list []form) {
		sort.SliceStable(list, func(a, b int) bool { return len(list[a].from) > len(list[b].from) })
	}
	for i := range m.byFirst {
		longestFirst(m.byFirst[i])
	}
	for _, list := range m.byPrefix {
		longestFirst(list)
	}
	for i := range m.short {
		longestFirst(m.short[i])
	}
	return m
}

// prefix is the first four bytes of b, which has at least four. Nearly
// every form has (a value is at least MinLength bytes in UTF-8, but three
// half-width katakana are three bytes in Shift_JIS); shorter ones are in
// short. Big-endian UTF-16 and UTF-32 forms all begin with a NUL, as runs
// of binary content do, so one byte would not tell them apart.
func prefix(b []byte) uint32 {
	return uint32(b[0])<<24 | uint32(b[1])<<16 | uint32(b[2])<<8 | uint32(b[3])
}

// HasControl reports whether s holds a control character other than a tab,
// which a header field value cannot hold. A stand-in written in UTF-16 or
// UTF-32 for a value found that way in a header has one, unless every
// character of it is one whose code units have no control byte.
func HasControl(s string) bool {
	for i := 0; i < len(s); i++ {
		if b := s[i]; b < 0x20 && b != '\t' || b == 0x7f {
			return true
		}
	}
	return false
}

func (f form) unchanged() bool {
	for _, to := range f.to {
		if !bytes.Equal(f.from, to) {
			return false
		}
	}
	return true
}

// SameLength reports whether masking in context c never changes the length
// of the text: every form of every real value has a stand-in of the same
// length. Masked content can then keep its Content-Length.
func (m *Masker) SameLength(c Context) bool { return m == nil || m.sameLength[c] }

// WithWindow sets the window of m's Writers, and returns m. Set it before m
// is shared.
func (m *Masker) WithWindow(w Window) *Masker {
	if m != nil {
		m.window = w
	}
	return m
}

// MaxLength is the length of the longest form. A Writer holds back one byte
// less.
func (m *Masker) MaxLength() int {
	if m == nil {
		return 0
	}
	return m.maxLen
}

// String masks s, which sits in context c.
func (m *Masker) String(c Context, s string) string {
	if m == nil {
		return s
	}
	out, _ := m.scan(nil, []byte(s), c, len(s), true)
	return string(out)
}

// scan appends the masked form of buf to out, for the forms that begin
// before end, and returns where it stopped: end, or past it when a form that
// begins before end runs over it. A form is only matched whole. Unless
// final, scan also stops at the first position where a form might begin but
// buf ends first: those bytes need more input to decide. With a Fixed
// window, buf holds a form's length past end, so that never happens.
func (m *Masker) scan(out, buf []byte, c Context, end int, final bool) ([]byte, int) {
	i, last := 0, 0
	for i < end {
		// Candidates longest first: the forms of four bytes or more that
		// share buf's next four bytes, then the shorter ones.
		if len(m.byFirst[buf[i]]) == 0 {
			i++
			continue
		}
		lists := [2][]form{m.byFirst[buf[i]]}
		if len(buf)-i >= 4 {
			lists = [2][]form{m.byPrefix[prefix(buf[i:])], m.short[buf[i]]}
		}
		matched := false
	candidates:
		for _, list := range lists {
			for _, f := range list {
				if len(buf)-i >= len(f.from) {
					if bytes.Equal(buf[i:i+len(f.from)], f.from) {
						out = append(out, buf[last:i]...)
						out = append(out, f.to[c]...)
						i += len(f.from)
						last = i
						matched = true
						break candidates
					}
				} else if !final && bytes.HasPrefix(f.from, buf[i:]) {
					// A longer form may still match; it wins over shorter ones.
					return append(out, buf[last:i]...), i
				}
			}
		}
		if !matched {
			i++
		}
	}
	return append(out, buf[last:i]...), i
}

// Writer masks a stream written to it and passes the result on to w.
type Writer struct {
	m       *Masker
	c       Context
	w       io.Writer
	pending []byte // held back, at most MaxLength-1
}

// NewWriter returns a Writer to w, for text in context c. w may keep the
// slices it is given. Close flushes what it holds back.
func (m *Masker) NewWriter(w io.Writer, c Context) *Writer {
	return &Writer{m: m, c: c, w: w}
}

// Write masks p. With a Fixed window, the last MaxLength-1 bytes written are
// held back until the next Write or Close, whatever they are: holding back
// only bytes that could begin a real value, as a Minimal window does, lets a
// client that reflects its guesses learn, from the size or the delay of what
// it gets, how much of a value each guess matched. A form that ends in the
// held bytes but begins before them is replaced at once.
func (w *Writer) Write(p []byte) (int, error) {
	if w.m == nil {
		return w.w.Write(p)
	}
	buf := p
	if len(w.pending) > 0 {
		buf = append(w.pending, p...)
	}
	end := len(buf)
	if w.m.window != Minimal { // anything else holds back the Fixed window
		end -= w.m.maxLen - 1
	}
	if end <= 0 {
		w.pending = append([]byte(nil), buf...)
		return len(p), nil
	}
	out, done := w.m.scan(nil, buf, w.c, end, false)
	w.pending = append([]byte(nil), buf[done:]...)
	if len(out) > 0 {
		if _, err := w.w.Write(out); err != nil {
			return 0, err
		}
	}
	return len(p), nil
}

// Pending is the number of bytes held back.
func (w *Writer) Pending() int { return len(w.pending) }

// Close writes what is held back, masked. It does not close w.
func (w *Writer) Close() error {
	if w.m == nil || len(w.pending) == 0 {
		return nil
	}
	out, _ := w.m.scan(nil, w.pending, w.c, len(w.pending), true)
	w.pending = nil
	_, err := w.w.Write(out)
	return err
}

// forms lists the forms of real, each with the same form of standIn.
func forms(real, standIn string) []form {
	type variant struct{ from, to string }
	variants := []variant{{real, standIn}}
	for _, g := range cardGroupings(real) {
		for _, sep := range []string{" ", "-"} {
			to := standIn
			if digitsOnly(standIn) && len(standIn) == len(real) {
				to = group(standIn, g, sep)
			}
			variants = append(variants, variant{group(real, g, sep), to})
		}
	}
	var out []form
	for _, v := range variants {
		// The encodings that write this variant as each distinct text, in
		// order: a text several encodings share is ambiguous, and takes the
		// replacement of its context's encoding when that is one of them.
		var texts []string
		byText := map[string][]int{}
		for e, encode := range encodings {
			from := encode(v.from)
			if from == "" {
				continue
			}
			if _, ok := byText[from]; !ok {
				texts = append(texts, from)
			}
			byText[from] = append(byText[from], e)
		}
		for _, from := range texts {
			encs := byText[from]
			f := form{from: []byte(from)}
			for c := range f.to {
				e := encs[0]
				for _, candidate := range encs {
					if candidate == preferred[c] {
						e = candidate
					}
				}
				f.to[c] = []byte(encodings[e](v.to))
			}
			out = append(out, f)
		}
	}
	return inCharsets(out)
}

// charsetNames are the character encodings of the WHATWG Encoding Standard,
// which browsers decode, other than UTF-8 and "replacement" (which decodes
// any content to one U+FFFD).
var charsetNames = []string{
	"ibm866", "iso-8859-2", "iso-8859-3", "iso-8859-4", "iso-8859-5", "iso-8859-6", "iso-8859-7",
	"iso-8859-8", "iso-8859-8-i", "iso-8859-10", "iso-8859-13", "iso-8859-14", "iso-8859-15",
	"iso-8859-16", "koi8-r", "koi8-u", "macintosh", "windows-874", "windows-1250", "windows-1251",
	"windows-1252", "windows-1253", "windows-1254", "windows-1255", "windows-1256", "windows-1257",
	"windows-1258", "x-mac-cyrillic", "gbk", "gb18030", "big5", "euc-jp", "iso-2022-jp", "shift_jis",
	"euc-kr", "utf-16be", "utf-16le", "x-user-defined",
}

// charsets are the encodings a response may carry a value in besides UTF-8,
// whatever its Content-Type says: a BOM overrides the header, a page can
// name the encoding of what it loads (a script's charset attribute), and a
// client can decode bytes in any encoding it likes. UTF-32 is not a
// browser encoding, but an HTML parser drops the NULs of ASCII text in
// UTF-32 (or UTF-16) read as UTF-8 or windows-1252, so the text shows.
var charsets = func() []encoding.Encoding {
	out := make([]encoding.Encoding, 0, len(charsetNames)+2)
	for _, name := range charsetNames {
		e, err := htmlindex.Get(name)
		if err != nil {
			panic("mask: unknown charset " + name)
		}
		out = append(out, e)
	}
	return append(out, utf32.UTF32(utf32.LittleEndian, utf32.IgnoreBOM), utf32.UTF32(utf32.BigEndian, utf32.IgnoreBOM))
}()

// inCharsets adds to fs each of its forms as written in every charset
// where it is other bytes than in UTF-8. A character a charset cannot
// write is written as a decimal character reference, as encoders that
// target HTML do (Python's xmlcharrefreplace): a real value in a legacy
// page is matched that way too, and a stand-in that does not fit the
// charset still replaces the value whole. In a multibyte charset, a value
// is matched in every spelling the decoder reads (see spell).
func inCharsets(fs []form) []form {
	out := fs
	for i, cs := range charsets {
		plain, escaped := cs.NewEncoder(), encoding.HTMLEscapeUnsupported(cs.NewEncoder())
		multi := i < len(charsetNames) && multiByte[charsetNames[i]]
		for _, f := range fs {
			if multi && ascii(f.from) {
				continue // the same bytes as in UTF-8
			}
			var froms [][]byte
			from, err := plain.Bytes(f.from)
			if err != nil {
				from, err = escaped.Bytes(f.from)
			}
			if err == nil {
				froms = append(froms, from)
			}
			if multi && utf8.Valid(f.from) {
				// After the encoder's own spelling, so the cap never drops it.
				froms = append(froms, spell(charsetNames[i], escaped, f.from)...)
			}
			var to [numContexts][]byte
			for c := range f.to {
				b, err := escaped.Bytes(f.to[c])
				if err != nil {
					// Invalid UTF-8 in the stand-in: what the charset can
					// write of it, never the real value.
					b = []byte("?")
				}
				to[c] = b
			}
			for _, from := range froms {
				if !bytes.Equal(from, f.from) {
					out = append(out, form{from: from, to: to})
				}
			}
		}
	}
	return out
}

// multiByte are the charsets whose decoders read some characters from
// more than one byte sequence (Big5's and Shift_JIS's duplicates, EUC-JP's
// JIS X 0212 characters), and whose encoder here does not always write
// what other encoders do: x/text writes 港 as FD BB in Big5, where Python,
// CP950 and the Encoding Standard write B4 E4. Both decode to 港.
var multiByte = map[string]bool{"big5": true, "euc-jp": true, "euc-kr": true, "gb18030": true, "gbk": true, "shift_jis": true}

// maxSpellings bounds the spellings of one form in one charset, besides
// the encoder's own, which is always matched. A value needs many
// characters with two spellings each to reach it.
const maxSpellings = 256

// spellingTable holds what a multibyte charset's decoder reads as each
// non-ASCII character, and the few sequences it reads as two characters
// (Big5's 88 62 is Ê and U+0304), keyed by those two.
type spellingTable struct {
	one map[rune][][]byte
	two map[string][][]byte
}

var (
	spellingsOnce sync.Once
	spellingsIn   map[string]spellingTable
)

// spellings returns, for a charset in multiByte, every sequence of one or
// two bytes (three for EUC-JP's JIS X 0212) that its decoder reads as one
// non-ASCII character, and every two-byte sequence it reads as two
// characters whose first byte is not a character on its own. GB18030's
// four-byte sequences are one for each character, so its encoder writes
// them. The tables are built once, on the first value that is not ASCII.
func spellings(name string) spellingTable {
	spellingsOnce.Do(func() {
		spellingsIn = map[string]spellingTable{}
		for n := range multiByte {
			e, err := htmlindex.Get(n)
			if err != nil {
				panic("mask: unknown charset " + n)
			}
			d := e.NewDecoder()
			t := spellingTable{one: map[rune][][]byte{}, two: map[string][][]byte{}}
			// try records what b decodes to and reports whether that is
			// one non-ASCII character.
			try := func(pair bool, b ...byte) bool {
				s, err := d.String(string(b))
				if err != nil || !utf8.ValidString(s) || strings.ContainsRune(s, utf8.RuneError) {
					return false
				}
				switch r, size := utf8.DecodeRuneInString(s); {
				case size == len(s) && r >= utf8.RuneSelf:
					t.one[r] = append(t.one[r], b)
					return true
				case pair && utf8.RuneCountInString(s) == 2:
					t.two[s] = append(t.two[s], b)
				}
				return false
			}
			for a := 0x80; a <= 0xff; a++ {
				lead := !try(false, byte(a))
				for b := 0x40; b <= 0xff; b++ {
					try(lead, byte(a), byte(b))
				}
			}
			if n == "euc-jp" {
				for a := 0xa1; a <= 0xfe; a++ {
					for b := 0xa1; b <= 0xfe; b++ {
						try(false, 0x8f, byte(a), byte(b))
					}
				}
			}
			spellingsIn[n] = t
		}
	})
	return spellingsIn[name]
}

// spell lists the ways charset name can spell s, which is valid UTF-8, up
// to maxSpellings: each non-ASCII character in every byte sequence the
// decoder reads as it, or as enc writes it when there is none, and each
// pair of characters also in every sequence the decoder reads as both.
func spell(name string, enc *encoding.Encoder, s []byte) [][]byte {
	table := spellings(name)
	// one[i] spells the character at rune i, two[i] it and the next one.
	var one, two [][][]byte
	runes := []rune(string(s))
	for i, r := range runes {
		alts := table.one[r]
		if r < utf8.RuneSelf {
			alts = [][]byte{{byte(r)}}
		} else if len(alts) == 0 {
			b, err := enc.Bytes([]byte(string(r)))
			if err != nil {
				return nil
			}
			alts = [][]byte{b}
		}
		one = append(one, alts)
		var pair [][]byte
		if i+1 < len(runes) {
			pair = table.two[string(runes[i:i+2])]
		}
		two = append(two, pair)
	}
	var out [][]byte
	buf := make([]byte, 0, 2*len(s))
	var walk func(i int)
	walk = func(i int) {
		if i == len(one) {
			out = append(out, append([]byte(nil), buf...))
			return
		}
		n := len(buf)
		// A pair first: one[i] then holds a reference for a character the
		// charset has no bytes for (U+0304 after Ê), which no decoder
		// reads back, so under the cap the pair's own bytes go first.
		for _, step := range []struct {
			alts  [][]byte
			width int
		}{{two[i], 2}, {one[i], 1}} {
			for _, a := range step.alts {
				if len(out) == maxSpellings {
					return
				}
				buf = append(buf[:n], a...)
				walk(i + step.width)
			}
		}
		buf = buf[:n]
	}
	walk(0)
	return out
}

func ascii(b []byte) bool {
	for _, c := range b {
		if c >= utf8.RuneSelf {
			return false
		}
	}
	return true
}

func digitsOnly(s string) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	return true
}

// cardGroupings returns the common ways a card number of this length is
// printed in groups: fours (the last group shorter), and 4-6-5 or 4-6-4 for
// 15 and 14 digits.
func cardGroupings(s string) [][]int {
	n := len(s)
	if !digitsOnly(s) || n < 13 || n > 19 {
		return nil
	}
	var fours []int
	for left := n; left > 0; left -= 4 {
		fours = append(fours, min(4, left))
	}
	out := [][]int{fours}
	switch n {
	case 15:
		out = append(out, []int{4, 6, 5})
	case 14:
		out = append(out, []int{4, 6, 4})
	}
	return out
}

func group(s string, sizes []int, sep string) string {
	parts := make([]string, 0, len(sizes))
	for _, size := range sizes {
		parts = append(parts, s[:size])
		s = s[size:]
	}
	return strings.Join(parts, sep)
}

// references writes each character of s as a numeric character reference.
func references(s, format string) string {
	var b strings.Builder
	for _, r := range s {
		fmt.Fprintf(&b, format, r)
	}
	return b.String()
}

// jsonEscape returns s as JSON string content, without the quotes.
func jsonEscape(s string, escapeHTML bool) string {
	var b bytes.Buffer
	enc := json.NewEncoder(&b)
	enc.SetEscapeHTML(escapeHTML)
	_ = enc.Encode(s)
	out := strings.TrimSuffix(b.String(), "\n")
	return out[1 : len(out)-1]
}
