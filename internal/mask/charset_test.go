package mask

import (
	"bytes"
	"strings"
	"testing"

	"golang.org/x/text/encoding"
	"golang.org/x/text/encoding/htmlindex"
	"golang.org/x/text/encoding/unicode/utf32"
)

func charset(t *testing.T, name string) encoding.Encoding {
	t.Helper()
	switch name {
	case "utf-32le":
		return utf32.UTF32(utf32.LittleEndian, utf32.IgnoreBOM)
	case "utf-32be":
		return utf32.UTF32(utf32.BigEndian, utf32.IgnoreBOM)
	}
	e, err := htmlindex.Get(name)
	if err != nil {
		t.Fatal(err)
	}
	return e
}

func encodeIn(t *testing.T, e encoding.Encoding, s string) string {
	t.Helper()
	out, err := encoding.HTMLEscapeUnsupported(e.NewEncoder()).String(s)
	if err != nil {
		t.Fatal(err)
	}
	return out
}

// Every charset a browser decodes is one the masker writes values in.
func TestCharsetsAreTheWHATWGEncodings(t *testing.T) {
	// The Encoding Standard has 40 encodings; UTF-8 is the masker's own,
	// and "replacement" decodes anything to one U+FFFD.
	if len(charsetNames) != 38 {
		t.Fatalf("%d charsets, want the 38 of the Encoding Standard other than utf-8 and replacement", len(charsetNames))
	}
	seen := map[string]bool{}
	for _, name := range charsetNames {
		e, err := htmlindex.Get(name)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		canonical, err := htmlindex.Name(e)
		if err != nil || canonical != name {
			t.Fatalf("%s is not a canonical name (%q, %v)", name, canonical, err)
		}
		if name == "utf-8" || name == "replacement" || seen[name] {
			t.Fatalf("%s listed wrongly", name)
		}
		seen[name] = true
	}
}

// A real value written in another charset than UTF-8 is replaced by its
// stand-in written in the same charset, in each of its forms and wherever
// it starts, so the text decodes to the stand-in.
func TestValuesAreMaskedInEveryCharset(t *testing.T) {
	ascii := Pair{Real: "REALVALUE_DEMO", StandIn: "tok_standin_demo"}
	accent := Pair{Real: "pässwörd-Ünïcødé", StandIn: "tok_accent"}
	m := New([]Pair{ascii, accent})
	names := append([]string{"utf-32le", "utf-32be"}, charsetNames...)
	for _, name := range names {
		e := charset(t, name)
		for _, p := range []Pair{ascii, accent} {
			for _, text := range []string{
				"<p id=s>%s</p>",
				`{"t":"%s"}`,
				"x%s",  // an odd offset in UTF-16
				"%s\n", // at the end
			} {
				if _, err := e.NewEncoder().String(strings.Replace(text, "%s", p.Real, 1)); err != nil {
					// The charset cannot write the value: the masker
					// matches it with references for what it cannot
					// write, checked below.
					continue
				}
				in := encodeIn(t, e, strings.Replace(text, "%s", p.Real, 1))
				want := encodeIn(t, e, strings.Replace(text, "%s", p.StandIn, 1))
				if got := m.String(Text, in); got != want {
					t.Errorf("%s: %q masked to %q, want %q", name, in, got, want)
				}
			}
		}
	}
}

// A charset that cannot write a value whole gets it with references for
// the characters it lacks (Python's xmlcharrefreplace): matched too.
func TestValuesWithReferencesForMissingCharacters(t *testing.T) {
	m := New([]Pair{{Real: "pässwörd-€-日本", StandIn: "tok_mixed_value"}})
	for _, name := range []string{"windows-1252", "iso-8859-2", "koi8-r", "shift_jis", "x-user-defined"} {
		in := encodeIn(t, charset(t, name), "a pässwörd-€-日本 b")
		if got := m.String(HTML, in); got != "a tok_mixed_value b" {
			t.Errorf("%s: %q masked to %q", name, in, got)
		}
	}
}

// A stand-in a charset cannot write is put in as references, never left
// out, so the value is still replaced whole.
func TestStandInsTheCharsetCannotWrite(t *testing.T) {
	m := New([]Pair{{Real: "REALVALUE_DEMO", StandIn: "tok_日本"}})
	in := encodeIn(t, charset(t, "utf-16le"), "REALVALUE_DEMO")
	if got := m.String(Text, in); got != encodeIn(t, charset(t, "utf-16le"), "tok_日本") {
		t.Fatalf("utf-16le: %q", got)
	}
	in = encodeIn(t, charset(t, "windows-1252"), "pässwörd-Üé")
	m = New([]Pair{{Real: "pässwörd-Üé", StandIn: "tok_日本"}})
	if got := m.String(Text, in); got != "tok_&#26085;&#26412;" {
		t.Fatalf("windows-1252: %q", got)
	}
}

// A real value in UTF-16 or UTF-32 in a header is replaced by a stand-in
// with NUL bytes, which the relays refuse to put in a header: the
// A value written in UTF-16 or UTF-32 in a header is replaced with a
// stand-in a header cannot hold, so the relays refuse the response: NUL
// for an ASCII stand-in, another control byte for one such as "Š" (U+0160,
// 60 01 in UTF-16LE).
func TestWideValuesInHeadersNeedControl(t *testing.T) {
	for _, standIn := range []string{"tok_standin_demo", "ŠŠŠŠŠŠŠŠ"} {
		m := New([]Pair{{Real: "REALVALUE_DEMO", StandIn: standIn}})
		for _, name := range []string{"utf-16le", "utf-16be", "utf-32le", "utf-32be"} {
			in := encodeIn(t, charset(t, name), "REALVALUE_DEMO")
			got := m.String(HeaderContext("x-echo"), in)
			if got == in || !HasControl(got) {
				t.Errorf("%s, stand-in %q: %q masked to %q", name, standIn, in, got)
			}
		}
	}
}

// A form can be shorter than four bytes: three half-width katakana are nine
// bytes in UTF-8 but three in Shift_JIS.
func TestFormsUnderFourBytes(t *testing.T) {
	m := New([]Pair{{Real: "ｱｲｳ", StandIn: "ｶｷｸ"}})
	e := charset(t, "shift_jis")
	in, want := encodeIn(t, e, "x ｱｲｳ y ｱｲｳ"), encodeIn(t, e, "x ｶｷｸ y ｶｷｸ")
	if got := m.String(Text, in); got != want {
		t.Errorf("%q masked to %q, want %q", in, got, want)
	}
}

// Values split across writes are matched in every charset too, with either
// window. The text is longer than the Fixed window, so matches are found
// before Close, and every cut also splits the four bytes the forms are
// indexed by.
func TestWriterSplitsWideFormsAnywhere(t *testing.T) {
	pad := strings.Repeat(".", 700)
	for _, window := range []Window{Fixed, Minimal} {
		m := New([]Pair{{Real: "REALVALUE_DEMO", StandIn: "tok_standin_demo"}}).WithWindow(window)
		for _, name := range []string{"utf-16le", "utf-16be", "utf-32le", "utf-32be"} {
			e := charset(t, name)
			in := []byte(encodeIn(t, e, "a REALVALUE_DEMO b"+pad))
			want := encodeIn(t, e, "a tok_standin_demo b"+pad)
			for cut := range in {
				var out bytes.Buffer
				w := m.NewWriter(&out, Text)
				_, _ = w.Write(in[:cut])
				_, _ = w.Write(in[cut:])
				_ = w.Close()
				if out.String() != want {
					t.Fatalf("%s window, %s, cut at %d: %q", window, name, cut, out.String())
				}
			}
		}
	}
}

// A non-ASCII value is matched in every spelling a multibyte decoder reads,
// not only the one the encoder here writes. The bytes are written out, as
// other encoders write them: Python, CP950 and the Encoding Standard write
// 港 as B4 E4 in Big5 (x/text writes FD BB), CP932 writes ⅰ as FA 40 in
// Shift_JIS (x/text writes EE EF), and EUC-JP has JIS X 0212 characters
// such as 丂 (8F B0 A1) that the encoder here never writes.
func TestValuesInEveryDecoderSpelling(t *testing.T) {
	for _, tc := range []struct{ charset, real, in string }{
		{"big5", "pass港word", "x pass\xb4\xe4word y"},
		{"big5", "pass港word", "x pass\xfd\xbbword y"},
		{"shift_jis", "passⅰword", "x pass\xfa\x40word y"},
		{"shift_jis", "passⅰword", "x pass\xee\xefword y"},
		{"euc-jp", "pass丂word", "x pass\x8f\xb0\xa1word y"},
		{"big5", "passÊ\u0304word", "x pass\x88\x62word y"}, // one sequence, two characters
		{"big5", "passê\u030cword", "x pass\x88\xa5word y"},
	} {
		m := New([]Pair{{Real: tc.real, StandIn: "tok_standin_demo"}})
		if got := m.String(Text, tc.in); got != "x tok_standin_demo y" {
			t.Errorf("%s: % X masked to %q", tc.charset, tc.in, got)
		}
	}
}

// The cap on spellings never drops the one the encoder here writes: nine
// 港 have 512 spellings in Big5, and x/text's (FD BB each) would be last.
func TestSpellingCapKeepsTheEncodersOwn(t *testing.T) {
	real := strings.Repeat("港", 9)
	m := New([]Pair{{Real: real, StandIn: "tok_standin_demo"}})
	for _, in := range []string{strings.Repeat("\xfd\xbb", 9), strings.Repeat("\xb4\xe4", 9)} {
		if got := m.String(Text, in); got != "tok_standin_demo" {
			t.Errorf("% X masked to %q", in, got)
		}
	}
}
