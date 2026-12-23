package proxy

import (
	"bytes"
	"io"
	"net/http"
	"net/url"
	"strings"
	"testing"

	"golang.org/x/text/encoding"
	"golang.org/x/text/encoding/htmlindex"
	"golang.org/x/text/encoding/unicode"
	"golang.org/x/text/encoding/unicode/utf32"
)

// charsetCase is a response body in one character encoding, and how a
// client reads it back as text.
type charsetCase struct {
	name        string
	contentType string
	enc         encoding.Encoding
	bom         []byte
}

func charsetCases(t *testing.T) []charsetCase {
	t.Helper()
	get := func(name string) encoding.Encoding {
		e, err := htmlindex.Get(name)
		if err != nil {
			t.Fatal(err)
		}
		return e
	}
	return []charsetCase{
		{"utf-16le", "text/html; charset=utf-16le", get("utf-16le"), nil},
		{"utf-16be", "text/html; charset=utf-16be", get("utf-16be"), nil},
		// A BOM decides the encoding whatever the header says.
		{"utf-16le BOM", "text/html", get("utf-16le"), []byte{0xff, 0xfe}},
		{"utf-16be BOM", "text/html; charset=utf-8", get("utf-16be"), []byte{0xfe, 0xff}},
		// No label at all: a page or script that declares the encoding
		// elsewhere, or a client that sniffs it.
		{"utf-16le unlabelled", "application/json", get("utf-16le"), nil},
		{"utf-32le", "text/plain; charset=utf-32le", utf32.UTF32(utf32.LittleEndian, utf32.IgnoreBOM), nil},
		{"utf-32be", "text/plain; charset=utf-32be", utf32.UTF32(utf32.BigEndian, utf32.IgnoreBOM), nil},
		{"windows-1252", "text/html; charset=windows-1252", get("windows-1252"), nil},
		{"shift_jis", "text/html; charset=shift_jis", get("shift_jis"), nil},
		{"euc-jp", "text/html; charset=euc-jp", get("euc-jp"), nil},
		{"iso-2022-jp", "text/html; charset=iso-2022-jp", get("iso-2022-jp"), nil},
		{"gb18030", "text/html; charset=gb18030", get("gb18030"), nil},
		{"big5", "text/html; charset=big5", get("big5"), nil},
		{"euc-kr", "text/html; charset=euc-kr", get("euc-kr"), nil},
		{"koi8-r", "text/html; charset=koi8-r", get("koi8-r"), nil},
		{"utf-16le, BOM ignored", "text/html; charset=utf-16le", unicode.UTF16(unicode.LittleEndian, unicode.IgnoreBOM), nil},
	}
}

// A destination that echoes a real value in another character encoding
// than UTF-8 gets it masked as in UTF-8: the client, decoding the body as
// the destination encoded it, reads the stand-in and never the real value.
// Values are ASCII (a token) and not (a password with accents, as a legacy
// page writes it in its own encoding).
func TestEchoedValuesAreMaskedInEveryCharset(t *testing.T) {
	values := map[string]string{"tok_ascii": "REALVALUE_DEMO", "tok_accent": "pässwörd-Ünïcødé"}
	for _, standIn := range []string{"tok_ascii", "tok_accent"} {
		real := values[standIn]
		for _, cs := range charsetCases(t) {
			if _, err := cs.enc.NewEncoder().String(real); err != nil {
				continue // the encoding cannot write this value at all
			}
			t.Run(cs.name+" "+standIn, func(t *testing.T) {
				protos(t, func(t *testing.T, proto string) {
					received := &echoed{}
					handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
						page := "<p id=s>" + r.URL.Query().Get("token") + "</p>"
						body, err := cs.enc.NewEncoder().String(page)
						if err != nil {
							t.Errorf("encoding the page: %v", err)
						}
						w.Header().Set("Content-Type", cs.contentType)
						w.Header().Set("X-Echo", r.URL.Query().Get("token"))
						_, _ = w.Write(append(append([]byte(nil), cs.bom...), body...))
					})
					p := maskingSetup(t, proto, serveWith(received, handler), values)
					c := clientTo(t, p, proto, allowedHost)
					resp, err := c.Get("https://" + allowedHost + "/echo?token=" + standIn)
					if err != nil {
						t.Fatal(err)
					}
					raw, err := io.ReadAll(resp.Body)
					_ = resp.Body.Close()
					if err != nil {
						t.Fatal(err)
					}
					if resp.StatusCode != http.StatusOK {
						t.Fatalf("status %d: %q", resp.StatusCode, raw)
					}
					raw = bytes.TrimPrefix(raw, cs.bom)
					text, err := cs.enc.NewDecoder().String(string(raw))
					if err != nil {
						t.Fatalf("decoding the body: %v", err)
					}
					if strings.Contains(text, real) {
						t.Fatalf("the client read the real value: %q", text)
					}
					if text != "<p id=s>"+standIn+"</p>" {
						t.Fatalf("body %q, want the stand-in", text)
					}
					if got := resp.Header.Get("X-Echo"); got != standIn {
						t.Fatalf("X-Echo %q", got)
					}
					if got := received.all(); !strings.Contains(got, real) && !strings.Contains(got, url.QueryEscape(real)) {
						t.Fatalf("the destination did not get the real value")
					}
				})
			})
		}
	}
}
