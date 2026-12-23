package h1relay

import (
	"bufio"
	"errors"
	"fmt"
	"io"
	"strconv"
	"strings"

	"github.com/nottelabs/browser-secret-proxy/internal/mask"
)

// errUnmaskable is a response that cannot be masked and so is not passed on.
var errUnmaskable = errors.New("response cannot be masked")

// maskPlan is how a masked response is rewritten.
type maskPlan struct {
	hasBody        bool
	decode         mask.Encoding // decoded and sent without a content-coding
	keepFraming    bool          // the body keeps its length: framing unchanged
	inChunked      bool
	outChunked     bool // sent chunked (re-chunked, or chunked instead of a Content-Length)
	closeDelimited bool // the body runs until the server closes
	length         int64
	context        mask.Context // of the body, from its Content-Type
}

// responseFraming are headers the masker does not rewrite: they frame the
// message or the connection, and a client parses them as names and tokens,
// so a stand-in put in their place could change the framing (a Trailer or
// Connection that names another field, an Upgrade the client did not ask
// for). They carry no content, so a server has no reason to echo a value in
// them: one that does is refused rather than masked.
var responseFraming = map[string]bool{
	"content-length": true, "transfer-encoding": true, "content-encoding": true, "connection": true,
	"keep-alive": true, "trailer": true, "upgrade": true,
}

// maskHead rewrites a response head for masking: the reason phrase and
// every header value except framing headers are masked; a decodable Content-Encoding is dropped, since
// the body is decoded to be masked; a body whose length may change loses its
// Content-Length and is sent chunked. Headers are rewritten line by line,
// never by substitution in the raw head. head must come from
// readResponseHead, which checked it line by line: maskHead neither trims
// header names nor looks for a missing colon. It returns errUnmaskable for a response that cannot be masked: an
// unknown or stacked content-coding (in one list or several headers); a
// transfer-coding other than chunked; a partial response (206); or a real
// value in a framing header or in the status line outside its reason
// phrase; or a real value in a header name, which is not masked.
func maskHead(head []byte, status int, method string, switched bool, length int64, m *mask.Masker) ([]byte, maskPlan, error) {
	lines := splitLines(head)
	var encodings, transferCodings []string
	contentType := ""
	for _, line := range lines[1 : len(lines)-1] {
		name, value, _ := strings.Cut(strings.TrimRight(line, "\r\n"), ":")
		switch strings.ToLower(name) {
		case "content-encoding":
			encodings = append(encodings, value)
		case "transfer-encoding":
			// Every coding of every Transfer-Encoding header: repeated
			// headers are one list (RFC 9110 5.3).
			for _, c := range strings.Split(value, ",") {
				if c = trimOWS(c); c != "" {
					transferCodings = append(transferCodings, c)
				}
			}
		case "content-type":
			contentType = value
		}
	}
	// Ranges are masked one by one, so a client that asks for ranges that
	// split a value (bytes=0-7, then bytes=8-15) would get each piece as is
	// and could put the value back together.
	if status == 206 {
		return nil, maskPlan{}, fmt.Errorf("%w: a partial response", errUnmaskable)
	}
	// The framing is read from the codings parsed here, which are the ones
	// checked below and forwarded, not taken on trust from the caller.
	inChunked := len(transferCodings) > 0 && isChunked(transferCodings[len(transferCodings)-1])
	p := maskPlan{context: mask.ContextOf(contentType)}
	bodiless := switched || method == "HEAD" || status == 204 || status == 304 || status < 200 || (!inChunked && length == 0)
	p.hasBody = !bodiless
	enc, err := mask.ParseEncoding(encodings)
	if err != nil && !switched && status >= 200 {
		return nil, p, fmt.Errorf("%w: %w", errUnmaskable, err)
	}
	if p.hasBody {
		if len(transferCodings) > 0 && (len(transferCodings) != 1 || !isChunked(transferCodings[0])) {
			// Not quoted: a destination can echo a real value into it.
			return nil, p, fmt.Errorf("%w: a transfer-coding other than chunked", errUnmaskable)
		}
		p.decode = enc
		p.inChunked = inChunked
		p.closeDelimited = !inChunked && length < 0
		p.length = length
		p.keepFraming = enc == "" && m.SameLength(p.context)
		p.outChunked = inChunked || (!p.closeDelimited && !p.keepFraming)
	}
	// The coding is dropped on bodiless responses too, so a 304 or HEAD
	// cannot restore it on a cached copy that was decoded.
	dropEncoding := enc != "" && !switched && status >= 200

	out := make([]byte, 0, len(head)+32)
	statusLine, err := maskStatusLine(lines[0], m)
	if err != nil {
		return nil, p, err
	}
	out = append(out, statusLine...)
	for _, line := range lines[1 : len(lines)-1] {
		raw := strings.TrimRight(line, "\r\n")
		name, value, _ := strings.Cut(raw, ":")
		if realValueIn(name, m) {
			return nil, p, fmt.Errorf("%w: a real value in a header name", errUnmaskable)
		}
		lower := strings.ToLower(name)
		switch {
		case lower == "content-encoding" && dropEncoding:
			continue
		case lower == "content-length" && (p.hasBody && !p.keepFraming || method == "HEAD" && dropEncoding):
			continue
		case responseFraming[lower]:
			if m.String(mask.HeaderContext(lower), value) != value {
				return nil, p, fmt.Errorf("%w: a real value in a framing header", errUnmaskable)
			}
			out = append(out, line...)
			continue
		}
		masked := m.String(mask.HeaderContext(lower), value)
		if unsafeHeader(masked, value) {
			return nil, p, fmt.Errorf("%w: a stand-in cannot go into a header", errUnmaskable)
		}
		out = append(out, name+":"+masked+"\r\n"...)
	}
	if p.outChunked && !p.inChunked {
		out = append(out, "Transfer-Encoding: chunked\r\n"...)
	}
	return append(out, "\r\n"...), p, nil
}

// maskStatusLine masks the reason phrase of a status line, which a client
// may show (fetch's statusText). The whole line is masked, so a reason
// phrase is covered however its separators are written; a value that
// reaches into the version or code, or a stand-in that cannot go into the
// line, is refused.
func maskStatusLine(line string, m *mask.Masker) (string, error) {
	text := strings.TrimRight(line, "\r\n")
	masked := m.String(mask.Text, text)
	if masked == text {
		return line, nil
	}
	before, after := strings.Fields(text), strings.Fields(masked)
	if unsafeHeader(masked, text) || len(after) < 2 || after[0] != before[0] || after[1] != before[1] {
		return "", fmt.Errorf("%w: a real value in the status line", errUnmaskable)
	}
	return masked + line[len(text):], nil
}

// realValueIn reports whether a header or trailer name holds a real value.
// Names are kept as they are, since a stand-in could make one name another
// field, so such a response is refused rather than masked. A server has no
// reason to put a value in a name; when it does, it is reflecting input, or
// the relay is reading bytes as a head that the server sent as a body.
func realValueIn(name string, m *mask.Masker) bool {
	return m.String(mask.Text, name) != name
}

// unsafeHeader reports whether masking put a control character other than
// a tab into a header (a line break, NUL, or a byte of a stand-in written
// in UTF-16), which a field value cannot hold.
func unsafeHeader(masked, original string) bool {
	return masked != original && mask.HasControl(masked)
}

// splitLines splits a head into its lines, each with its line ending; the
// last one is the empty line that ends the head.
func splitLines(head []byte) []string {
	var lines []string
	for rest := string(head); rest != ""; {
		i := strings.IndexByte(rest, '\n')
		lines = append(lines, rest[:i+1])
		rest = rest[i+1:]
	}
	return lines
}

// copyMaskedBody passes a response body on masked, decoded when it had a
// content-coding, and framed as plan says. It stops with an error, which
// ends the connection, when the body cannot be decoded or decodes past
// maxDecoded: the client then gets a truncated response, never unmasked
// bytes.
func copyMaskedBody(br *bufio.Reader, client io.Writer, plan maskPlan, m *mask.Masker, maxDecoded int64) error {
	var src io.Reader
	var chunks *chunkReader
	var limited *io.LimitedReader
	switch {
	case plan.inChunked:
		chunks = &chunkReader{br: br}
		src = chunks
	case plan.closeDelimited:
		src = br
	default:
		limited = &io.LimitedReader{R: br, N: plan.length}
		src = limited
	}
	decoded, err := mask.Decoder(plan.decode, src, maxDecoded)
	if err != nil {
		return fmt.Errorf("decoding a response to mask it: %w", err)
	}
	defer decoded.Close()
	if plan.decode == "" {
		decoded = io.NopCloser(src) // identity bodies are not capped
	}
	sink := client
	if plan.outChunked {
		sink = chunkWriter{w: client}
	}
	w := m.NewWriter(sink, plan.context)
	buf := make([]byte, 32<<10)
	if _, err := io.CopyBuffer(w, decoded, buf); err != nil {
		return fmt.Errorf("masking a response: %w", err)
	}
	// A compressed stream can end before the HTTP body does (a zlib
	// checksum before the zero chunk and its trailers): the response ends
	// with its framing, never with the decoder. Bytes after the end of the
	// compressed stream are not content and are dropped.
	if _, err := io.CopyBuffer(io.Discard, src, buf); err != nil {
		return fmt.Errorf("reading a response to its end: %w", err)
	}
	if limited != nil && limited.N > 0 {
		return io.ErrUnexpectedEOF
	}
	if err := w.Close(); err != nil {
		return err
	}
	if !plan.outChunked {
		return nil
	}
	end := []byte("0\r\n")
	if chunks != nil {
		for _, line := range chunks.trailers {
			// A trailer line a client could split or unfold into other
			// lines than the one masked here ends the response unfinished.
			raw := strings.TrimSuffix(strings.TrimSuffix(line, "\n"), "\r")
			if err := checkFieldLine(raw); err != nil {
				return fmt.Errorf("%w: trailer: %w", errUnmaskable, err)
			}
			name, value, _ := strings.Cut(raw, ":")
			if realValueIn(name, m) {
				return fmt.Errorf("%w: a real value in a trailer name", errUnmaskable)
			}
			masked := m.String(mask.HeaderContext(name), value)
			if unsafeHeader(masked, value) {
				return fmt.Errorf("%w: a stand-in cannot go into a trailer", errUnmaskable)
			}
			end = append(end, name+":"+masked+"\r\n"...)
		}
	}
	_, err = client.Write(append(end, "\r\n"...))
	return err
}

// chunkWriter writes each Write as one chunk.
type chunkWriter struct{ w io.Writer }

func (c chunkWriter) Write(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	b := make([]byte, 0, len(p)+16)
	b = strconv.AppendInt(b, int64(len(p)), 16)
	b = append(b, "\r\n"...)
	b = append(b, p...)
	b = append(b, "\r\n"...)
	if _, err := c.w.Write(b); err != nil {
		return 0, err
	}
	return len(p), nil
}

// chunkReader reads the data of a chunked body and keeps its trailers.
type chunkReader struct {
	br       *bufio.Reader
	left     int64
	started  bool
	done     bool
	trailers []string // raw lines, each with its line ending
}

func (c *chunkReader) Read(p []byte) (int, error) {
	if c.done {
		return 0, io.EOF
	}
	for c.left == 0 {
		if c.started {
			crlf, err := readRawLine(c.br, 2)
			if err != nil || strings.TrimRight(string(crlf), "\r\n") != "" {
				return 0, errors.New("missing CRLF after a chunk in a response")
			}
		}
		c.started = true
		line, err := readRawLine(c.br, maxChunkLine)
		if err != nil {
			return 0, err
		}
		sizeText, _, _ := strings.Cut(strings.TrimRight(string(line), "\r\n"), ";")
		size, err := strconv.ParseInt(strings.TrimSpace(sizeText), 16, 64)
		if err != nil || size < 0 {
			return 0, errors.New("invalid chunk size in a response")
		}
		if size == 0 {
			total := 0
			for {
				trailer, err := readRawLine(c.br, maxHeadBytes-total)
				if err != nil {
					return 0, err
				}
				total += len(trailer)
				if isEmptyLine(trailer) {
					c.done = true
					return 0, io.EOF
				}
				c.trailers = append(c.trailers, string(trailer))
			}
		}
		c.left = size
	}
	if int64(len(p)) > c.left {
		p = p[:c.left]
	}
	n, err := c.br.Read(p)
	c.left -= int64(n)
	if errors.Is(err, io.EOF) {
		err = io.ErrUnexpectedEOF
	}
	return n, err
}
