package h1relay

import (
	"bufio"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"
)

// A request line the server could read with another method or version than
// the relay is answered 502 and nothing of it reaches the server. HEAD
// decides whether a response has a body (RFC 9112 6.3), so "head", which a
// server may take for HEAD or for an unknown method that gets a body, would
// let the two find the next response in different places.
func TestRequestLinesTheServerCouldReadOtherwiseAreRefused(t *testing.T) {
	for name, line := range map[string]string{
		"lower-case head":             "head / HTTP/1.1",
		"mixed-case head":             "Head / HTTP/1.1",
		"head with one lower case":    "HEAd / HTTP/1.1",
		"a method with a VT":          "HEAD\x0b / HTTP/1.1",
		"a method with a FF":          "\x0cHEAD / HTTP/1.1",
		"a method with a NBSP":        "HEAD\u00a0 / HTTP/1.1",
		"a method with a DEL":         "HEAD\x7f / HTTP/1.1",
		"a method that is no token":   "HE(AD) / HTTP/1.1",
		"a non-ASCII method":          "HEAD\u212a / HTTP/1.1",
		"an empty method":             " / HTTP/1.1",
		"two spaces after the method": "HEAD  / HTTP/1.1",
		"two spaces after the target": "HEAD /  HTTP/1.1",
		"a space after the version":   "HEAD / HTTP/1.1 ",
		"a tab in the target":         "HEAD /\t HTTP/1.1",
		"a lower-case version":        "HEAD / http/1.1",
		"HTTP/0.9":                    "GET / HTTP/0.9",
		"HTTP/2.0":                    "PRI * HTTP/2.0",
		"a version with two digits":   "HEAD / HTTP/1.10",
	} {
		t.Run(name, func(t *testing.T) {
			assertRefused(t, maskedOptions(t, false), line+"\r\nHost: allowed.test\r\n\r\n")
		})
	}
}

// Methods are case-sensitive (RFC 9110 9.1) and fetch sends a method it does
// not know as written, so "patch" and other methods that are not HEAD or
// CONNECT in another case are relayed as they are.
func TestOtherMethodsAreRelayedAsWritten(t *testing.T) {
	for _, method := range []string{"GET", "POST", "PATCH", "patch", "Delete", "PROPFIND", "M-SEARCH", "HEADER", "HEADS"} {
		t.Run(method, func(t *testing.T) {
			client, clientReader, server, serverReader, _ := pipesWith(t, maskedOptions(t, false))
			send(t, client, method+" /?q="+tokenSIn+" HTTP/1.1\r\nHost: allowed.test\r\n\r\n")
			if head := readHead(t, serverReader); !strings.HasPrefix(head, method+" /?q="+realToken+" HTTP/1.1\r\n") {
				t.Fatalf("server got %q", head)
			}
			send(t, server, "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok")
			resp, err := http.ReadResponse(clientReader, &http.Request{Method: method})
			if err != nil {
				t.Fatal(err)
			}
			body, _ := io.ReadAll(resp.Body)
			_ = resp.Body.Close()
			if resp.StatusCode != 200 || string(body) != "ok" {
				t.Fatalf("got %d %q", resp.StatusCode, body)
			}
		})
	}
}

// echoRoundTrip sends request and, if it reaches the server, answers with
// what the server got after the request line (or the decoded query), as an
// echo or debug endpoint, or an error quoting its input, does. It returns
// what the client got.
func echoRoundTrip(t *testing.T, request string, echoQuery bool) string {
	t.Helper()
	client, clientReader, server, serverReader, _ := pipesWith(t, maskedOptions(t, false))
	go func() { _, _ = io.WriteString(client, request) }()
	go func() {
		sr := bufio.NewReader(serverReader)
		head, err := http.ReadRequest(sr)
		if err != nil {
			_ = server.Close()
			return
		}
		body, _ := io.ReadAll(head.Body)
		echo := string(body)
		if echoQuery {
			echo = head.URL.Query().Get("q")
		}
		_, _ = fmt.Fprintf(server, "HTTP/1.1 405 Method Not Allowed\r\nContent-Length: %d\r\n\r\n%s", len(echo), echo)
		time.Sleep(100 * time.Millisecond)
		_ = server.Close()
	}()
	got, _ := io.ReadAll(clientReader)
	return string(got)
}

// A real value that a destination echoes never reaches the client, however
// the client spells HEAD: the relay and the server agree on where every
// response ends, so an echoed body is never read as a response head.
func TestEchoedValueCannotBecomeAHeaderName(t *testing.T) {
	fake := "HTTP/1.1 200 OK\r\n" + tokenSIn + ": 1\r\nContent-Length: 0\r\n\r\n"
	for _, method := range []string{"head", "Head", "HEAD"} {
		t.Run(method+" body", func(t *testing.T) {
			request := fmt.Sprintf("%s /echo HTTP/1.1\r\nHost: allowed.test\r\nContent-Type: text/plain\r\nContent-Length: %d\r\n\r\n%s", method, len(fake), fake)
			if got := echoRoundTrip(t, request, false); strings.Contains(got, realToken) {
				t.Fatalf("client got the real value: %q", got)
			}
		})
		t.Run(method+" query", func(t *testing.T) {
			request := method + " /echo?q=" + url.QueryEscape(fake) + " HTTP/1.1\r\nHost: allowed.test\r\n\r\n"
			if got := echoRoundTrip(t, request, true); strings.Contains(got, realToken) {
				t.Fatalf("client got the real value: %q", got)
			}
		})
	}
}

// A real value in a header or trailer name is refused, not passed on: the
// masker rewrites values, and a server that sends a body to HEAD, or any
// other bytes the relay reads as a head, controls the names too.
func TestRealValueInAHeaderNameIsRefused(t *testing.T) {
	for name, tc := range map[string]struct{ request, response, real string }{
		"header name": {
			"GET / HTTP/1.1\r\nHost: allowed.test\r\n\r\n",
			"HTTP/1.1 200 OK\r\n" + realToken + ": 1\r\nContent-Length: 2\r\n\r\nok", realToken,
		},
		"header name, same length": {
			"GET / HTTP/1.1\r\nHost: allowed.test\r\n\r\n",
			"HTTP/1.1 200 OK\r\nX-" + realCard + ": 1\r\nContent-Length: 2\r\n\r\nok", realCard,
		},
		"interim response": {
			"GET / HTTP/1.1\r\nHost: allowed.test\r\n\r\n",
			"HTTP/1.1 103 Early Hints\r\n" + realToken + ": 1\r\n\r\nHTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok", realToken,
		},
		"bodiless response": {
			"HEAD / HTTP/1.1\r\nHost: allowed.test\r\n\r\n",
			"HTTP/1.1 200 OK\r\n" + realToken + ": 1\r\nContent-Length: 2\r\n\r\n", realToken,
		},
		"a body sent to HEAD": {
			"HEAD / HTTP/1.1\r\nHost: allowed.test\r\n\r\n",
			"HTTP/1.1 200 OK\r\nContent-Length: 49\r\n\r\nHTTP/1.1 200 OK\r\n" + realToken + ": 1\r\n\r\n", realToken,
		},
		"trailer name": {
			"GET / HTTP/1.1\r\nHost: allowed.test\r\n\r\n",
			"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n2\r\nok\r\n0\r\nX-" + realToken + ": 1\r\n\r\n", realToken,
		},
	} {
		t.Run(name, func(t *testing.T) {
			got := rawRoundTrip(t, maskedOptions(t, false), tc.request, tc.response)
			if strings.Contains(got, tc.real) {
				t.Fatalf("client got the real value: %q", got)
			}
		})
	}
}
