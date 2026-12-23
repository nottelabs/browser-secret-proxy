package mask

import (
	"fmt"
	"io"
	"math/rand/v2"
	"testing"
)

// Binary content with many NUL bytes: the first byte of every big-endian
// UTF-16 and UTF-32 form.
func BenchmarkWriterBinary(b *testing.B) {
	r := rand.New(rand.NewPCG(1, 2))
	body := make([]byte, 1<<20)
	for i := range body {
		if r.IntN(3) == 0 {
			body[i] = 0
		} else {
			body[i] = byte(r.IntN(256))
		}
	}
	benchmarkWriter(b, body)
}

// An HTML page: text whose letters begin the forms of values.
func BenchmarkWriterText(b *testing.B) {
	r := rand.New(rand.NewPCG(3, 4))
	const letters = "abcdefghijklmnopqrstuvwxyz_<>/= \n"
	body := make([]byte, 1<<20)
	for i := range body {
		body[i] = letters[r.IntN(len(letters))]
	}
	benchmarkWriter(b, body)
}

func benchmarkWriter(b *testing.B, body []byte) {
	for _, n := range []int{1, 64, 1024} {
		pairs := make([]Pair, n)
		for i := range pairs {
			pairs[i] = Pair{Real: fmt.Sprintf("sk_live_%020d", i), StandIn: fmt.Sprintf("tok_%020d", i)}
		}
		m := New(pairs)
		b.Run(fmt.Sprintf("values=%d", n), func(b *testing.B) {
			b.SetBytes(int64(len(body)))
			for b.Loop() {
				w := m.NewWriter(io.Discard, Text)
				_, _ = w.Write(body)
				_ = w.Close()
			}
		})
	}
}
