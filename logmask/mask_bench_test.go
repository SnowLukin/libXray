package logmask

import (
	"strings"
	"testing"
)

// Typical Xray lines at info level; the mask runs on every one of them.
var benchmarkLines = []string{
	"[Info] [2817461] app/dispatcher: sniffed domain: www.youtube.com",
	"[Info] [2817461] proxy/socks: TCP Connect request to tcp:rr3---sn-4g5e6nzz.googlevideo.com:443",
	"[Info] app/dns: UDP:8.8.8.8:53 got answer: www.youtube.com. TypeA -> [142.250.74.110] 12ms",
	"[Warning] [55] app/dispatcher: failed to dial dest tcp:203.0.113.5:443 > dial tcp 203.0.113.5:443: i/o timeout",
}

func BenchmarkApplyXrayLine(b *testing.B) {
	mask := New([]byte{1, 2, 3})
	b.ReportAllocs()
	for i := 0; b.Loop(); i++ {
		mask.Apply(benchmarkLines[i%len(benchmarkLines)])
	}
}

func BenchmarkApplyLongLine(b *testing.B) {
	mask := New([]byte{1, 2, 3})
	line := strings.Repeat("x", 64*1024)
	b.ReportAllocs()
	for b.Loop() {
		mask.Apply(line)
	}
}
