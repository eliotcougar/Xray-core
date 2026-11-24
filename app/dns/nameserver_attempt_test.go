package dns

import (
	"context"
	"testing"
	"time"

	"github.com/xtls/xray-core/common/net"
	fdns "github.com/xtls/xray-core/features/dns"
	"golang.org/x/net/dns/dnsmessage"
)

type attemptNameserver struct {
	cache    *CacheController
	attempts chan context.Context
}

func (s *attemptNameserver) getCacheController() *CacheController { return s.cache }

func (s *attemptNameserver) sendQuery(ctx context.Context, _ chan<- error, _ string, _ fdns.IPOption) {
	s.attempts <- ctx
}

func TestCanceledDNSAttemptCannotAnswerReplacement(t *testing.T) {
	ctx, stop := context.WithTimeout(t.Context(), 3*time.Second)
	defer stop()
	old, cancel := context.WithCancel(ctx)
	defer cancel()
	s := &attemptNameserver{NewCacheController("attempt", false, true, 0), make(chan context.Context, 2)}
	results := make(chan result, 2)
	const name = "attempt.example."
	query := func(ctx context.Context) {
		ips, ttl, err := queryIP(ctx, s, name, fdns.IPOption{IPv4Enable: true})
		results <- result{ips, ttl, err}
	}
	start := func(ctx context.Context) context.Context {
		t.Helper()
		go query(ctx)
		select {
		case attempt := <-s.attempts:
			return attempt
		case <-ctx.Done():
			t.Fatal("DNS query did not start")
			return nil
		}
	}
	first := start(old)
	cancel()
	if ret := <-results; ret.error == nil {
		t.Fatalf("canceled lookup returned %v", ret)
	}
	replacement := start(ctx)
	req := &dnsRequest{domain: name, reqType: dnsmessage.TypeA, start: time.Now()}
	answer := func(attempt context.Context, ip string) {
		s.cache.updateRecord(attempt, req, &IPRecord{
			IP: []net.IP{net.ParseIP(ip)}, Expire: time.Now().Add(time.Minute),
		})
	}
	answer(first, "192.0.2.1")
	if s.cache.findRecords(name) != nil {
		t.Fatal("canceled attempt populated the shared DNS cache")
	}
	answer(replacement, "192.0.2.2")
	if ret := <-results; ret.error != nil || len(ret.ips) != 1 || ret.ips[0].String() != "192.0.2.2" {
		t.Fatalf("replacement unexpectedly returned %v", ret)
	}
}
