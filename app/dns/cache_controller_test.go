package dns

import (
	"testing"
	"time"
)

func TestCacheCleanupPreservesReaderSnapshot(t *testing.T) {
	cache := NewCacheController("test", false, false, 0)
	now := time.Now()
	v4 := &IPRecord{Expire: now.Add(-time.Minute)}
	v6 := &IPRecord{Expire: now.Add(time.Minute)}
	const domain = "expiry.example."
	cache.ips[domain] = &record{A: v4, AAAA: v6}
	previous := cache.findRecords(domain)
	if err := cache.CacheCleanup(); err != nil {
		t.Fatal(err)
	}
	if previous.A != v4 || previous.AAAA != v6 {
		t.Fatal("cleanup modified a published record")
	}
	if current := cache.findRecords(domain); current == nil || current.A != nil || current.AAAA != v6 {
		t.Fatalf("cleanup lost the active address family: %+v", current)
	}
}
