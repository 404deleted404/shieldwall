package limiter

import "testing"

func TestBucket(t *testing.T) {
	b := NewBuckets(1000)
	ok := 0
	for i := 0; i < 50; i++ {
		if a, _ := b.Allow("k", 1, 10); a {
			ok++
		}
	}
	if ok != 10 {
		t.Fatalf("burst 10 should allow 10, got %d", ok)
	}
	_, v := b.Allow("k", 1, 10)
	if v != 41 {
		t.Fatalf("violations = %d", v)
	}
	if a, _ := b.Allow("other", 1, 10); !a {
		t.Fatal("keys must be independent")
	}
}

func TestBans(t *testing.T) {
	b := NewBans()
	b.Add("", "1.1.1.1", "x", 60e9)
	if _, ok := b.Banned("any", "1.1.1.1"); !ok {
		t.Fatal("global ban should apply to all sites")
	}
	b.Add("s1", "2.2.2.2", "x", 60e9)
	if _, ok := b.Banned("s2", "2.2.2.2"); ok {
		t.Fatal("site ban leaked")
	}
}
