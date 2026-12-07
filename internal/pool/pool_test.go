package pool

import "testing"

func TestChunkPoolGetPut(t *testing.T) {
	cp := NewChunkPool()
	bp := cp.Get()
	if len(*bp) != ChunkSize || cap(*bp) != ChunkSize {
		t.Fatalf("expected %d/%d, got %d/%d", ChunkSize, ChunkSize, len(*bp), cap(*bp))
	}
	// Simulate partial final chunk slice before returning to pool.
	*bp = (*bp)[:128]
	cp.Put(bp)

	bp2 := cp.Get()
	if len(*bp2) != ChunkSize {
		t.Fatalf("expected reset length %d, got %d", ChunkSize, len(*bp2))
	}
	cp.Put(bp2)
}

func BenchmarkMake64KB(b *testing.B) {
	for b.Loop() {
		buf := make([]byte, ChunkSize)
		buf[0] = 1
	}
}

func BenchmarkPool64KB(b *testing.B) {
	cp := NewChunkPool()
	for b.Loop() {
		bp := cp.Get()
		(*bp)[0] = 1
		cp.Put(bp)
	}
}
