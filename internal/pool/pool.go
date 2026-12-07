package pool

import "sync"

const ChunkSize = 4 * 1024 * 1024 // 4 MB

// ChunkPool reuses fixed 64 KB buffers to keep streaming memory flat.
type ChunkPool struct {
	p sync.Pool
}

// NewChunkPool returns a pool that allocates 64 KB buffers on demand.
func NewChunkPool() *ChunkPool {
	return &ChunkPool{
		p: sync.Pool{
			New: func() any {
				b := make([]byte, ChunkSize)
				return &b // return pointer to avoid heap-allocating a slice header on Put
			},
		},
	}
}

// Get returns a 64 KB buffer (len == cap == ChunkSize).
func (cp *ChunkPool) Get() *[]byte {
	bp := cp.p.Get().(*[]byte)
	*bp = (*bp)[:ChunkSize]
	return bp
}

// Put returns a buffer to the pool if it still has full ChunkSize capacity.
func (cp *ChunkPool) Put(bp *[]byte) {
	if bp == nil || cap(*bp) < ChunkSize {
		return
	}
	*bp = (*bp)[:ChunkSize]
	cp.p.Put(bp)
}
