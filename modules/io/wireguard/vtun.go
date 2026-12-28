package wireguard

import (
	"os"
	"sync"
	"sync/atomic"
	"time"

	"golang.zx2c4.com/wireguard/conn"
	"golang.zx2c4.com/wireguard/tun"
)

type outboundMsg struct {
	data    []byte
	poolBuf *[]byte
}

type inboundBatch struct {
	packets [][]byte
	ts      time.Time
}

type virtualTUN struct {
	name           string
	mtu            int
	inCap          int64
	outbound       chan outboundMsg
	outPool        sync.Pool
	inbound        chan inboundBatch
	inboundQueued  atomic.Int64
	events         chan tun.Event
	closed         chan struct{}
	droppedReplies atomic.Uint64
	once           sync.Once
}

var _ tun.Device = (*virtualTUN)(nil)

func newVirtualTUN(name string, mtu, outBuf, inBuf int) *virtualTUN {
	v := &virtualTUN{
		name:     name,
		mtu:      mtu,
		inCap:    int64(inBuf),
		outbound: make(chan outboundMsg, outBuf),
		inbound:  make(chan inboundBatch, inBuf),
		events:   make(chan tun.Event, 1),
		closed:   make(chan struct{}),
	}
	v.outPool.New = func() any {
		b := make([]byte, mtu)
		return &b
	}
	v.events <- tun.EventUp
	return v
}

func (v *virtualTUN) getOutBuf(n int) *[]byte {
	bp := v.outPool.Get().(*[]byte)
	if cap(*bp) < n {
		b := make([]byte, n)
		return &b
	}
	return bp
}

func (v *virtualTUN) putOutBuf(bp *[]byte) {
	if bp != nil && cap(*bp) == v.mtu {
		v.outPool.Put(bp)
	}
}

func (v *virtualTUN) File() *os.File { return nil }

func (v *virtualTUN) Read(bufs [][]byte, sizes []int, offset int) (int, error) {
	if len(bufs) == 0 || offset >= len(bufs[0]) {
		return 0, nil
	}
	select {
	case <-v.closed:
		return 0, os.ErrClosed
	case msg := <-v.outbound:
		sizes[0] = copy(bufs[0][offset:], msg.data)
		v.putOutBuf(msg.poolBuf)
	}
	count := 1
	for count < len(bufs) {
		if offset >= len(bufs[count]) {
			break
		}
		select {
		case msg := <-v.outbound:
			sizes[count] = copy(bufs[count][offset:], msg.data)
			v.putOutBuf(msg.poolBuf)
			count++
		default:
			return count, nil
		}
	}
	return count, nil
}

func (v *virtualTUN) reserveInbound(want int) int {
	for {
		cur := v.inboundQueued.Load()
		avail := v.inCap - cur
		if avail <= 0 {
			return 0
		}
		take := min(int64(want), avail)
		if v.inboundQueued.CompareAndSwap(cur, cur+take) {
			return int(take)
		}
	}
}

func (v *virtualTUN) Write(bufs [][]byte, offset int) (int, error) {
	select {
	case <-v.closed:
		return 0, os.ErrClosed
	default:
	}

	validCount := 0
	for _, data := range bufs {
		if offset < len(data) {
			validCount++
		}
	}
	if validCount == 0 {
		return len(bufs), nil
	}

	take := v.reserveInbound(validCount)
	if dropped := validCount - take; dropped > 0 {
		v.droppedReplies.Add(uint64(dropped))
	}
	if take == 0 {
		return len(bufs), nil
	}

	totalBytes := 0
	seen := 0
	for _, data := range bufs {
		if offset >= len(data) {
			continue
		}
		totalBytes += len(data) - offset
		seen++
		if seen == take {
			break
		}
	}

	slab := make([]byte, totalBytes)
	pkts := make([][]byte, 0, take)
	pos := 0
	for _, data := range bufs {
		if offset >= len(data) {
			continue
		}
		src := data[offset:]
		n := copy(slab[pos:], src)
		pkts = append(pkts, slab[pos:pos+n:pos+n])
		pos += n
		if len(pkts) == take {
			break
		}
	}

	batch := inboundBatch{
		packets: pkts,
		ts:      time.Now(),
	}
	select {
	case <-v.closed:
		v.inboundQueued.Add(-int64(take))
		return 0, os.ErrClosed
	case v.inbound <- batch:
		return len(bufs), nil
	}
}

func (v *virtualTUN) MTU() (int, error)        { return v.mtu, nil }
func (v *virtualTUN) Name() (string, error)    { return v.name, nil }
func (v *virtualTUN) Events() <-chan tun.Event { return v.events }
func (v *virtualTUN) BatchSize() int           { return conn.IdealBatchSize }

func (v *virtualTUN) Close() error {
	v.once.Do(func() {
		close(v.closed)
		close(v.events)
	})
	return nil
}
