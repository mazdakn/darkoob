package wireguard

import (
	"bytes"
	"os"
	"sync"
	"sync/atomic"

	"golang.zx2c4.com/wireguard/conn"
	"golang.zx2c4.com/wireguard/tun"
)

type virtualTUN struct {
	name           string
	mtu            int
	outbound       chan []byte
	inbound        chan []byte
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
		outbound: make(chan []byte, outBuf),
		inbound:  make(chan []byte, inBuf),
		events:   make(chan tun.Event, 1),
		closed:   make(chan struct{}),
	}
	v.events <- tun.EventUp
	return v
}

func (v *virtualTUN) File() *os.File { return nil }

func (v *virtualTUN) Read(bufs [][]byte, sizes []int, offset int) (int, error) {
	if len(bufs) == 0 || offset >= len(bufs[0]) {
		return 0, nil
	}
	select {
	case <-v.closed:
		return 0, os.ErrClosed
	case pkt := <-v.outbound:
		sizes[0] = copy(bufs[0][offset:], pkt)
	}
	count := 1
	for count < len(bufs) {
		if offset >= len(bufs[count]) {
			break
		}
		select {
		case pkt := <-v.outbound:
			sizes[count] = copy(bufs[count][offset:], pkt)
			count++
		default:
			return count, nil
		}
	}
	return count, nil
}

func (v *virtualTUN) Write(bufs [][]byte, offset int) (int, error) {
	select {
	case <-v.closed:
		return 0, os.ErrClosed
	default:
	}
	for i, data := range bufs {
		if offset >= len(data) {
			continue
		}
		if len(v.inbound) == cap(v.inbound) {
			select {
			case <-v.closed:
				return i, os.ErrClosed
			default:
				v.droppedReplies.Add(1)
				continue
			}
		}
		msg := bytes.Clone(data[offset:])
		select {
		case <-v.closed:
			return i, os.ErrClosed
		case v.inbound <- msg:
		default:
			// Drop newest decrypted packet if the reply consumer is absent or full
			// so wireguard-go receive goroutines never stall.
			v.droppedReplies.Add(1)
		}
	}
	return len(bufs), nil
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
