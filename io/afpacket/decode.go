package afpacket

import (
	"time"

	"github.com/mazdakn/darkoob/internal/netutil"
	"github.com/mazdakn/darkoob/net/packet"
)

func decodeRawIP(raw []byte, origLen uint32, iface string, ts time.Time) (*packet.Packet, bool) {
	return netutil.DecodeRawIP(raw, origLen, iface, ts)
}
