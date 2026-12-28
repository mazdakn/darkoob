package pcap

import (
	"bytes"
	"context"
	"encoding/binary"
	"net/netip"
	"testing"
	"time"

	"github.com/mazdakn/darkoob/internal/netutil"
	"github.com/mazdakn/darkoob/net/packet"
)

func seedPcapStream(order binary.ByteOrder, magic, linkType uint32, frame []byte) []byte {
	var buf bytes.Buffer
	var gh [globalHeaderSize]byte
	order.PutUint32(gh[0:4], magic)
	order.PutUint16(gh[4:6], pcapVersionMajor)
	order.PutUint16(gh[6:8], pcapVersionMinor)
	order.PutUint32(gh[16:20], 65535)
	order.PutUint32(gh[20:24], linkType)
	buf.Write(gh[:])

	var ph [packetHeaderSize]byte
	order.PutUint32(ph[0:4], 1700000000)
	order.PutUint32(ph[4:8], 500)
	order.PutUint32(ph[8:12], uint32(len(frame)))
	order.PutUint32(ph[12:16], uint32(len(frame)))
	buf.Write(ph[:])
	buf.Write(frame)
	return buf.Bytes()
}

func FuzzReader(f *testing.F) {
	rawIP, err := netutil.SynthesizeRawUDP(
		netip.MustParseAddrPort("10.0.0.1:1000"),
		netip.MustParseAddrPort("10.0.0.2:2000"),
		[]byte("fuzz"),
	)
	if err == nil {
		// Raw IP (little-endian microsec).
		f.Add(seedPcapStream(binary.LittleEndian, pcapMagicMicrosec, LinkTypeRaw, rawIP))

		// Ethernet + 802.1Q VLAN (big-endian nanosec).
		ethFrame := make([]byte, 14+4+len(rawIP))
		binary.BigEndian.PutUint16(ethFrame[12:14], ethTypeVLAN)
		binary.BigEndian.PutUint16(ethFrame[16:18], ethTypeIPv4)
		copy(ethFrame[18:], rawIP)
		f.Add(seedPcapStream(binary.BigEndian, pcapMagicNanosec, LinkTypeEthernet, ethFrame))

		// Linux SLL.
		sllFrame := make([]byte, linuxSLLHeaderLen+len(rawIP))
		binary.BigEndian.PutUint16(sllFrame[14:16], ethTypeIPv4)
		copy(sllFrame[linuxSLLHeaderLen:], rawIP)
		f.Add(seedPcapStream(binary.LittleEndian, pcapMagicMicrosec, LinkTypeLinuxSLL, sllFrame))

		// BSD Null loopback.
		nullFrame := make([]byte, 4+len(rawIP))
		binary.LittleEndian.PutUint32(nullFrame[0:4], 2)
		copy(nullFrame[4:], rawIP)
		f.Add(seedPcapStream(binary.LittleEndian, pcapMagicMicrosec, LinkTypeNull, nullFrame))
	}

	f.Add([]byte{})
	f.Add(make([]byte, globalHeaderSize))

	f.Fuzz(func(t *testing.T, data []byte) {
		r, err := NewReader(ReaderConfig{
			Name:       "fuzz",
			Reader:     bytes.NewReader(data),
			MaxPackets: 64,
		})
		if err != nil {
			return
		}
		defer func() { _ = r.Close() }()

		ctx, cancel := context.WithTimeout(context.Background(), time.Second)
		defer cancel()
		_ = r.Run(ctx, func(_ context.Context, pkt *packet.Packet) error {
			if pkt == nil {
				t.Fatal("Reader emitted nil packet")
			}
			return nil
		})
	})
}
