package lab

import (
	"bytes"
	"context"
	"fmt"
	"io"

	"github.com/gopacket/gopacket"
	"github.com/gopacket/gopacket/layers"
	"github.com/gopacket/gopacket/pcapgo"
)

// ReadPCAPFile copies a .pcap file at containerPath from the Node and decodes
// its records into typed gopacket.Packet values.
func (n *Node) ReadPCAPFile(ctx context.Context, containerPath string) ([]gopacket.Packet, error) {
	rc, err := n.Container.CopyFileFromContainer(ctx, containerPath)
	if err != nil {
		return nil, fmt.Errorf("copy pcap %s from %s: %w", containerPath, n.Name, err)
	}
	raw, readErr := io.ReadAll(rc)
	_ = rc.Close()
	if readErr != nil {
		return nil, fmt.Errorf("read pcap stream %s from %s: %w", containerPath, n.Name, readErr)
	}

	reader, err := pcapgo.NewReader(bytes.NewReader(raw))
	if err != nil {
		return nil, fmt.Errorf("open pcapgo reader for %s on %s: %w", containerPath, n.Name, err)
	}

	linkType := reader.LinkType()
	var packets []gopacket.Packet
	for {
		data, ci, err := reader.ReadPacketData()
		if err == io.EOF {
			break
		}
		if err != nil {
			return nil, fmt.Errorf("read packet from %s on %s: %w", containerPath, n.Name, err)
		}

		// For LinkTypeRaw, determine IPv4 vs IPv6 from the first nibble.
		decoder := gopacket.Decoder(linkType)
		if linkType == layers.LinkTypeRaw && len(data) > 0 {
			switch data[0] >> 4 {
			case 4:
				decoder = layers.LayerTypeIPv4
			case 6:
				decoder = layers.LayerTypeIPv6
			}
		}

		pkt := gopacket.NewPacket(data, decoder, gopacket.Default)
		pkt.Metadata().CaptureInfo = ci
		packets = append(packets, pkt)
	}

	return packets, nil
}
