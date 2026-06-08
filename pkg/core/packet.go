package core

import (
	"fmt"
	"net"

	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
)

// NewPacket creates a new Packet from gopacket data
func NewPacket(data []byte, ci gopacket.CaptureInfo, frame int, pcapFile string) (*Packet, error) {
	packet := &Packet{
		Timestamp:   ci.Timestamp,
		Length:      ci.Length,
		CaptureInfo: ci,
		Data:        data,
		Frame:       frame,
		PCAPFile:    pcapFile,
	}

	// Parse the packet
	if err := packet.parse(); err != nil {
		return nil, fmt.Errorf("failed to parse packet: %w", err)
	}

	return packet, nil
}

// parse extracts layer information from the packet data
func (p *Packet) parse() error {
	packetData := gopacket.NewPacket(p.Data, layers.LayerTypeEthernet, gopacket.Default)
	
	// Store all layers
	p.Layers = packetData.Layers()
	
	// Extract specific layers
	if ethLayer := packetData.Layer(layers.LayerTypeEthernet); ethLayer != nil {
		p.Ethernet = ethLayer.(*layers.Ethernet)
		p.LinkLayer = ethLayer.(gopacket.LinkLayer)
	}
	
	if ipv4Layer := packetData.Layer(layers.LayerTypeIPv4); ipv4Layer != nil {
		p.IPv4 = ipv4Layer.(*layers.IPv4)
		p.NetworkLayer = ipv4Layer.(gopacket.NetworkLayer)
	}
	
	if ipv6Layer := packetData.Layer(layers.LayerTypeIPv6); ipv6Layer != nil {
		p.IPv6 = ipv6Layer.(*layers.IPv6)
		p.NetworkLayer = ipv6Layer.(gopacket.NetworkLayer)
	}
	
	if tcpLayer := packetData.Layer(layers.LayerTypeTCP); tcpLayer != nil {
		p.TCP = tcpLayer.(*layers.TCP)
	}
	
	if udpLayer := packetData.Layer(layers.LayerTypeUDP); udpLayer != nil {
		p.UDP = udpLayer.(*layers.UDP)
	}
	
	return nil
}

// SrcIP returns the source IP address
func (p *Packet) SrcIP() net.IP {
	if p.IPv4 != nil {
		return p.IPv4.SrcIP
	}
	if p.IPv6 != nil {
		return p.IPv6.SrcIP
	}
	return nil
}

// DstIP returns the destination IP address
func (p *Packet) DstIP() net.IP {
	if p.IPv4 != nil {
		return p.IPv4.DstIP
	}
	if p.IPv6 != nil {
		return p.IPv6.DstIP
	}
	return nil
}

// SrcPort returns the source port
func (p *Packet) SrcPort() uint16 {
	if p.TCP != nil {
		return uint16(p.TCP.SrcPort)
	}
	if p.UDP != nil {
		return uint16(p.UDP.SrcPort)
	}
	return 0
}

// DstPort returns the destination port
func (p *Packet) DstPort() uint16 {
	if p.TCP != nil {
		return uint16(p.TCP.DstPort)
	}
	if p.UDP != nil {
		return uint16(p.UDP.DstPort)
	}
	return 0
}

// Protocol returns the protocol name
func (p *Packet) Protocol() string {
	if p.TCP != nil {
		return "TCP"
	}
	if p.UDP != nil {
		return "UDP"
	}
	if p.IPv4 != nil {
		return p.IPv4.Protocol.String()
	}
	if p.IPv6 != nil {
		return p.IPv6.NextHeader.String()
	}
	return "Unknown"
}

// PayloadData returns the payload data
func (p *Packet) PayloadData() []byte {
	if p.TCP != nil {
		return p.TCP.Payload
	}
	if p.UDP != nil {
		return p.UDP.Payload
	}
	return nil
}

// SeqNumber returns the TCP sequence number
func (p *Packet) SeqNumber() uint32 {
	if p.TCP != nil {
		return p.TCP.Seq
	}
	return 0
}

// AckNumber returns the TCP acknowledgment number
func (p *Packet) AckNumber() uint32 {
	if p.TCP != nil {
		return p.TCP.Ack
	}
	return 0
}

// TCPFlags returns the TCP flags as a byte
func (p *Packet) TCPFlags() byte {
	if p.TCP != nil {
		var flags byte
		if p.TCP.FIN { flags |= 0x01 }
		if p.TCP.SYN { flags |= 0x02 }
		if p.TCP.RST { flags |= 0x04 }
		if p.TCP.PSH { flags |= 0x08 }
		if p.TCP.ACK { flags |= 0x10 }
		if p.TCP.URG { flags |= 0x20 }
		return flags
	}
	return 0
}

// IsTCP returns true if this is a TCP packet
func (p *Packet) IsTCP() bool {
	return p.TCP != nil
}

// IsUDP returns true if this is a UDP packet
func (p *Packet) IsUDP() bool {
	return p.UDP != nil
}

// IsIPv4 returns true if this is an IPv4 packet
func (p *Packet) IsIPv4() bool {
	return p.IPv4 != nil
}

// IsIPv6 returns true if this is an IPv6 packet
func (p *Packet) IsIPv6() bool {
	return p.IPv6 != nil
}

// ConnectionTuple returns a string representing the connection 4-tuple
func (p *Packet) ConnectionTuple() string {
	srcIP := p.SrcIP()
	dstIP := p.DstIP()
	srcPort := p.SrcPort()
	dstPort := p.DstPort()
	protocol := p.Protocol()
	
	return fmt.Sprintf("%s:%d-%s:%d-%s", srcIP, srcPort, dstIP, dstPort, protocol)
}

// Info returns a map of packet information for output
func (p *Packet) Info() map[string]interface{} {
	info := map[string]interface{}{
		"timestamp": p.Timestamp,
		"frame":     p.Frame,
		"length":    p.Length,
		"protocol":  p.Protocol(),
	}
	
	if srcIP := p.SrcIP(); srcIP != nil {
		info["src_ip"] = srcIP.String()
	}
	if dstIP := p.DstIP(); dstIP != nil {
		info["dst_ip"] = dstIP.String()
	}
	if srcPort := p.SrcPort(); srcPort != 0 {
		info["src_port"] = srcPort
	}
	if dstPort := p.DstPort(); dstPort != 0 {
		info["dst_port"] = dstPort
	}
	
	if p.TCP != nil {
		info["tcp_seq"] = p.TCP.Seq
		info["tcp_ack"] = p.TCP.Ack
		info["tcp_flags"] = p.TCPFlags()
	}
	
	return info
}

// String returns a string representation of the packet
func (p *Packet) String() string {
	return fmt.Sprintf("Packet[%s %s:%d -> %s:%d len=%d]",
		p.Protocol(),
		p.SrcIP(),
		p.SrcPort(),
		p.DstIP(),
		p.DstPort(),
		p.Length)
}