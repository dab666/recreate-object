package core

import (
	"testing"
	"time"

	"github.com/google/gopacket"
)

func TestPacketCreation(t *testing.T) {
	data := []byte{0x45, 0x00, 0x00, 0x3c} // Sample IP header start
	ci := gopacket.CaptureInfo{
		Timestamp:     time.Now(),
		CaptureLength: len(data),
		Length:        len(data),
	}
	packet, err := NewPacket(data, ci, 1, "test.pcap")
	
	if err != nil {
		t.Fatalf("Expected packet to be created, got error: %v", err)
	}
	
	if packet == nil {
		t.Fatal("Expected packet to be created, got nil")
	}
	
	if packet.Length != len(data) {
		t.Errorf("Expected packet length %d, got %d", len(data), packet.Length)
	}
	
	if packet.Data == nil {
		t.Error("Expected packet data to be set")
	}
}

func TestConnectionCreation(t *testing.T) {
	// Create a test packet with valid Ethernet/IP/TCP layers
	// This is a minimal TCP SYN packet
	data := []byte{
		// Ethernet header (14 bytes)
		0x00, 0x11, 0x22, 0x33, 0x44, 0x55, // Dst MAC
		0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb, // Src MAC
		0x08, 0x00, // EtherType (IPv4)
		
		// IPv4 header (20 bytes)
		0x45, 0x00, 0x00, 0x28, // Version, IHL, ToS, Total Length
		0x00, 0x01, 0x40, 0x00, // ID, Flags, Fragment Offset
		0x40, 0x06, 0x00, 0x00, // TTL, Protocol (TCP), Checksum
		0xc0, 0xa8, 0x01, 0x01, // Source IP (192.168.1.1)
		0xc0, 0xa8, 0x01, 0x02, // Dest IP (192.168.1.2)
		
		// TCP header (20 bytes)
		0x04, 0xd2, 0x00, 0x50, // Source Port (1234), Dest Port (80)
		0x00, 0x00, 0x00, 0x01, // Sequence Number
		0x00, 0x00, 0x00, 0x00, // Acknowledgment Number
		0x50, 0x02, 0x20, 0x00, // Header Length, Flags (SYN), Window Size
		0x00, 0x00, 0x00, 0x00, // Checksum, Urgent Pointer
	}
	
	captureInfo := gopacket.CaptureInfo{
		Timestamp:     time.Now(),
		CaptureLength: len(data),
		Length:        len(data),
	}
	
	packet, err := NewPacket(data, captureInfo, 1, "test.pcap")
	if err != nil {
		t.Fatalf("Failed to create packet: %v", err)
	}
	
	conn := NewConnection(packet)
	
	if conn == nil {
		t.Fatal("Expected connection to be created, got nil")
	}
	
	if conn.ClientAddr == nil {
		t.Error("Expected ClientAddr to be set")
	}
	
	if conn.ServerAddr == nil {
		t.Error("Expected ServerAddr to be set")
	}
	
	if conn.Protocol == "" {
		t.Error("Expected Protocol to be set")
	}
	
	if conn.ID == "" {
		t.Error("Expected connection ID to be generated")
	}
}

func TestBlobCreation(t *testing.T) {
	// Create a test packet and connection first
	data := []byte{0x00, 0x01, 0x02, 0x03}
	captureInfo := gopacket.CaptureInfo{
		Timestamp:     time.Now(),
		CaptureLength: len(data),
		Length:        len(data),
	}
	
	packet, err := NewPacket(data, captureInfo, 1, "test.pcap")
	if err != nil {
		t.Fatalf("Failed to create packet: %v", err)
	}
	
	conn := NewConnection(packet)
	blob := NewBlob(conn, packet)
	
	if blob == nil {
		t.Fatal("Expected blob to be created, got nil")
	}
	
	if blob.Direction != ClientToServer && blob.Direction != ServerToClient {
		t.Errorf("Expected valid direction, got %v", blob.Direction)
	}
	
	if len(blob.Packets) == 0 {
		t.Error("Expected at least one packet in blob")
	}
	
	if blob.Connection != conn {
		t.Error("Expected blob to reference the connection")
	}
}

func TestConnectionID(t *testing.T) {
	// Create first test packet (192.168.1.1:1234 -> 192.168.1.2:80)
	data1 := []byte{
		// Ethernet header
		0x00, 0x11, 0x22, 0x33, 0x44, 0x55,
		0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb,
		0x08, 0x00,
		// IPv4 header
		0x45, 0x00, 0x00, 0x28,
		0x00, 0x01, 0x40, 0x00,
		0x40, 0x06, 0x00, 0x00,
		0xc0, 0xa8, 0x01, 0x01, // Source IP (192.168.1.1)
		0xc0, 0xa8, 0x01, 0x02, // Dest IP (192.168.1.2)
		// TCP header
		0x04, 0xd2, 0x00, 0x50, // Source Port (1234), Dest Port (80)
		0x00, 0x00, 0x00, 0x01,
		0x00, 0x00, 0x00, 0x00,
		0x50, 0x02, 0x20, 0x00,
		0x00, 0x00, 0x00, 0x00,
	}
	
	// Create second test packet (192.168.1.3:5678 -> 192.168.1.4:443)
	data2 := []byte{
		// Ethernet header
		0x00, 0x11, 0x22, 0x33, 0x44, 0x55,
		0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb,
		0x08, 0x00,
		// IPv4 header
		0x45, 0x00, 0x00, 0x28,
		0x00, 0x01, 0x40, 0x00,
		0x40, 0x06, 0x00, 0x00,
		0xc0, 0xa8, 0x01, 0x03, // Source IP (192.168.1.3)
		0xc0, 0xa8, 0x01, 0x04, // Dest IP (192.168.1.4)
		// TCP header
		0x16, 0x2e, 0x01, 0xbb, // Source Port (5678), Dest Port (443)
		0x00, 0x00, 0x00, 0x01,
		0x00, 0x00, 0x00, 0x00,
		0x50, 0x02, 0x20, 0x00,
		0x00, 0x00, 0x00, 0x00,
	}
	
	captureInfo1 := gopacket.CaptureInfo{
		Timestamp:     time.Now(),
		CaptureLength: len(data1),
		Length:        len(data1),
	}
	
	captureInfo2 := gopacket.CaptureInfo{
		Timestamp:     time.Now(),
		CaptureLength: len(data2),
		Length:        len(data2),
	}
	
	packet1, err := NewPacket(data1, captureInfo1, 1, "test.pcap")
	if err != nil {
		t.Fatalf("Failed to create packet1: %v", err)
	}
	
	packet2, err := NewPacket(data2, captureInfo2, 2, "test.pcap")
	if err != nil {
		t.Fatalf("Failed to create packet2: %v", err)
	}
	
	conn1 := NewConnection(packet1)
	conn2 := NewConnection(packet2)
	
	if conn1.ID == "" {
		t.Error("Expected connection ID to be generated for conn1")
	}
	
	if conn2.ID == "" {
		t.Error("Expected connection ID to be generated for conn2")
	}
	
	// Test that connections have unique IDs
	if conn1.ID == conn2.ID {
		t.Error("Expected different connection IDs for different packets")
	}
}

func TestPacketInfo(t *testing.T) {
	data := []byte("test packet data")
	captureInfo := gopacket.CaptureInfo{
		Timestamp:     time.Now(),
		CaptureLength: len(data),
		Length:        len(data),
	}
	packet, err := NewPacket(data, captureInfo, 1, "test.pcap")
	if err != nil {
		t.Fatalf("Failed to create packet: %v", err)
	}
	
	info := packet.Info()
	
	if info["length"] != len(data) {
		t.Errorf("Expected length %d in info, got %v", len(data), info["length"])
	}
	
	if info["protocol"] == nil {
		t.Error("Expected protocol in packet info")
	}
}

func TestConnectionInfo(t *testing.T) {
	// Create a test packet with valid Ethernet/IP/TCP layers
	data := []byte{
		// Ethernet header
		0x00, 0x11, 0x22, 0x33, 0x44, 0x55,
		0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb,
		0x08, 0x00,
		// IPv4 header
		0x45, 0x00, 0x00, 0x28,
		0x00, 0x01, 0x40, 0x00,
		0x40, 0x06, 0x00, 0x00,
		0xc0, 0xa8, 0x01, 0x01, // Source IP (192.168.1.1)
		0xc0, 0xa8, 0x01, 0x02, // Dest IP (192.168.1.2)
		// TCP header
		0x04, 0xd2, 0x00, 0x50, // Source Port (1234), Dest Port (80)
		0x00, 0x00, 0x00, 0x01,
		0x00, 0x00, 0x00, 0x00,
		0x50, 0x02, 0x20, 0x00,
		0x00, 0x00, 0x00, 0x00,
	}
	
	captureInfo := gopacket.CaptureInfo{
		Timestamp:     time.Now(),
		CaptureLength: len(data),
		Length:        len(data),
	}
	
	packet, err := NewPacket(data, captureInfo, 1, "test.pcap")
	if err != nil {
		t.Fatalf("Failed to create packet: %v", err)
	}
	
	conn := NewConnection(packet)
	
	info := conn.Info()
	
	if info["client_ip"] == nil {
		t.Error("Expected client_ip in connection info")
	}
	
	if info["server_ip"] == nil {
		t.Error("Expected server_ip in connection info")
	}
	
	if info["client_port"] == nil {
		t.Error("Expected client_port in connection info")
	}
	
	if info["server_port"] == nil {
		t.Error("Expected server_port in connection info")
	}
	
	if info["protocol"] == nil {
		t.Error("Expected protocol in connection info")
	}
}

func TestBlobInfo(t *testing.T) {
	// Create a test packet and connection first
	data := []byte{0x00, 0x01, 0x02, 0x03}
	captureInfo := gopacket.CaptureInfo{
		Timestamp:     time.Now(),
		CaptureLength: len(data),
		Length:        len(data),
	}
	
	packet, err := NewPacket(data, captureInfo, 1, "test.pcap")
	if err != nil {
		t.Fatalf("Failed to create packet: %v", err)
	}
	
	conn := NewConnection(packet)
	blob := NewBlob(conn, packet)
	
	info := blob.Info()
	
	if info["direction"] == nil {
		t.Error("Expected direction in blob info")
	}
	
	if info["packet_count"] == nil {
		t.Error("Expected packet_count in blob info")
	}
	
	if info["data_length"] == nil {
		t.Error("Expected data_length in blob info")
	}
}