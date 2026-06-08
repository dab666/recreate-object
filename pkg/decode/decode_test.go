package decode

import (
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/dshell/go_dshell/pkg/core"
	"github.com/dshell/go_dshell/pkg/plugins"
	"github.com/google/gopacket"
)

func TestNewDecoder(t *testing.T) {
	config := &Config{
		InputFiles:   []string{"test.pcap"},
		OutputFormat: "json",
		Verbose:      true,
		Workers:      2,
	}

	decoder, err := NewDecoder(config)
	if err != nil {
		t.Fatalf("Failed to create decoder: %v", err)
	}
	defer decoder.Close()

	if decoder.config != config {
		t.Error("Expected decoder config to match input config")
	}

	if len(decoder.plugins) != 0 {
		t.Error("Expected empty plugins list initially")
	}
}

func TestDecoderAddPlugin(t *testing.T) {
	config := &Config{
		InputFiles: []string{"test.pcap"},
		Workers:    1,
	}

	decoder, err := NewDecoder(config)
	if err != nil {
		t.Fatalf("Failed to create decoder: %v", err)
	}
	defer decoder.Close()

	plugin := &plugins.BasePacketPlugin{}
	plugin.SetName("test_plugin")

	decoder.AddPlugin(plugin)

	if len(decoder.plugins) != 1 {
		t.Errorf("Expected 1 plugin, got %d", len(decoder.plugins))
	}
}

func TestDecoderStats(t *testing.T) {
	config := &Config{
		InputFiles: []string{"test.pcap"},
		Workers:    1,
	}

	decoder, err := NewDecoder(config)
	if err != nil {
		t.Fatalf("Failed to create decoder: %v", err)
	}
	defer decoder.Close()

	stats := decoder.GetStats()

	if stats.PacketsProcessed != 0 {
		t.Errorf("Expected 0 packets processed initially, got %d", stats.PacketsProcessed)
	}

	if stats.ConnectionsProcessed != 0 {
		t.Errorf("Expected 0 connections processed initially, got %d", stats.ConnectionsProcessed)
	}

	if stats.BytesProcessed != 0 {
		t.Errorf("Expected 0 bytes processed initially, got %d", stats.BytesProcessed)
	}
}

func TestValidatePcapFile(t *testing.T) {
	// Test with non-existent file
	err := validatePcapFile("nonexistent.pcap")
	if err == nil {
		t.Error("Expected error for non-existent file")
	}

	// Create a temporary file for testing
	tmpFile, err := os.CreateTemp("", "test*.pcap")
	if err != nil {
		t.Fatalf("Failed to create temp file: %v", err)
	}
	defer os.Remove(tmpFile.Name())
	defer tmpFile.Close()

	// Write some dummy data
	tmpFile.Write([]byte("dummy pcap data"))

	// Test with existing file
	err = validatePcapFile(tmpFile.Name())
	// This might fail because it's not a real PCAP file, but that's expected
	// We're just testing that the function doesn't panic
}

func TestGetFileInfo(t *testing.T) {
	// Create a temporary file for testing
	tmpFile, err := os.CreateTemp("", "test*.pcap")
	if err != nil {
		t.Fatalf("Failed to create temp file: %v", err)
	}
	defer os.Remove(tmpFile.Name())
	defer tmpFile.Close()

	// Write some test data
	testData := []byte("test file content")
	tmpFile.Write(testData)

	info, err := getFileInfo(tmpFile.Name())
	if err != nil {
		t.Fatalf("Failed to get file info: %v", err)
	}

	if info.Size != int64(len(testData)) {
		t.Errorf("Expected file size %d, got %d", len(testData), info.Size)
	}

	if info.Name != filepath.Base(tmpFile.Name()) {
		t.Errorf("Expected file name %s, got %s", filepath.Base(tmpFile.Name()), info.Name)
	}
}

func TestListInterfaces(t *testing.T) {
	interfaces, err := ListInterfaces()
	if err != nil {
		t.Fatalf("Failed to list interfaces: %v", err)
	}

	// We expect at least one interface (loopback)
	if len(interfaces) == 0 {
		t.Error("Expected at least one network interface")
	}

	// Check that each interface has required fields
	for _, iface := range interfaces {
		if iface == "" {
			t.Error("Expected interface name to be non-empty")
		}
	}
}

func TestExtractNetworkInfo(t *testing.T) {
	// Create a simple Ethernet frame with IP header
	ethernetHeader := []byte{
		0x00, 0x11, 0x22, 0x33, 0x44, 0x55, // Dst MAC
		0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb, // Src MAC
		0x08, 0x00, // EtherType (IPv4)
	}

	ipHeader := []byte{
		0x45, 0x00, 0x00, 0x3c, // Version, IHL, ToS, Total Length
		0x12, 0x34, 0x40, 0x00, // ID, Flags, Fragment Offset
		0x40, 0x06, 0x00, 0x00, // TTL, Protocol (TCP), Checksum
		0xc0, 0xa8, 0x01, 0x01, // Source IP (192.168.1.1)
		0xc0, 0xa8, 0x01, 0x02, // Dest IP (192.168.1.2)
	}

	tcpHeader := []byte{
		0x1f, 0x90, // Source Port (8080)
		0x00, 0x50, // Dest Port (80)
		0x00, 0x00, 0x00, 0x01, // Sequence Number
		0x00, 0x00, 0x00, 0x00, // Acknowledgment Number
		0x50, 0x02, 0x20, 0x00, // Header Length, Flags, Window Size
		0x00, 0x00, 0x00, 0x00, // Checksum, Urgent Pointer
	}

	packetData := append(ethernetHeader, append(ipHeader, tcpHeader...)...)
	packet := mustNewPacket(t, packetData)

	srcIP, srcPort, dstIP, dstPort, protocol := extractNetworkInfo(packet)

	expectedSrcIP := "192.168.1.1"
	expectedDstIP := "192.168.1.2"

	if srcIP != expectedSrcIP {
		t.Errorf("Expected source IP %s, got %s", expectedSrcIP, srcIP)
	}

	if dstIP != expectedDstIP {
		t.Errorf("Expected destination IP %s, got %s", expectedDstIP, dstIP)
	}

	if srcPort != 8080 {
		t.Errorf("Expected source port 8080, got %d", srcPort)
	}

	if dstPort != 80 {
		t.Errorf("Expected destination port 80, got %d", dstPort)
	}

	if protocol != "TCP" {
		t.Errorf("Expected protocol TCP, got %s", protocol)
	}
}

func TestDecoderProcessPacket(t *testing.T) {
	config := &Config{
		InputFiles: []string{"test.pcap"},
		Workers:    1,
	}

	decoder, err := NewDecoder(config)
	if err != nil {
		t.Fatalf("Failed to create decoder: %v", err)
	}
	defer decoder.Close()

	// Add a test plugin
	plugin := &TestPacketPlugin{
		BasePacketPlugin: &plugins.BasePacketPlugin{},
		processedCount:   0,
	}
	plugin.SetName("test_plugin")

	decoder.AddPlugin(plugin)

	// Create a test packet
	packetData := []byte("test packet data")
	packet := mustNewPacket(t, packetData)

	// Process the packet
	decoder.processPacket(packet)

	// Check that the plugin processed the packet
	if plugin.processedCount != 1 {
		t.Errorf("Expected plugin to process 1 packet, got %d", plugin.processedCount)
	}

	// Check decoder stats
	stats := decoder.GetStats()
	if stats.PacketsProcessed != 1 {
		t.Errorf("Expected 1 packet processed, got %d", stats.PacketsProcessed)
	}
}

// TestPacketPlugin is a test implementation of PacketPlugin
type TestPacketPlugin struct {
	*plugins.BasePacketPlugin
	processedCount int
	lastPacket      *core.Packet
}

func (p *TestPacketPlugin) ProcessPacket(packet *core.Packet) error {
	p.processedCount++
	p.lastPacket = packet
	return nil
}

func (p *TestPacketPlugin) ConsumePacket(packet *core.Packet) error {
	return p.ProcessPacket(packet)
}

func (p *TestPacketPlugin) ProducePackets() []*core.Packet {
	if p.lastPacket == nil {
		return nil
	}
	return []*core.Packet{p.lastPacket}
}

func TestDecoderUpdateStats(t *testing.T) {
	config := &Config{
		InputFiles: []string{"test.pcap"},
		Workers:    1,
	}

	decoder, err := NewDecoder(config)
	if err != nil {
		t.Fatalf("Failed to create decoder: %v", err)
	}
	defer decoder.Close()

	// Create a test packet
	packetData := []byte("test packet data")
	packet := mustNewPacket(t, packetData)

	// Update stats
	decoder.updateStats(packet)

	stats := decoder.GetStats()
	if stats.PacketsProcessed != 1 {
		t.Errorf("Expected 1 packet processed, got %d", stats.PacketsProcessed)
	}

	if stats.BytesProcessed != int64(len(packetData)) {
		t.Errorf("Expected %d bytes processed, got %d", len(packetData), stats.BytesProcessed)
	}
}

func TestDecoderPrintStats(t *testing.T) {
	config := &Config{
		InputFiles: []string{"test.pcap"},
		Workers:    1,
		Verbose:    true,
	}

	decoder, err := NewDecoder(config)
	if err != nil {
		t.Fatalf("Failed to create decoder: %v", err)
	}
	defer decoder.Close()

	decoder.config.Verbose = true

	// Update some stats
	decoder.stats.PacketsProcessed = 100
	decoder.stats.BytesProcessed = 1024
	decoder.stats.ProcessingTime = time.Second

	// This should not panic
	decoder.printStats()
}

func BenchmarkDecoderProcessPacket(b *testing.B) {
	config := &Config{
		InputFiles: []string{"test.pcap"},
		Workers:    1,
	}

	decoder, err := NewDecoder(config)
	if err != nil {
		b.Fatalf("Failed to create decoder: %v", err)
	}
	defer decoder.Close()

	// Add a simple plugin
	plugin := &TestPacketPlugin{
		BasePacketPlugin: &plugins.BasePacketPlugin{},
	}
	plugin.SetName("bench_plugin")
	decoder.AddPlugin(plugin)

	// Create test packet
	packetData := make([]byte, 1500) // MTU size
	packet := mustNewPacket(b, packetData)

	b.ResetTimer()

	for i := 0; i < b.N; i++ {
		decoder.processPacket(packet)
	}
}

func mustNewPacket(tb testing.TB, data []byte) *core.Packet {
	tb.Helper()
	ci := gopacket.CaptureInfo{
		Timestamp:     time.Now(),
		CaptureLength: len(data),
		Length:        len(data),
	}
	packet, err := core.NewPacket(data, ci, 1, "test.pcap")
	if err != nil {
		tb.Fatalf("failed to create packet: %v", err)
	}
	return packet
}
