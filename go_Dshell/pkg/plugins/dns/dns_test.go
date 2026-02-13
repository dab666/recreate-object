package dns

import (
	"bytes"
	"net"
	"testing"

	"github.com/dshell/go_dshell/pkg/core"
	"github.com/dshell/go_dshell/pkg/output"
)

func TestNewDNSPlugin(t *testing.T) {
	plugin := NewDNSPlugin()
	
	if plugin == nil {
		t.Fatal("NewDNSPlugin returned nil")
	}
	
	if plugin.Name() != "dns" {
		t.Errorf("Expected plugin name 'dns', got '%s'", plugin.Name())
	}
	
	if plugin.Description() == "" {
		t.Error("Plugin description should not be empty")
	}
}

func TestDNSPluginConfigure(t *testing.T) {
	plugin := NewDNSPlugin()
	
	tests := []struct {
		name   string
		config map[string]interface{}
		hasErr bool
	}{
		{
			name: "valid config",
			config: map[string]interface{}{
				"track_queries":   true,
				"track_responses": true,
				"suspicious_domains": []string{"malware.com", "phishing.net"},
			},
			hasErr: false,
		},
		{
			name: "empty config",
			config: map[string]interface{}{},
			hasErr: false,
		},
		{
			name: "invalid suspicious_domains type",
			config: map[string]interface{}{
				"suspicious_domains": "not_a_slice",
			},
			hasErr: true,
		},
	}
	
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := plugin.Configure(tt.config)
			if (err != nil) != tt.hasErr {
				t.Errorf("Configure() error = %v, hasErr %v", err, tt.hasErr)
			}
		})
	}
}

func TestParseDNSMessage(t *testing.T) {
	plugin := NewDNSPlugin()
	
	// Test with minimal DNS query
	queryData := []byte{
		0x12, 0x34, // Transaction ID
		0x01, 0x00, // Flags (standard query)
		0x00, 0x01, // Questions
		0x00, 0x00, // Answer RRs
		0x00, 0x00, // Authority RRs
		0x00, 0x00, // Additional RRs
		// Query: example.com A record
		0x07, 'e', 'x', 'a', 'm', 'p', 'l', 'e',
		0x03, 'c', 'o', 'm',
		0x00,       // End of name
		0x00, 0x01, // Type A
		0x00, 0x01, // Class IN
	}
	
	msg := plugin.parseDNSMessage(queryData)
	if msg == nil {
		t.Fatal("parseDNSMessage returned nil for valid query")
	}
	
	if msg.Header.ID != 0x1234 {
		t.Errorf("Expected transaction ID 0x1234, got 0x%04x", msg.Header.ID)
	}
	
	if msg.Header.QDCount != 1 {
		t.Errorf("Expected 1 question, got %d", msg.Header.QDCount)
	}
	
	if len(msg.Queries) != 1 {
		t.Errorf("Expected 1 query, got %d", len(msg.Queries))
	}
	
	if msg.Queries[0].Name != "example.com" {
		t.Errorf("Expected query name 'example.com', got '%s'", msg.Queries[0].Name)
	}
	
	if msg.Queries[0].Type != 1 { // A record
		t.Errorf("Expected query type 1 (A), got %d", msg.Queries[0].Type)
	}
}

func TestParseDNSResponse(t *testing.T) {
	plugin := NewDNSPlugin()
	
	// Test with DNS response containing answer
	responseData := []byte{
		0x12, 0x34, // Transaction ID
		0x81, 0x80, // Flags (response, no error)
		0x00, 0x01, // Questions
		0x00, 0x01, // Answer RRs
		0x00, 0x00, // Authority RRs
		0x00, 0x00, // Additional RRs
		// Query: example.com A record
		0x07, 'e', 'x', 'a', 'm', 'p', 'l', 'e',
		0x03, 'c', 'o', 'm',
		0x00,       // End of name
		0x00, 0x01, // Type A
		0x00, 0x01, // Class IN
		// Answer: example.com A 192.0.2.1
		0xc0, 0x0c, // Name (pointer to offset 12)
		0x00, 0x01, // Type A
		0x00, 0x01, // Class IN
		0x00, 0x00, 0x0e, 0x10, // TTL (3600 seconds)
		0x00, 0x04, // Data length
		192, 0, 2, 1, // IP address 192.0.2.1
	}
	
	msg := plugin.parseDNSMessage(responseData)
	if msg == nil {
		t.Fatal("parseDNSMessage returned nil for valid response")
	}
	
	if msg.Header.ANCount != 1 {
		t.Errorf("Expected 1 answer, got %d", msg.Header.ANCount)
	}
	
	if len(msg.Answers) != 1 {
		t.Errorf("Expected 1 answer, got %d", len(msg.Answers))
	}
	
	if msg.Answers[0].Type != 1 {
		t.Errorf("Expected answer type 1 (A), got %d", msg.Answers[0].Type)
	}
	
	if len(msg.Answers[0].Data) != 4 {
		t.Errorf("Expected 4 bytes of data for A record, got %d", len(msg.Answers[0].Data))
	}
}

func TestParseDomainName(t *testing.T) {
	plugin := NewDNSPlugin()
	
	tests := []struct {
		name     string
		data     []byte
		offset   int
		expected string
		hasErr   bool
	}{
		{
			name: "simple domain",
			data: []byte{
				0x07, 'e', 'x', 'a', 'm', 'p', 'l', 'e',
				0x03, 'c', 'o', 'm',
				0x00,
			},
			offset:   0,
			expected: "example.com",
			hasErr:   false,
		},
		{
			name: "root domain",
			data: []byte{0x00},
			offset:   0,
			expected: "",
			hasErr:   false,
		},
		{
			name: "domain with pointer",
			data: []byte{
				0x07, 'e', 'x', 'a', 'm', 'p', 'l', 'e',
				0x03, 'c', 'o', 'm',
				0x00,
				0xc0, 0x00, // Pointer to offset 0
			},
			offset:   13,
			expected: "example.com",
			hasErr:   false,
		},
		{
			name:     "invalid offset",
			data:     []byte{0x07, 'e', 'x', 'a', 'm', 'p', 'l', 'e'},
			offset:   10,
			expected: "",
			hasErr:   true,
		},
	}
	
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			result, _, err := plugin.parseDomainName(tt.data, tt.offset)
			if (err != nil) != tt.hasErr {
				t.Errorf("parseDomainName() error = %v, hasErr %v", err, tt.hasErr)
				return
			}
			if result != tt.expected {
				t.Errorf("parseDomainName() = %v, expected %v", result, tt.expected)
			}
		})
	}
}

func TestExtractUDPPayload(t *testing.T) {
	plugin := NewDNSPlugin()
	
	// Create a test packet with UDP payload
	packet := &core.Packet{
		Data: []byte{
			// Ethernet header (14 bytes)
			0x00, 0x01, 0x02, 0x03, 0x04, 0x05, // Dst MAC
			0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, // Src MAC
			0x08, 0x00, // EtherType (IPv4)
			// IPv4 header (20 bytes)
			0x45, 0x00, 0x00, 0x2c, // Version, IHL, ToS, Total Length
			0x00, 0x01, 0x40, 0x00, // ID, Flags, Fragment Offset
			0x40, 0x11, 0x00, 0x00, // TTL, Protocol (UDP), Checksum
			192, 168, 1, 1, // Source IP
			8, 8, 8, 8, // Destination IP
			// UDP header (8 bytes)
			0x00, 0x35, // Source port (53)
			0x00, 0x35, // Destination port (53)
			0x00, 0x14, // Length (20 bytes)
			0x00, 0x00, // Checksum
			// UDP payload (12 bytes)
			0x12, 0x34, 0x01, 0x00, 0x00, 0x01,
			0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
		},
		Protocol: "UDP",
		SrcPort:  53,
		DstPort:  53,
	}
	
	payload := plugin.extractUDPPayload(packet)
	if payload == nil {
		t.Fatal("extractUDPPayload returned nil")
	}
	
	expectedPayload := []byte{
		0x12, 0x34, 0x01, 0x00, 0x00, 0x01,
		0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
	}
	
	if !bytes.Equal(payload, expectedPayload) {
		t.Errorf("Unexpected UDP payload. Expected %v, got %v", expectedPayload, payload)
	}
}

func TestIsSuspiciousDomain(t *testing.T) {
	plugin := NewDNSPlugin()
	
	// Configure with suspicious domains
	config := map[string]interface{}{
		"suspicious_domains": []string{"malware.com", "phishing.net"},
	}
	plugin.Configure(config)
	
	tests := []struct {
		domain   string
		expected bool
	}{
		{"malware.com", true},
		{"phishing.net", true},
		{"example.com", false},
		{"google.com", false},
		{"sub.malware.com", true}, // Should match subdomain
	}
	
	for _, tt := range tests {
		t.Run(tt.domain, func(t *testing.T) {
			result := plugin.isSuspiciousDomain(tt.domain)
			if result != tt.expected {
				t.Errorf("isSuspiciousDomain(%s) = %v, expected %v", tt.domain, result, tt.expected)
			}
		})
	}
}

func TestDNSPluginProcessConnection(t *testing.T) {
	plugin := NewDNSPlugin()
	
	// Set up output handler
	var outputBuffer bytes.Buffer
	outputHandler, err := output.NewOutputHandler("json", &outputBuffer)
	if err != nil {
		t.Fatalf("Failed to create output handler: %v", err)
	}
	plugin.SetOutputHandler(outputHandler)
	
	// Create test connection
	srcIP := net.ParseIP("192.168.1.1")
	dstIP := net.ParseIP("8.8.8.8")
	conn := core.NewConnection(srcIP, 12345, dstIP, 53, "UDP")
	
	// Create test packet with DNS query
	dnsQuery := []byte{
		0x12, 0x34, // Transaction ID
		0x01, 0x00, // Flags (standard query)
		0x00, 0x01, // Questions
		0x00, 0x00, // Answer RRs
		0x00, 0x00, // Authority RRs
		0x00, 0x00, // Additional RRs
		// Query: example.com A record
		0x07, 'e', 'x', 'a', 'm', 'p', 'l', 'e',
		0x03, 'c', 'o', 'm',
		0x00,       // End of name
		0x00, 0x01, // Type A
		0x00, 0x01, // Class IN
	}
	
	packet := &core.Packet{
		Data:     append(make([]byte, 42), dnsQuery...), // 42 bytes for Ethernet + IP + UDP headers
		Protocol: "UDP",
		SrcIP:    srcIP,
		DstIP:    dstIP,
		SrcPort:  12345,
		DstPort:  53,
		Size:     len(dnsQuery) + 42,
	}
	
	// Add packet to connection
	conn.AddPacket(packet)
	
	// Process connection
	err = plugin.ProcessConnection(conn)
	if err != nil {
		t.Fatalf("ProcessConnection failed: %v", err)
	}
	
	// Verify output was generated
	if outputBuffer.Len() == 0 {
		t.Error("Expected output to be generated")
	}
}

func TestDNSMessageString(t *testing.T) {
	msg := &DNSMessage{
		Header: DNSHeader{
			ID:      0x1234,
			QDCount: 1,
			ANCount: 1,
		},
		Queries: []DNSQuery{
			{Name: "example.com", Type: 1, Class: 1},
		},
		Answers: []DNSAnswer{
			{Name: "example.com", Type: 1, Class: 1, TTL: 3600, Data: []byte{192, 0, 2, 1}},
		},
	}
	
	str := msg.String()
	if str == "" {
		t.Error("DNSMessage String() returned empty string")
	}
	
	// Check that the string contains expected information
	expectedParts := []string{"1234", "example.com", "A", "192.0.2.1"}
	for _, part := range expectedParts {
		if !bytes.Contains([]byte(str), []byte(part)) {
			t.Errorf("DNSMessage String() missing expected part: %s", part)
		}
	}
}

// Benchmark tests
func BenchmarkParseDNSMessage(b *testing.B) {
	plugin := NewDNSPlugin()
	
	queryData := []byte{
		0x12, 0x34, // Transaction ID
		0x01, 0x00, // Flags
		0x00, 0x01, // Questions
		0x00, 0x00, // Answer RRs
		0x00, 0x00, // Authority RRs
		0x00, 0x00, // Additional RRs
		0x07, 'e', 'x', 'a', 'm', 'p', 'l', 'e',
		0x03, 'c', 'o', 'm',
		0x00,
		0x00, 0x01, // Type A
		0x00, 0x01, // Class IN
	}
	
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		plugin.parseDNSMessage(queryData)
	}
}

func BenchmarkParseDomainName(b *testing.B) {
	plugin := NewDNSPlugin()
	
	data := []byte{
		0x07, 'e', 'x', 'a', 'm', 'p', 'l', 'e',
		0x03, 'c', 'o', 'm',
		0x00,
	}
	
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		plugin.parseDomainName(data, 0)
	}
}

func BenchmarkExtractUDPPayload(b *testing.B) {
	plugin := NewDNSPlugin()
	
	packet := &core.Packet{
		Data: make([]byte, 100),
		Protocol: "UDP",
		SrcPort:  53,
		DstPort:  53,
	}
	
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		plugin.extractUDPPayload(packet)
	}
}