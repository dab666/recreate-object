package dns

import (
	"bytes"
	"strings"
	"testing"
	"time"

	"github.com/dshell/go_dshell/pkg/core"
	"github.com/dshell/go_dshell/pkg/output"
	"github.com/google/gopacket"
)

func TestNewDNSPlugin(t *testing.T) {
	plugin := NewDNSPlugin()
	if plugin == nil {
		t.Fatal("NewDNSPlugin returned nil")
	}
	if plugin.Name() != "dns" {
		t.Fatalf("expected plugin name dns, got %q", plugin.Name())
	}
	if plugin.Description() == "" {
		t.Fatal("plugin description should not be empty")
	}
}

func TestDNSPluginConfigure(t *testing.T) {
	plugin := NewDNSPlugin()
	err := plugin.Configure(map[string]interface{}{
		"track_queries":      false,
		"track_responses":    true,
		"suspicious_domains": []string{"malware.test"},
		"domain_whitelist":   []string{"safe.test"},
		"max_domain_length":  40,
	})
	if err != nil {
		t.Fatalf("Configure failed: %v", err)
	}
	if plugin.trackQueries {
		t.Fatal("trackQueries should be false after configuration")
	}
	if !plugin.trackResponses {
		t.Fatal("trackResponses should be true after configuration")
	}
	if !plugin.suspiciousDomains["malware.test"] {
		t.Fatal("expected configured suspicious domain")
	}
	if !plugin.domainWhitelist["safe.test"] {
		t.Fatal("expected configured whitelist domain")
	}
	if plugin.maxDomainLength != 40 {
		t.Fatalf("expected maxDomainLength 40, got %d", plugin.maxDomainLength)
	}
}

func TestDNSPluginConfigureRejectsInvalidTypes(t *testing.T) {
	plugin := NewDNSPlugin()
	if err := plugin.Configure(map[string]interface{}{"suspicious_domains": "malware.test"}); err == nil {
		t.Fatal("expected invalid suspicious_domains type to fail")
	}
	if err := plugin.Configure(map[string]interface{}{"domain_whitelist": "safe.test"}); err == nil {
		t.Fatal("expected invalid domain_whitelist type to fail")
	}
	if err := plugin.Configure(map[string]interface{}{"max_domain_length": -1}); err == nil {
		t.Fatal("expected invalid max_domain_length to fail")
	}
}

func TestParseDNSQuery(t *testing.T) {
	plugin := NewDNSPlugin()
	packet := mustDNSPacket(t, 12345, 53, dnsQueryPayload())

	msg, err := plugin.parseDNSMessage(packet)
	if err != nil {
		t.Fatalf("parseDNSMessage failed: %v", err)
	}
	if msg.Header.ID != 0x1234 {
		t.Fatalf("expected transaction ID 0x1234, got 0x%04x", msg.Header.ID)
	}
	if !msg.IsQuery {
		t.Fatal("expected DNS query")
	}
	if len(msg.Questions) != 1 {
		t.Fatalf("expected one question, got %d", len(msg.Questions))
	}
	if msg.Questions[0].Name != "example.com" {
		t.Fatalf("expected example.com, got %q", msg.Questions[0].Name)
	}
	if msg.Questions[0].Type != 1 {
		t.Fatalf("expected A query type, got %d", msg.Questions[0].Type)
	}
}

func TestParseDNSResponse(t *testing.T) {
	plugin := NewDNSPlugin()
	packet := mustDNSPacket(t, 53, 12345, dnsResponsePayload())

	msg, err := plugin.parseDNSMessage(packet)
	if err != nil {
		t.Fatalf("parseDNSMessage failed: %v", err)
	}
	if msg.IsQuery {
		t.Fatal("expected DNS response")
	}
	if len(msg.Answers) != 1 {
		t.Fatalf("expected one answer, got %d", len(msg.Answers))
	}
	if got := plugin.formatAnswer(msg.Answers[0]); got != "192.0.2.1" {
		t.Fatalf("expected formatted A answer 192.0.2.1, got %q", got)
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
			name:     "simple domain",
			data:     []byte{0x07, 'e', 'x', 'a', 'm', 'p', 'l', 'e', 0x03, 'c', 'o', 'm', 0x00},
			offset:   0,
			expected: "example.com",
		},
		{
			name:     "root domain",
			data:     []byte{0x00},
			offset:   0,
			expected: "",
		},
		{
			name:     "compressed pointer",
			data:     []byte{0x07, 'e', 'x', 'a', 'm', 'p', 'l', 'e', 0x03, 'c', 'o', 'm', 0x00, 0xc0, 0x00},
			offset:   13,
			expected: "example.com",
		},
		{
			name:   "invalid offset",
			data:   []byte{0x07, 'e'},
			offset: 3,
			hasErr: true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			result, _, err := plugin.parseDomainName(tt.data, tt.offset)
			if (err != nil) != tt.hasErr {
				t.Fatalf("parseDomainName error = %v, hasErr %v", err, tt.hasErr)
			}
			if result != tt.expected {
				t.Fatalf("expected %q, got %q", tt.expected, result)
			}
		})
	}
}

func TestExtractUDPPayload(t *testing.T) {
	plugin := NewDNSPlugin()
	payload := dnsQueryPayload()
	packet := mustDNSPacket(t, 12345, 53, payload)

	got := plugin.extractUDPPayload(packet)
	if !bytes.Equal(got, payload) {
		t.Fatalf("unexpected UDP payload: got %v want %v", got, payload)
	}
}

func TestIsSuspiciousDomain(t *testing.T) {
	plugin := NewDNSPlugin()
	if err := plugin.Configure(map[string]interface{}{
		"suspicious_domains": []string{"malware.test"},
		"domain_whitelist":   []string{"safe.malware.test"},
	}); err != nil {
		t.Fatalf("Configure failed: %v", err)
	}

	tests := []struct {
		domain   string
		expected bool
	}{
		{"malware.test", true},
		{"sub.malware.test", true},
		{"safe.malware.test", false},
		{"example.com", false},
	}
	for _, tt := range tests {
		t.Run(tt.domain, func(t *testing.T) {
			if got := plugin.isSuspiciousDomain(tt.domain); got != tt.expected {
				t.Fatalf("expected %v, got %v", tt.expected, got)
			}
		})
	}
}

func TestDNSPluginProcessPacketOutputsQuery(t *testing.T) {
	plugin := NewDNSPlugin()
	var buf bytes.Buffer
	handler, err := output.NewOutputHandler("json", &buf)
	if err != nil {
		t.Fatalf("NewOutputHandler failed: %v", err)
	}
	plugin.SetOutputHandler(handler)

	if err := plugin.ProcessPacket(mustDNSPacket(t, 12345, 53, dnsQueryPayload())); err != nil {
		t.Fatalf("ProcessPacket failed: %v", err)
	}
	if !strings.Contains(buf.String(), "DNS Query") {
		t.Fatalf("expected DNS Query output, got %s", buf.String())
	}
}

func TestDNSMessageString(t *testing.T) {
	plugin := NewDNSPlugin()
	msg := &DNSMessage{
		Header: DNSHeader{ID: 0x1234, QDCount: 1, ANCount: 1},
		Questions: []DNSQuery{
			{Name: "example.com", Type: 1, Class: 1},
		},
		Answers: []DNSAnswer{
			{Name: "example.com", Type: 1, Class: 1, TTL: 3600, RData: []byte{192, 0, 2, 1}},
		},
	}

	str := msg.String()
	for _, part := range []string{"1234", "example.com", plugin.getQueryTypeName(1), "192.0.2.1"} {
		if !strings.Contains(str, part) {
			t.Fatalf("DNSMessage String() missing %q in %q", part, str)
		}
	}
}

func BenchmarkParseDNSMessage(b *testing.B) {
	plugin := NewDNSPlugin()
	packet := mustDNSPacket(b, 12345, 53, dnsQueryPayload())
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		_, _ = plugin.parseDNSMessage(packet)
	}
}

func BenchmarkParseDomainName(b *testing.B) {
	plugin := NewDNSPlugin()
	data := []byte{0x07, 'e', 'x', 'a', 'm', 'p', 'l', 'e', 0x03, 'c', 'o', 'm', 0x00}
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		_, _, _ = plugin.parseDomainName(data, 0)
	}
}

func BenchmarkExtractUDPPayload(b *testing.B) {
	plugin := NewDNSPlugin()
	packet := mustDNSPacket(b, 12345, 53, dnsQueryPayload())
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		_ = plugin.extractUDPPayload(packet)
	}
}

func dnsQueryPayload() []byte {
	return []byte{
		0x12, 0x34,
		0x01, 0x00,
		0x00, 0x01,
		0x00, 0x00,
		0x00, 0x00,
		0x00, 0x00,
		0x07, 'e', 'x', 'a', 'm', 'p', 'l', 'e',
		0x03, 'c', 'o', 'm',
		0x00,
		0x00, 0x01,
		0x00, 0x01,
	}
}

func dnsResponsePayload() []byte {
	return []byte{
		0x12, 0x34,
		0x81, 0x80,
		0x00, 0x01,
		0x00, 0x01,
		0x00, 0x00,
		0x00, 0x00,
		0x07, 'e', 'x', 'a', 'm', 'p', 'l', 'e',
		0x03, 'c', 'o', 'm',
		0x00,
		0x00, 0x01,
		0x00, 0x01,
		0xc0, 0x0c,
		0x00, 0x01,
		0x00, 0x01,
		0x00, 0x00, 0x0e, 0x10,
		0x00, 0x04,
		192, 0, 2, 1,
	}
}

func mustDNSPacket(tb testing.TB, srcPort, dstPort uint16, payload []byte) *core.Packet {
	tb.Helper()
	frame := append([]byte{}, ethernetIPv4UDPHeader(srcPort, dstPort, len(payload))...)
	frame = append(frame, payload...)
	ci := gopacket.CaptureInfo{
		Timestamp:     time.Now(),
		CaptureLength: len(frame),
		Length:        len(frame),
	}
	packet, err := core.NewPacket(frame, ci, 1, "dns-test.pcap")
	if err != nil {
		tb.Fatalf("NewPacket failed: %v", err)
	}
	return packet
}

func ethernetIPv4UDPHeader(srcPort, dstPort uint16, payloadLen int) []byte {
	totalLen := 20 + 8 + payloadLen
	udpLen := 8 + payloadLen
	return []byte{
		0x00, 0x01, 0x02, 0x03, 0x04, 0x05,
		0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b,
		0x08, 0x00,
		0x45, 0x00, byte(totalLen >> 8), byte(totalLen),
		0x00, 0x01, 0x40, 0x00,
		0x40, 0x11, 0x00, 0x00,
		192, 168, 1, 1,
		8, 8, 8, 8,
		byte(srcPort >> 8), byte(srcPort),
		byte(dstPort >> 8), byte(dstPort),
		byte(udpLen >> 8), byte(udpLen),
		0x00, 0x00,
	}
}
