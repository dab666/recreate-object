package http

import (
	"bytes"
	"strings"
	"testing"
	"time"

	"github.com/dshell/go_dshell/pkg/core"
	"github.com/dshell/go_dshell/pkg/output"
	"github.com/google/gopacket"
)

func TestNewWebPlugin(t *testing.T) {
	plugin := NewWebPlugin()
	if plugin == nil {
		t.Fatal("expected plugin to be created")
	}
	if plugin.GetName() != "web" {
		t.Fatalf("expected plugin name web, got %s", plugin.GetName())
	}
	if plugin.transactions == nil {
		t.Fatal("expected transactions map to be initialized")
	}
}

func TestWebPluginConfigure(t *testing.T) {
	plugin := NewWebPlugin()
	err := plugin.Configure(map[string]interface{}{
		"track_requests":  true,
		"track_responses": false,
		"extract_headers": true,
		"extract_body":    false,
		"methods":         []string{"GET", "POST"},
	})
	if err != nil {
		t.Fatalf("Configure failed: %v", err)
	}
	if !plugin.trackRequests {
		t.Fatal("expected trackRequests to be true")
	}
	if plugin.trackResponses {
		t.Fatal("expected trackResponses to be false")
	}
	if !plugin.extractHeaders {
		t.Fatal("expected extractHeaders to be true")
	}
	if plugin.extractBody {
		t.Fatal("expected extractBody to be false")
	}
	if !plugin.methodFilter["GET"] || !plugin.methodFilter["POST"] {
		t.Fatal("expected method filter to contain configured methods")
	}
}

func TestWebPluginConfigureRejectsInvalidTypes(t *testing.T) {
	plugin := NewWebPlugin()
	if err := plugin.Configure(map[string]interface{}{"extract_body": "yes"}); err == nil {
		t.Fatal("expected invalid extract_body type to fail")
	}
	if err := plugin.Configure(map[string]interface{}{"methods": "GET"}); err == nil {
		t.Fatal("expected invalid methods type to fail")
	}
	if err := plugin.Configure(map[string]interface{}{"max_body_size": 0}); err == nil {
		t.Fatal("expected invalid max_body_size to fail")
	}
}

func TestParseHTTPRequest(t *testing.T) {
	plugin := NewWebPlugin()
	requestData := "GET /index.html HTTP/1.1\r\n" +
		"Host: example.com\r\n" +
		"User-Agent: Mozilla/5.0\r\n" +
		"Accept: text/html\r\n" +
		"\r\n"

	request := plugin.parseHTTPRequestBytes([]byte(requestData))
	if request == nil {
		t.Fatal("expected request to be parsed")
	}
	if request.Method != "GET" {
		t.Fatalf("expected GET, got %s", request.Method)
	}
	if request.URI != "/index.html" {
		t.Fatalf("expected /index.html, got %s", request.URI)
	}
	if request.Version != "HTTP/1.1" {
		t.Fatalf("expected HTTP/1.1, got %s", request.Version)
	}
	if request.Headers["Host"] != "example.com" {
		t.Fatalf("expected Host header, got %s", request.Headers["Host"])
	}
}

func TestParseHTTPResponse(t *testing.T) {
	plugin := NewWebPlugin()
	plugin.extractBody = true
	responseData := "HTTP/1.1 200 OK\r\n" +
		"Content-Type: text/html\r\n" +
		"Content-Length: 13\r\n" +
		"Server: nginx/1.18.0\r\n" +
		"\r\n" +
		"Hello, World!"

	response := plugin.parseHTTPResponseBytes([]byte(responseData))
	if response == nil {
		t.Fatal("expected response to be parsed")
	}
	if response.StatusCode != 200 {
		t.Fatalf("expected 200, got %d", response.StatusCode)
	}
	if response.StatusText != "OK" {
		t.Fatalf("expected OK, got %s", response.StatusText)
	}
	if response.Headers["Content-Type"] != "text/html" {
		t.Fatalf("expected Content-Type text/html, got %s", response.Headers["Content-Type"])
	}
	if string(response.Body) != "Hello, World!" {
		t.Fatalf("expected body Hello, World!, got %s", response.Body)
	}
}

func TestParseInvalidHTTP(t *testing.T) {
	plugin := NewWebPlugin()
	if request := plugin.parseHTTPRequestBytes([]byte("INVALID REQUEST DATA")); request != nil {
		t.Fatal("expected nil for invalid request")
	}
	if request := plugin.parseHTTPRequestBytes(nil); request != nil {
		t.Fatal("expected nil for empty request")
	}
	if response := plugin.parseHTTPResponseBytes([]byte("INVALID RESPONSE DATA")); response != nil {
		t.Fatal("expected nil for invalid response")
	}
	if response := plugin.parseHTTPResponseBytes(nil); response != nil {
		t.Fatal("expected nil for empty response")
	}
}

func TestWebPluginProcessConnection(t *testing.T) {
	plugin := NewWebPlugin()
	var buf bytes.Buffer
	handler, err := output.NewOutputHandler("json", &buf)
	if err != nil {
		t.Fatalf("NewOutputHandler failed: %v", err)
	}
	plugin.SetOutputHandler(handler)

	conn := core.NewConnection(mustHTTPPacket(t, 8080, 80, []byte("GET /test HTTP/1.1\r\nHost: example.com\r\n\r\n")))
	conn.AddPacket(mustHTTPPacket(t, 80, 8080, []byte("HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nHello")))

	if err := plugin.ProcessConnection(conn); err != nil {
		t.Fatalf("ProcessConnection failed: %v", err)
	}
	if len(plugin.transactions) != 1 {
		t.Fatalf("expected 1 transaction, got %d", len(plugin.transactions))
	}
	if !strings.Contains(buf.String(), "HTTP GET /test") {
		t.Fatalf("expected HTTP output, got %s", buf.String())
	}
}

func TestHTTPRequestString(t *testing.T) {
	request := &HTTPRequest{Method: "POST", URI: "/api/data", Version: "HTTP/1.1"}
	str := request.String()
	for _, part := range []string{"POST", "/api/data", "HTTP/1.1"} {
		if !strings.Contains(str, part) {
			t.Fatalf("expected %q in %q", part, str)
		}
	}
}

func TestHTTPResponseString(t *testing.T) {
	response := &HTTPResponse{Version: "HTTP/1.1", StatusCode: 404, StatusText: "Not Found"}
	str := response.String()
	for _, part := range []string{"HTTP/1.1", "404", "Not Found"} {
		if !strings.Contains(str, part) {
			t.Fatalf("expected %q in %q", part, str)
		}
	}
}

func TestHTTPTransactionString(t *testing.T) {
	transaction := &HTTPTransaction{
		ID:       "test-123",
		Request:  &HTTPRequest{Method: "GET", URI: "/test", Version: "HTTP/1.1"},
		Response: &HTTPResponse{Version: "HTTP/1.1", StatusCode: 200, StatusText: "OK"},
	}
	str := transaction.String()
	for _, part := range []string{"test-123", "GET", "200"} {
		if !strings.Contains(str, part) {
			t.Fatalf("expected %q in %q", part, str)
		}
	}
}

func BenchmarkParseHTTPRequest(b *testing.B) {
	plugin := NewWebPlugin()
	data := []byte("GET /index.html HTTP/1.1\r\n" +
		"Host: example.com\r\n" +
		"User-Agent: Mozilla/5.0\r\n" +
		"Accept: text/html\r\n\r\n")
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		_ = plugin.parseHTTPRequestBytes(data)
	}
}

func BenchmarkParseHTTPResponse(b *testing.B) {
	plugin := NewWebPlugin()
	data := []byte("HTTP/1.1 200 OK\r\n" +
		"Content-Type: text/html; charset=UTF-8\r\n" +
		"Content-Length: 1234\r\n\r\n" +
		strings.Repeat("Hello, World! ", 100))
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		_ = plugin.parseHTTPResponseBytes(data)
	}
}

func mustHTTPPacket(tb testing.TB, srcPort, dstPort uint16, payload []byte) *core.Packet {
	tb.Helper()
	frame := append([]byte{}, ethernetIPv4TCPHeader(srcPort, dstPort, len(payload))...)
	frame = append(frame, payload...)
	ci := gopacket.CaptureInfo{
		Timestamp:     time.Now(),
		CaptureLength: len(frame),
		Length:        len(frame),
	}
	packet, err := core.NewPacket(frame, ci, 1, "http-test.pcap")
	if err != nil {
		tb.Fatalf("NewPacket failed: %v", err)
	}
	return packet
}

func ethernetIPv4TCPHeader(srcPort, dstPort uint16, payloadLen int) []byte {
	totalLen := 20 + 20 + payloadLen
	return []byte{
		0x00, 0x11, 0x22, 0x33, 0x44, 0x55,
		0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb,
		0x08, 0x00,
		0x45, 0x00, byte(totalLen >> 8), byte(totalLen),
		0x00, 0x01, 0x40, 0x00,
		0x40, 0x06, 0x00, 0x00,
		192, 168, 1, 1,
		192, 168, 1, 2,
		byte(srcPort >> 8), byte(srcPort),
		byte(dstPort >> 8), byte(dstPort),
		0x00, 0x00, 0x00, 0x01,
		0x00, 0x00, 0x00, 0x00,
		0x50, 0x18, 0x20, 0x00,
		0x00, 0x00, 0x00, 0x00,
	}
}
