package http

import (
	"net"
	"strings"
	"testing"
	"time"

	"github.com/dshell/go_dshell/pkg/core"
)

func TestNewWebPlugin(t *testing.T) {
	plugin := NewWebPlugin()
	
	if plugin == nil {
		t.Fatal("Expected plugin to be created, got nil")
	}
	
	if plugin.GetName() != "web" {
		t.Errorf("Expected plugin name 'web', got %s", plugin.GetName())
	}
	
	if plugin.transactions == nil {
		t.Error("Expected transactions map to be initialized")
	}
}

func TestWebPluginConfigure(t *testing.T) {
	plugin := NewWebPlugin()
	
	config := map[string]interface{}{
		"track_requests":  true,
		"track_responses": false,
		"extract_headers": true,
		"extract_body":    false,
	}
	
	err := plugin.Configure(config)
	if err != nil {
		t.Fatalf("Failed to configure plugin: %v", err)
	}
	
	if !plugin.trackRequests {
		t.Error("Expected trackRequests to be true")
	}
	
	if plugin.trackResponses {
		t.Error("Expected trackResponses to be false")
	}
	
	if !plugin.extractHeaders {
		t.Error("Expected extractHeaders to be true")
	}
	
	if plugin.extractBody {
		t.Error("Expected extractBody to be false")
	}
}

func TestParseHTTPRequest(t *testing.T) {
	plugin := NewWebPlugin()
	
	requestData := "GET /index.html HTTP/1.1\r\n" +
		"Host: example.com\r\n" +
		"User-Agent: Mozilla/5.0\r\n" +
		"Accept: text/html\r\n" +
		"\r\n"
	
	request := plugin.parseHTTPRequest([]byte(requestData))
	
	if request == nil {
		t.Fatal("Expected request to be parsed, got nil")
	}
	
	if request.Method != "GET" {
		t.Errorf("Expected method 'GET', got %s", request.Method)
	}
	
	if request.URI != "/index.html" {
		t.Errorf("Expected URI '/index.html', got %s", request.URI)
	}
	
	if request.Version != "HTTP/1.1" {
		t.Errorf("Expected version 'HTTP/1.1', got %s", request.Version)
	}
	
	if request.Headers["Host"] != "example.com" {
		t.Errorf("Expected Host header 'example.com', got %s", request.Headers["Host"])
	}
	
	if request.Headers["User-Agent"] != "Mozilla/5.0" {
		t.Errorf("Expected User-Agent header 'Mozilla/5.0', got %s", request.Headers["User-Agent"])
	}
}

func TestParseHTTPResponse(t *testing.T) {
	plugin := NewWebPlugin()
	
	responseData := "HTTP/1.1 200 OK\r\n" +
		"Content-Type: text/html\r\n" +
		"Content-Length: 13\r\n" +
		"Server: nginx/1.18.0\r\n" +
		"\r\n" +
		"Hello, World!"
	
	response := plugin.parseHTTPResponse([]byte(responseData))
	
	if response == nil {
		t.Fatal("Expected response to be parsed, got nil")
	}
	
	if response.Version != "HTTP/1.1" {
		t.Errorf("Expected version 'HTTP/1.1', got %s", response.Version)
	}
	
	if response.StatusCode != 200 {
		t.Errorf("Expected status code 200, got %d", response.StatusCode)
	}
	
	if response.StatusText != "OK" {
		t.Errorf("Expected status text 'OK', got %s", response.StatusText)
	}
	
	if response.Headers["Content-Type"] != "text/html" {
		t.Errorf("Expected Content-Type header 'text/html', got %s", response.Headers["Content-Type"])
	}
	
	if response.Headers["Server"] != "nginx/1.18.0" {
		t.Errorf("Expected Server header 'nginx/1.18.0', got %s", response.Headers["Server"])
	}
	
	if string(response.Body) != "Hello, World!" {
		t.Errorf("Expected body 'Hello, World!', got %s", string(response.Body))
	}
}

func TestParseInvalidHTTPRequest(t *testing.T) {
	plugin := NewWebPlugin()
	
	// Test with invalid request data
	invalidData := "INVALID REQUEST DATA"
	request := plugin.parseHTTPRequest([]byte(invalidData))
	
	if request != nil {
		t.Error("Expected nil for invalid request data")
	}
	
	// Test with empty data
	request = plugin.parseHTTPRequest([]byte(""))
	if request != nil {
		t.Error("Expected nil for empty request data")
	}
}

func TestParseInvalidHTTPResponse(t *testing.T) {
	plugin := NewWebPlugin()
	
	// Test with invalid response data
	invalidData := "INVALID RESPONSE DATA"
	response := plugin.parseHTTPResponse([]byte(invalidData))
	
	if response != nil {
		t.Error("Expected nil for invalid response data")
	}
	
	// Test with empty data
	response = plugin.parseHTTPResponse([]byte(""))
	if response != nil {
		t.Error("Expected nil for empty response data")
	}
}

func TestWebPluginProcessConnection(t *testing.T) {
	plugin := NewWebPlugin()
	plugin.trackRequests = true
	plugin.trackResponses = true
	
	// Create a test connection
	srcIP := net.ParseIP("192.168.1.1")
	dstIP := net.ParseIP("192.168.1.2")
	conn := core.NewConnection(srcIP, 8080, dstIP, 80, "TCP")
	
	// Create client blob with HTTP request
	clientBlob := core.NewBlob("client")
	requestData := "GET /test HTTP/1.1\r\nHost: example.com\r\n\r\n"
	clientBlob.Data = []byte(requestData)
	conn.ClientBlob = clientBlob
	
	// Create server blob with HTTP response
	serverBlob := core.NewBlob("server")
	responseData := "HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nHello"
	serverBlob.Data = []byte(responseData)
	conn.ServerBlob = serverBlob
	
	// Process the connection
	err := plugin.ProcessConnection(conn)
	if err != nil {
		t.Fatalf("Failed to process connection: %v", err)
	}
	
	// Check that transaction was created
	if len(plugin.transactions) != 1 {
		t.Errorf("Expected 1 transaction, got %d", len(plugin.transactions))
	}
}

func TestHTTPRequestString(t *testing.T) {
	request := &HTTPRequest{
		Method:  "POST",
		URI:     "/api/data",
		Version: "HTTP/1.1",
		Headers: map[string]string{
			"Content-Type": "application/json",
			"Accept":       "application/json",
		},
		Body: []byte(`{"key": "value"}`),
	}
	
	str := request.String()
	
	if !strings.Contains(str, "POST") {
		t.Error("Expected string representation to contain method")
	}
	
	if !strings.Contains(str, "/api/data") {
		t.Error("Expected string representation to contain URI")
	}
	
	if !strings.Contains(str, "HTTP/1.1") {
		t.Error("Expected string representation to contain version")
	}
}

func TestHTTPResponseString(t *testing.T) {
	response := &HTTPResponse{
		Version:    "HTTP/1.1",
		StatusCode: 404,
		StatusText: "Not Found",
		Headers: map[string]string{
			"Content-Type": "text/html",
			"Server":       "Apache/2.4.41",
		},
		Body: []byte("<html><body>Not Found</body></html>"),
	}
	
	str := response.String()
	
	if !strings.Contains(str, "HTTP/1.1") {
		t.Error("Expected string representation to contain version")
	}
	
	if !strings.Contains(str, "404") {
		t.Error("Expected string representation to contain status code")
	}
	
	if !strings.Contains(str, "Not Found") {
		t.Error("Expected string representation to contain status text")
	}
}

func TestHTTPTransactionString(t *testing.T) {
	transaction := &HTTPTransaction{
		ID:        "test-123",
		Timestamp: time.Now(),
		SrcIP:     "192.168.1.1",
		DstIP:     "192.168.1.2",
		SrcPort:   8080,
		DstPort:   80,
		Request: &HTTPRequest{
			Method: "GET",
			URI:    "/test",
		},
		Response: &HTTPResponse{
			StatusCode: 200,
			StatusText: "OK",
		},
	}
	
	str := transaction.String()
	
	if !strings.Contains(str, "test-123") {
		t.Error("Expected string representation to contain transaction ID")
	}
	
	if !strings.Contains(str, "GET") {
		t.Error("Expected string representation to contain request method")
	}
	
	if !strings.Contains(str, "200") {
		t.Error("Expected string representation to contain response status")
	}
}

func BenchmarkParseHTTPRequest(b *testing.B) {
	plugin := NewWebPlugin()
	
	requestData := "GET /index.html HTTP/1.1\r\n" +
		"Host: example.com\r\n" +
		"User-Agent: Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36\r\n" +
		"Accept: text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8\r\n" +
		"Accept-Language: en-US,en;q=0.5\r\n" +
		"Accept-Encoding: gzip, deflate\r\n" +
		"Connection: keep-alive\r\n" +
		"\r\n"
	
	data := []byte(requestData)
	
	b.ResetTimer()
	
	for i := 0; i < b.N; i++ {
		plugin.parseHTTPRequest(data)
	}
}

func BenchmarkParseHTTPResponse(b *testing.B) {
	plugin := NewWebPlugin()
	
	responseData := "HTTP/1.1 200 OK\r\n" +
		"Date: Mon, 01 Jan 2024 00:00:00 GMT\r\n" +
		"Server: Apache/2.4.41 (Ubuntu)\r\n" +
		"Content-Type: text/html; charset=UTF-8\r\n" +
		"Content-Length: 1234\r\n" +
		"Connection: keep-alive\r\n" +
		"\r\n" +
		strings.Repeat("Hello, World! ", 100)
	
	data := []byte(responseData)
	
	b.ResetTimer()
	
	for i := 0; i < b.N; i++ {
		plugin.parseHTTPResponse(data)
	}
}