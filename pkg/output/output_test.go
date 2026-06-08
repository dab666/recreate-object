package output

import (
	"bytes"
	"strings"
	"testing"
	"time"
)

func TestNewOutputHandler(t *testing.T) {
	tests := []struct {
		format string
		hasErr bool
	}{
		{"json", false},
		{"csv", false},
		{"text", false},
		{"html", false},
		{"alert", false},
		{"invalid", true},
	}

	for _, tt := range tests {
		t.Run(tt.format, func(t *testing.T) {
			var buf bytes.Buffer
			handler, err := NewOutputHandler(tt.format, &buf)
			
			if (err != nil) != tt.hasErr {
				t.Errorf("NewOutputHandler(%s) error = %v, hasErr %v", tt.format, err, tt.hasErr)
				return
			}
			
			if !tt.hasErr && handler == nil {
				t.Errorf("NewOutputHandler(%s) returned nil handler", tt.format)
			}
		})
	}
}

func TestJSONOutput(t *testing.T) {
	var buf bytes.Buffer
	handler, err := NewOutputHandler("json", &buf)
	if err != nil {
		t.Fatalf("Failed to create JSON handler: %v", err)
	}

	testData := map[string]interface{}{
		"timestamp": time.Date(2023, 1, 1, 12, 0, 0, 0, time.UTC),
		"src_ip":    "192.168.1.1",
		"dst_ip":    "192.168.1.2",
		"protocol":  "TCP",
		"size":      1500,
		"data":      []byte("test data"),
	}

	err = handler.Output(testData)
	if err != nil {
		t.Fatalf("JSON output failed: %v", err)
	}

	output := buf.String()
	if output == "" {
		t.Error("JSON output is empty")
	}

	// Check that output contains expected fields
	expectedFields := []string{"timestamp", "src_ip", "dst_ip", "protocol", "size"}
	for _, field := range expectedFields {
		if !strings.Contains(output, field) {
			t.Errorf("JSON output missing field: %s", field)
		}
	}
}

func TestCSVOutput(t *testing.T) {
	var buf bytes.Buffer
	handler, err := NewOutputHandler("csv", &buf)
	if err != nil {
		t.Fatalf("Failed to create CSV handler: %v", err)
	}

	testData := map[string]interface{}{
		"timestamp": time.Date(2023, 1, 1, 12, 0, 0, 0, time.UTC),
		"src_ip":    "192.168.1.1",
		"dst_ip":    "192.168.1.2",
		"protocol":  "TCP",
		"size":      1500,
	}

	err = handler.Output(testData)
	if err != nil {
		t.Fatalf("CSV output failed: %v", err)
	}

	output := buf.String()
	if output == "" {
		t.Error("CSV output is empty")
	}

	// Check CSV format (should contain commas)
	if !strings.Contains(output, ",") {
		t.Error("CSV output doesn't contain commas")
	}
}

func TestTextOutput(t *testing.T) {
	var buf bytes.Buffer
	handler, err := NewOutputHandler("text", &buf)
	if err != nil {
		t.Fatalf("Failed to create text handler: %v", err)
	}

	testData := map[string]interface{}{
		"timestamp": time.Date(2023, 1, 1, 12, 0, 0, 0, time.UTC),
		"src_ip":    "192.168.1.1",
		"dst_ip":    "192.168.1.2",
		"protocol":  "TCP",
		"size":      1500,
	}

	err = handler.Output(testData)
	if err != nil {
		t.Fatalf("Text output failed: %v", err)
	}

	output := buf.String()
	if output == "" {
		t.Error("Text output is empty")
	}

	// Check that output contains expected values
	expectedValues := []string{"192.168.1.1", "192.168.1.2", "TCP", "1500"}
	for _, value := range expectedValues {
		if !strings.Contains(output, value) {
			t.Errorf("Text output missing value: %s", value)
		}
	}
}

func TestHTMLOutput(t *testing.T) {
	var buf bytes.Buffer
	handler, err := NewOutputHandler("html", &buf)
	if err != nil {
		t.Fatalf("Failed to create HTML handler: %v", err)
	}

	testData := map[string]interface{}{
		"timestamp": time.Date(2023, 1, 1, 12, 0, 0, 0, time.UTC),
		"src_ip":    "192.168.1.1",
		"dst_ip":    "192.168.1.2",
		"protocol":  "TCP",
		"size":      1500,
	}

	err = handler.Output(testData)
	if err != nil {
		t.Fatalf("HTML output failed: %v", err)
	}

	output := buf.String()
	if output == "" {
		t.Error("HTML output is empty")
	}

	// Check HTML format
	expectedTags := []string{"<tr>", "<td>", "</td>", "</tr>"}
	for _, tag := range expectedTags {
		if !strings.Contains(output, tag) {
			t.Errorf("HTML output missing tag: %s", tag)
		}
	}
}

func TestAlertOutput(t *testing.T) {
	var buf bytes.Buffer
	handler, err := NewOutputHandler("alert", &buf)
	if err != nil {
		t.Fatalf("Failed to create alert handler: %v", err)
	}

	testData := map[string]interface{}{
		"timestamp": time.Date(2023, 1, 1, 12, 0, 0, 0, time.UTC),
		"src_ip":    "192.168.1.1",
		"dst_ip":    "192.168.1.2",
		"protocol":  "TCP",
		"severity":  "HIGH",
		"message":   "Suspicious activity detected",
	}

	err = handler.Output(testData)
	if err != nil {
		t.Fatalf("Alert output failed: %v", err)
	}

	output := buf.String()
	if output == "" {
		t.Error("Alert output is empty")
	}

	// Check alert format
	if !strings.Contains(output, "ALERT") {
		t.Error("Alert output missing ALERT keyword")
	}

	if !strings.Contains(output, "HIGH") {
		t.Error("Alert output missing severity")
	}

	if !strings.Contains(output, "Suspicious activity detected") {
		t.Error("Alert output missing message")
	}
}

func TestMultipleOutputs(t *testing.T) {
	var buf bytes.Buffer
	handler, err := NewOutputHandler("json", &buf)
	if err != nil {
		t.Fatalf("Failed to create JSON handler: %v", err)
	}

	// Output multiple records
	for i := 0; i < 3; i++ {
		testData := map[string]interface{}{
			"id":        i,
			"timestamp": time.Now(),
			"message":   "Test message",
		}

		err = handler.Output(testData)
		if err != nil {
			t.Fatalf("Output %d failed: %v", i, err)
		}
	}

	output := buf.String()
	if output == "" {
		t.Error("Multiple outputs resulted in empty buffer")
	}

	// Count number of JSON objects (should be 3)
	lines := strings.Split(strings.TrimSpace(output), "\n")
	if len(lines) != 3 {
		t.Errorf("Expected 3 output lines, got %d", len(lines))
	}
}

func TestOutputWithNilData(t *testing.T) {
	var buf bytes.Buffer
	handler, err := NewOutputHandler("json", &buf)
	if err != nil {
		t.Fatalf("Failed to create JSON handler: %v", err)
	}

	err = handler.Output(nil)
	if err == nil {
		t.Error("Expected error when outputting nil data")
	}
}

func TestOutputWithEmptyData(t *testing.T) {
	var buf bytes.Buffer
	handler, err := NewOutputHandler("json", &buf)
	if err != nil {
		t.Fatalf("Failed to create JSON handler: %v", err)
	}

	err = handler.Output(map[string]interface{}{})
	if err != nil {
		t.Fatalf("Failed to output empty data: %v", err)
	}

	output := buf.String()
	if output == "" {
		t.Error("Empty data output resulted in empty buffer")
	}
}

func TestOutputWithComplexData(t *testing.T) {
	var buf bytes.Buffer
	handler, err := NewOutputHandler("json", &buf)
	if err != nil {
		t.Fatalf("Failed to create JSON handler: %v", err)
	}

	complexData := map[string]interface{}{
		"timestamp": time.Now(),
		"nested": map[string]interface{}{
			"level1": map[string]interface{}{
				"level2": "deep value",
			},
		},
		"array":  []string{"item1", "item2", "item3"},
		"number": 42.5,
		"bool":   true,
		"null":   nil,
	}

	err = handler.Output(complexData)
	if err != nil {
		t.Fatalf("Failed to output complex data: %v", err)
	}

	output := buf.String()
	if output == "" {
		t.Error("Complex data output resulted in empty buffer")
	}
}

func TestFormatTimestamp(t *testing.T) {
	testTime := time.Date(2023, 1, 1, 12, 0, 0, 0, time.UTC)
	
	tests := []struct {
		input    interface{}
		expected string
	}{
		{testTime, "2023-01-01T12:00:00Z"},
		{"not a time", "not a time"},
		{123, "123"},
		{nil, "<nil>"},
	}

	for _, tt := range tests {
		t.Run("", func(t *testing.T) {
			result := formatTimestamp(tt.input)
			if result != tt.expected {
				t.Errorf("formatTimestamp(%v) = %s, expected %s", tt.input, result, tt.expected)
			}
		})
	}
}

func TestFormatBytes(t *testing.T) {
	tests := []struct {
		input    interface{}
		expected string
	}{
		{[]byte("hello"), "68656c6c6f"},
		{[]byte{0x01, 0x02, 0x03}, "010203"},
		{"not bytes", "not bytes"},
		{123, "123"},
		{nil, "<nil>"},
	}

	for _, tt := range tests {
		t.Run("", func(t *testing.T) {
			result := formatBytes(tt.input)
			if result != tt.expected {
				t.Errorf("formatBytes(%v) = %s, expected %s", tt.input, result, tt.expected)
			}
		})
	}
}

// Benchmark tests
func BenchmarkJSONOutput(b *testing.B) {
	var buf bytes.Buffer
	handler, _ := NewOutputHandler("json", &buf)
	
	testData := map[string]interface{}{
		"timestamp": time.Now(),
		"src_ip":    "192.168.1.1",
		"dst_ip":    "192.168.1.2",
		"protocol":  "TCP",
		"size":      1500,
	}

	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		buf.Reset()
		handler.Output(testData)
	}
}

func BenchmarkCSVOutput(b *testing.B) {
	var buf bytes.Buffer
	handler, _ := NewOutputHandler("csv", &buf)
	
	testData := map[string]interface{}{
		"timestamp": time.Now(),
		"src_ip":    "192.168.1.1",
		"dst_ip":    "192.168.1.2",
		"protocol":  "TCP",
		"size":      1500,
	}

	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		buf.Reset()
		handler.Output(testData)
	}
}

func BenchmarkTextOutput(b *testing.B) {
	var buf bytes.Buffer
	handler, _ := NewOutputHandler("text", &buf)
	
	testData := map[string]interface{}{
		"timestamp": time.Now(),
		"src_ip":    "192.168.1.1",
		"dst_ip":    "192.168.1.2",
		"protocol":  "TCP",
		"size":      1500,
	}

	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		buf.Reset()
		handler.Output(testData)
	}
}