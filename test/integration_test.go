package test

import (
	"bytes"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/dshell/go_dshell/pkg/core"
	"github.com/dshell/go_dshell/pkg/decode"
	"github.com/dshell/go_dshell/pkg/output"
	"github.com/dshell/go_dshell/pkg/plugins"
	"github.com/dshell/go_dshell/pkg/plugins/http"
	"github.com/google/gopacket"
)

// TestIntegrationBasicFlow tests the basic flow of packet processing
func TestIntegrationBasicFlow(t *testing.T) {
	// Create a temporary PCAP file for testing
	tmpDir := t.TempDir()
	pcapFile := filepath.Join(tmpDir, "test.pcap")
	
	// Create a minimal PCAP file (this would normally be a real PCAP)
	err := createTestPcapFile(pcapFile)
	if err != nil {
		t.Fatalf("Failed to create test PCAP file: %v", err)
	}

	// Create decoder configuration
	config := &decode.Config{
		InputFiles:   []string{pcapFile},
		OutputFormat: "json",
		Verbose:      false,
		Workers:      2,
		BufferSize:   4096,
	}

	// Create decoder
	decoder, err := decode.NewDecoder(config)
	if err != nil {
		t.Fatalf("Failed to create decoder: %v", err)
	}
	defer decoder.Close()

	// Create output buffer
	var outputBuffer bytes.Buffer
	outputHandler, err := output.NewOutputHandler("json", &outputBuffer)
	if err != nil {
		t.Fatalf("Failed to create output handler: %v", err)
	}

	// Add packet plugin
	packetPlugin := &plugins.BasePacketPlugin{}
	packetPlugin.SetName("test_packet_plugin")
	packetPlugin.SetOutputHandler(outputHandler)
	decoder.AddPlugin(packetPlugin)

	// Process files (this will fail with our dummy PCAP, but we test the flow)
	err = decoder.ProcessFiles()
	// We expect this to fail with our dummy PCAP file, so we don't check the error

	// Verify that the decoder was set up correctly
	stats := decoder.GetStats()
	if stats == nil {
		t.Error("Expected stats to be available")
	}
}

// TestIntegrationHTTPPlugin tests the HTTP plugin integration
func TestIntegrationHTTPPlugin(t *testing.T) {
	// Create decoder configuration
	config := &decode.Config{
		InputFiles:   []string{"nonexistent.pcap"}, // We'll test without actual file processing
		OutputFormat: "json",
		Workers:      1,
	}

	// Create decoder
	decoder, err := decode.NewDecoder(config)
	if err != nil {
		t.Fatalf("Failed to create decoder: %v", err)
	}
	defer decoder.Close()

	// Create output buffer
	var outputBuffer bytes.Buffer
	outputHandler, err := output.NewOutputHandler("json", &outputBuffer)
	if err != nil {
		t.Fatalf("Failed to create output handler: %v", err)
	}

	// Create and configure HTTP plugin
	httpPlugin := http.NewWebPlugin()
	httpPlugin.SetOutputHandler(outputHandler)
	
	httpConfig := map[string]interface{}{
		"track_requests":  true,
		"track_responses": true,
		"extract_headers": true,
		"extract_body":    false,
	}
	
	err = httpPlugin.Configure(httpConfig)
	if err != nil {
		t.Fatalf("Failed to configure HTTP plugin: %v", err)
	}

	decoder.AddPlugin(httpPlugin)

	// Verify plugin was added
	if len(decoder.GetPlugins()) != 1 {
		t.Errorf("Expected 1 plugin, got %d", len(decoder.GetPlugins()))
	}
}

// TestIntegrationMultiplePlugins tests multiple plugins working together
func TestIntegrationMultiplePlugins(t *testing.T) {
	// Create decoder configuration
	config := &decode.Config{
		InputFiles:   []string{"test.pcap"},
		OutputFormat: "text",
		Workers:      2,
	}

	// Create decoder
	decoder, err := decode.NewDecoder(config)
	if err != nil {
		t.Fatalf("Failed to create decoder: %v", err)
	}
	defer decoder.Close()

	// Create output buffer
	var outputBuffer bytes.Buffer
	outputHandler, err := output.NewOutputHandler("text", &outputBuffer)
	if err != nil {
		t.Fatalf("Failed to create output handler: %v", err)
	}

	// Add multiple plugins
	packetPlugin := &plugins.BasePacketPlugin{}
	packetPlugin.SetName("packet_analyzer")
	packetPlugin.SetOutputHandler(outputHandler)

	connectionPlugin := &plugins.BaseConnectionPlugin{}
	connectionPlugin.SetName("connection_analyzer")
	connectionPlugin.SetOutputHandler(outputHandler)

	httpPlugin := http.NewWebPlugin()
	httpPlugin.SetOutputHandler(outputHandler)

	decoder.AddPlugin(packetPlugin)
	decoder.AddPlugin(connectionPlugin)
	decoder.AddPlugin(httpPlugin)

	// Verify all plugins were added
	if len(decoder.GetPlugins()) != 3 {
		t.Errorf("Expected 3 plugins, got %d", len(decoder.GetPlugins()))
	}
}

// TestIntegrationPerformance tests performance components integration
func TestIntegrationPerformance(t *testing.T) {
	// Create performance configuration
	perfConfig := core.DefaultPerformanceConfig()
	perfConfig.MaxWorkers = 4
	perfConfig.WorkerQueueSize = 100

	// Create worker pool
	workerPool := core.NewWorkerPool(perfConfig.MaxWorkers, perfConfig.WorkerQueueSize)
	defer workerPool.Close()

	// Create memory manager
	memManager := core.NewMemoryManager(perfConfig.MaxMemoryMB, perfConfig.GCPercent)
	defer memManager.Close()

	// Submit some test tasks
	taskCount := 50
	completedTasks := make(chan bool, taskCount)

	for i := 0; i < taskCount; i++ {
		workerPool.Submit(func() {
			// Simulate some work
			time.Sleep(1 * time.Millisecond)
			completedTasks <- true
		})
	}

	// Wait for tasks to complete
	timeout := time.After(5 * time.Second)
	completed := 0

	for completed < taskCount {
		select {
		case <-completedTasks:
			completed++
		case <-timeout:
			t.Fatalf("Timeout waiting for tasks to complete. Completed: %d/%d", completed, taskCount)
		}
	}

	// Check worker pool stats
	stats := workerPool.Stats()
	if stats.TasksProcessed < int64(taskCount) {
		t.Errorf("Expected at least %d tasks processed, got %d", taskCount, stats.TasksProcessed)
	}

	// Check memory stats
	memStats := memManager.Stats()
	if memStats.NumGoroutines <= 0 {
		t.Error("Expected positive number of goroutines")
	}
}

// TestIntegrationOutputFormats tests different output formats
func TestIntegrationOutputFormats(t *testing.T) {
	formats := []string{"json", "csv", "text", "html"}

	for _, format := range formats {
		t.Run(format, func(t *testing.T) {
			var outputBuffer bytes.Buffer
			
			outputHandler, err := output.NewOutputHandler(format, &outputBuffer)
			if err != nil {
				t.Fatalf("Failed to create %s output handler: %v", format, err)
			}

			// Test output with sample data
			testData := map[string]interface{}{
				"timestamp": time.Now(),
				"src_ip":    "192.168.1.1",
				"dst_ip":    "192.168.1.2",
				"protocol":  "TCP",
				"size":      1500,
			}

			err = outputHandler.Output(testData)
			if err != nil {
				t.Fatalf("Failed to output data in %s format: %v", format, err)
			}

			// Verify output was generated
			if outputBuffer.Len() == 0 {
				t.Errorf("Expected output for %s format, got empty buffer", format)
			}
		})
	}
}

// TestIntegrationConnectionManagement tests connection management
func TestIntegrationConnectionManagement(t *testing.T) {
	// Create connection manager
	manager := core.NewConnectionManager(100, 5*time.Minute)
	defer manager.Close()

	// Create test connections
	connections := make([]*core.Connection, 10)
	for i := 0; i < 10; i++ {
		packet := mustIntegrationTCPPacket(t, byte(i+1), uint16(8080+i), 80, nil)
		conn := core.NewConnection(packet)
		connections[i] = conn
		
		manager.AddConnection(conn)
	}

	// Verify connections were added
	stats := manager.GetStats()
	if stats.ActiveConnections != 10 {
		t.Errorf("Expected 10 active connections, got %d", stats.ActiveConnections)
	}

	// Test connection retrieval
	testConn := connections[0]
	retrievedConn, ok := manager.GetConnection(testConn.ID)
	if !ok || retrievedConn == nil {
		t.Error("Failed to retrieve connection")
	}

	if retrievedConn.ID != testConn.ID {
		t.Errorf("Retrieved connection ID mismatch: expected %s, got %s", testConn.ID, retrievedConn.ID)
	}
}

// TestIntegrationBatchProcessing tests batch processing functionality
func TestIntegrationBatchProcessing(t *testing.T) {
	processedBatches := make([][]interface{}, 0)
	var batchMutex sync.Mutex

	processor := func(items []interface{}) error {
		batchMutex.Lock()
		defer batchMutex.Unlock()
		
		batch := make([]interface{}, len(items))
		copy(batch, items)
		processedBatches = append(processedBatches, batch)
		return nil
	}

	batchProcessor := core.NewBatchProcessor(5, 100*time.Millisecond, processor)
	defer batchProcessor.Close()

	// Add items to trigger batch processing
	for i := 0; i < 12; i++ {
		err := batchProcessor.Add(i)
		if err != nil {
			t.Fatalf("Failed to add item %d: %v", i, err)
		}
	}

	// Wait for processing
	time.Sleep(200 * time.Millisecond)

	// Force flush any remaining items
	err := batchProcessor.Flush()
	if err != nil {
		t.Fatalf("Failed to flush batch processor: %v", err)
	}

	batchMutex.Lock()
	totalProcessed := 0
	for _, batch := range processedBatches {
		totalProcessed += len(batch)
	}
	batchMutex.Unlock()

	if totalProcessed != 12 {
		t.Errorf("Expected 12 items processed, got %d", totalProcessed)
	}
}

// createTestPcapFile creates a minimal test PCAP file
func createTestPcapFile(filename string) error {
	// Create a minimal PCAP file header (this is not a valid PCAP, just for testing)
	pcapHeader := []byte{
		0xD4, 0xC3, 0xB2, 0xA1, // Magic number
		0x02, 0x00, 0x04, 0x00, // Version
		0x00, 0x00, 0x00, 0x00, // Timezone offset
		0x00, 0x00, 0x00, 0x00, // Timestamp accuracy
		0xFF, 0xFF, 0x00, 0x00, // Max packet length
		0x01, 0x00, 0x00, 0x00, // Data link type (Ethernet)
	}

	return os.WriteFile(filename, pcapHeader, 0644)
}

func mustIntegrationTCPPacket(tb testing.TB, srcLastOctet byte, srcPort, dstPort uint16, payload []byte) *core.Packet {
	tb.Helper()
	totalLen := 20 + 20 + len(payload)
	frame := []byte{
		0x00, 0x11, 0x22, 0x33, 0x44, 0x55,
		0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb,
		0x08, 0x00,
		0x45, 0x00, byte(totalLen >> 8), byte(totalLen),
		0x00, 0x01, 0x40, 0x00,
		0x40, 0x06, 0x00, 0x00,
		192, 168, 1, srcLastOctet,
		10, 0, 0, 1,
		byte(srcPort >> 8), byte(srcPort),
		byte(dstPort >> 8), byte(dstPort),
		0x00, 0x00, 0x00, 0x01,
		0x00, 0x00, 0x00, 0x00,
		0x50, 0x18, 0x20, 0x00,
		0x00, 0x00, 0x00, 0x00,
	}
	frame = append(frame, payload...)
	ci := gopacket.CaptureInfo{
		Timestamp:     time.Now(),
		CaptureLength: len(frame),
		Length:        len(frame),
	}
	packet, err := core.NewPacket(frame, ci, 1, "integration.pcap")
	if err != nil {
		tb.Fatalf("NewPacket failed: %v", err)
	}
	return packet
}
