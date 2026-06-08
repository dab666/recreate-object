package main

import (
	"fmt"
	"log"
	"os"
	"time"

	"github.com/dshell/go_dshell/pkg/core"
	"github.com/dshell/go_dshell/pkg/decode"
	"github.com/dshell/go_dshell/pkg/output"
	"github.com/dshell/go_dshell/pkg/plugins"
	"github.com/dshell/go_dshell/pkg/plugins/http"
)

func main() {
	// Example 1: Basic PCAP file analysis
	fmt.Println("=== Example 1: Basic PCAP Analysis ===")
	basicPcapAnalysis()

	// Example 2: HTTP traffic analysis
	fmt.Println("\n=== Example 2: HTTP Traffic Analysis ===")
	httpTrafficAnalysis()

	// Example 3: Custom plugin usage
	fmt.Println("\n=== Example 3: Custom Plugin Usage ===")
	customPluginUsage()

	// Example 4: Performance monitoring
	fmt.Println("\n=== Example 4: Performance Monitoring ===")
	performanceMonitoring()
}

// basicPcapAnalysis demonstrates basic PCAP file analysis
func basicPcapAnalysis() {
	// Create decoder configuration
	config := &decode.Config{
		InputFiles:    []string{"sample.pcap"},
		OutputFormat:  "json",
		Verbose:       true,
		MaxPackets:    1000,
		Workers:       4,
		BufferSize:    65536,
	}

	// Create decoder
	decoder, err := decode.NewDecoder(config)
	if err != nil {
		log.Printf("Failed to create decoder: %v", err)
		return
	}
	defer decoder.Close()

	// Create output handler
	outputHandler, err := output.NewOutputHandler("json", os.Stdout)
	if err != nil {
		log.Printf("Failed to create output handler: %v", err)
		return
	}

	// Add basic packet plugin
	packetPlugin := &plugins.BasePacketPlugin{}
	packetPlugin.SetName("packet_analyzer")
	packetPlugin.SetDescription("Basic packet analysis")
	packetPlugin.SetOutputHandler(outputHandler)

	decoder.AddPlugin(packetPlugin)

	// Process files
	err = decoder.ProcessFiles()
	if err != nil {
		log.Printf("Failed to process files: %v", err)
		return
	}

	// Print statistics
	stats := decoder.GetStats()
	fmt.Printf("Processed %d packets in %v\n", stats.PacketsProcessed, stats.ProcessingTime)
}

// httpTrafficAnalysis demonstrates HTTP traffic analysis
func httpTrafficAnalysis() {
	// Create decoder configuration
	config := &decode.Config{
		InputFiles:   []string{"http_traffic.pcap"},
		OutputFormat: "json",
		Verbose:      true,
		Workers:      2,
	}

	// Create decoder
	decoder, err := decode.NewDecoder(config)
	if err != nil {
		log.Printf("Failed to create decoder: %v", err)
		return
	}
	defer decoder.Close()

	// Create output handler
	outputHandler, err := output.NewOutputHandler("json", os.Stdout)
	if err != nil {
		log.Printf("Failed to create output handler: %v", err)
		return
	}

	// Create HTTP plugin
	httpPlugin := http.NewWebPlugin()
	httpPlugin.SetOutputHandler(outputHandler)

	// Configure HTTP plugin
	httpConfig := map[string]interface{}{
		"track_requests":  true,
		"track_responses": true,
		"extract_headers": true,
		"extract_body":    false,
	}
	httpPlugin.Configure(httpConfig)

	decoder.AddPlugin(httpPlugin)

	// Process files
	err = decoder.ProcessFiles()
	if err != nil {
		log.Printf("Failed to process files: %v", err)
		return
	}

	// Print HTTP statistics
	stats := decoder.GetStats()
	fmt.Printf("Analyzed %d HTTP connections\n", stats.ConnectionsProcessed)
}

// customPluginUsage demonstrates custom plugin creation and usage
func customPluginUsage() {
	// Create a custom packet plugin
	customPlugin := &CustomPacketPlugin{
		BasePacketPlugin: &plugins.BasePacketPlugin{},
		packetCount:      0,
	}
	customPlugin.SetName("custom_analyzer")
	customPlugin.SetDescription("Custom packet analyzer")

	// Create decoder configuration
	config := &decode.Config{
		InputFiles:   []string{"sample.pcap"},
		OutputFormat: "text",
		Verbose:      true,
	}

	// Create decoder
	decoder, err := decode.NewDecoder(config)
	if err != nil {
		log.Printf("Failed to create decoder: %v", err)
		return
	}
	defer decoder.Close()

	// Create output handler
	outputHandler, err := output.NewOutputHandler("text", os.Stdout)
	if err != nil {
		log.Printf("Failed to create output handler: %v", err)
		return
	}

	customPlugin.SetOutputHandler(outputHandler)
	decoder.AddPlugin(customPlugin)

	// Process files
	err = decoder.ProcessFiles()
	if err != nil {
		log.Printf("Failed to process files: %v", err)
		return
	}

	fmt.Printf("Custom plugin processed %d packets\n", customPlugin.packetCount)
}

// performanceMonitoring demonstrates performance monitoring
func performanceMonitoring() {
	// Create performance configuration
	perfConfig := core.DefaultPerformanceConfig()
	perfConfig.MaxWorkers = 8
	perfConfig.WorkerQueueSize = 2000

	// Create worker pool
	workerPool := core.NewWorkerPool(perfConfig.MaxWorkers, perfConfig.WorkerQueueSize)
	defer workerPool.Close()

	// Create memory manager
	memManager := core.NewMemoryManager(perfConfig.MaxMemoryMB, perfConfig.GCPercent)
	defer memManager.Close()

	// Simulate some work
	for i := 0; i < 1000; i++ {
		workerPool.Submit(func() {
			// Simulate packet processing
			time.Sleep(1 * time.Millisecond)
		})
	}

	// Wait a bit for processing
	time.Sleep(2 * time.Second)

	// Print performance statistics
	workerStats := workerPool.Stats()
	memStats := memManager.Stats()

	fmt.Printf("Worker Pool Stats:\n")
	fmt.Printf("  Tasks Processed: %d\n", workerStats.TasksProcessed)
	fmt.Printf("  Tasks Queued: %d\n", workerStats.TasksQueued)
	fmt.Printf("  Average Task Time: %v\n", time.Duration(workerStats.AverageTaskTime))

	fmt.Printf("Memory Stats:\n")
	fmt.Printf("  Allocated: %.2f MB\n", float64(memStats.AllocatedBytes)/1024/1024)
	fmt.Printf("  System: %.2f MB\n", float64(memStats.SystemBytes)/1024/1024)
	fmt.Printf("  GC Runs: %d\n", memStats.GCRuns)
	fmt.Printf("  Goroutines: %d\n", memStats.NumGoroutines)
}

// CustomPacketPlugin is an example of a custom packet plugin
type CustomPacketPlugin struct {
	*plugins.BasePacketPlugin
	packetCount int
}

// ProcessPacket processes a packet
func (p *CustomPacketPlugin) ProcessPacket(packet *core.Packet) error {
	p.packetCount++

	// Custom analysis logic
	if packet.Protocol() == "TCP" {
		output := map[string]interface{}{
			"timestamp": packet.Timestamp,
			"src_ip":    packet.SrcIP().String(),
			"dst_ip":    packet.DstIP().String(),
			"src_port":  packet.SrcPort(),
			"dst_port":  packet.DstPort(),
			"size":      packet.Length,
			"protocol":  packet.Protocol(),
			"custom":    "TCP packet detected",
		}

		if p.GetOutputHandler() != nil {
			return p.GetOutputHandler().Output(output)
		}
	}

	return nil
}

// GetStats returns plugin statistics
func (p *CustomPacketPlugin) GetStats() map[string]interface{} {
	stats := p.BasePacketPlugin.GetStats()
	return map[string]interface{}{
		"packets_processed":     p.packetCount,
		"base_packets":          stats.PacketsProcessed,
		"base_connections":      stats.ConnectionsProcessed,
		"base_alerts_generated": stats.AlertsGenerated,
	}
}
