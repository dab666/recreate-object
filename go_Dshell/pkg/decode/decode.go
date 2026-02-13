package decode

// 文件级别注释：
// 本文件实现数据包解码器 Decoder，负责输入读取、网络层解析、插件链处理与输出。
// 更新：适配新的输出处理器构造签名（writer 参数），保持向后兼容。
import (
    "compress/gzip"
    "context"
    "fmt"
    "io"
		"log"
		"os"
		"path/filepath"
		"strings"
		"sync"
		"time"

	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
	"github.com/google/gopacket/pcap"
	"github.com/google/gopacket/pcapgo"

    "github.com/dshell/go_dshell/pkg/core"
    "github.com/dshell/go_dshell/pkg/output"
)

// Decoder handles packet processing and plugin management
type Decoder struct {
	plugins       []core.Plugin
	pluginChain   *core.PluginChain
	outputHandler output.OutputHandler
	config        *Config
	stats         *Statistics
	ctx           context.Context
	cancel        context.CancelFunc
	wg            sync.WaitGroup
}

// Config holds decoder configuration
type Config struct {
	InputFiles      []string
	Interface       string
	BPFFilter       string
	OutputFormat    string
	OutputFile      string
	MaxPackets      int
	Timeout         time.Duration
	BufferSize      int
	Workers         int
	Verbose         bool
	PluginArgs      map[string]interface{}
	NoPromiscuous   bool
	SnapLen         int
	ReadTimeout     time.Duration
}

// Statistics tracks processing statistics
type Statistics struct {
    PacketsProcessed uint64
    PacketsDropped   uint64
    ConnectionsTotal uint64
    ConnectionsActive uint64
    BytesProcessed   uint64
    StartTime        time.Time
    EndTime          time.Time
    mutex            sync.RWMutex
}

// NewDecoder creates a new decoder instance
func NewDecoder(config *Config) (*Decoder, error) {
	if config == nil {
		config = &Config{
			OutputFormat: "default",
			BufferSize:   1000,
			Workers:      4,
			SnapLen:      65536,
			ReadTimeout:  time.Second,
		}
	}

	ctx, cancel := context.WithCancel(context.Background())

    // Create output handler（writer 传 nil，后续如需写文件由 SetWriter 设置）
    outputHandler, err := output.NewOutputHandler(config.OutputFormat, nil)
    if err != nil {
        cancel()
        return nil, fmt.Errorf("failed to create output handler: %v", err)
    }

	// Set output file if specified
	if config.OutputFile != "" {
		file, err := os.Create(config.OutputFile)
		if err != nil {
			cancel()
			return nil, fmt.Errorf("failed to create output file: %v", err)
		}
		outputHandler.SetWriter(file)
	}

	decoder := &Decoder{
		plugins:       make([]core.Plugin, 0),
		pluginChain:   core.NewPluginChain(),
		outputHandler: outputHandler,
		config:        config,
		stats: &Statistics{
			StartTime: time.Now(),
		},
		ctx:    ctx,
		cancel: cancel,
	}

	return decoder, nil
}

// AddPlugin adds a plugin to the decoder
func (d *Decoder) AddPlugin(plugin core.Plugin) {
	d.plugins = append(d.plugins, plugin)
	d.pluginChain.AddPlugin(plugin)
}

// SetOutputHandler sets the output handler
func (d *Decoder) SetOutputHandler(handler output.OutputHandler) {
	d.outputHandler = handler
}

// ProcessFiles processes multiple input files
func (d *Decoder) ProcessFiles(files []string) error {
	for _, file := range files {
		if err := d.ProcessFile(file); err != nil {
			return fmt.Errorf("failed to process file %s: %v", file, err)
		}
	}
	return nil
}

// ProcessFile processes a single PCAP file
func (d *Decoder) ProcessFile(filename string) error {
	// Check if file is compressed
	if strings.HasSuffix(filename, ".gz") {
		return d.processCompressedFile(filename)
	}

	file, err := os.Open(filename)
	if err != nil {
		return fmt.Errorf("failed to open file: %v", err)
	}
	defer file.Close()

	// Try to open as PCAP
	handle, err := pcapgo.NewReader(file)
	if err != nil {
		return fmt.Errorf("failed to create PCAP reader: %v", err)
	}

	return d.processPacketSource(handle, filename)
}

// processCompressedFile handles gzip compressed PCAP files
func (d *Decoder) processCompressedFile(filename string) error {
	file, err := os.Open(filename)
	if err != nil {
		return fmt.Errorf("failed to open compressed file: %v", err)
	}
	defer file.Close()

	gzReader, err := gzip.NewReader(file)
	if err != nil {
		return fmt.Errorf("failed to create gzip reader: %v", err)
	}
	defer gzReader.Close()

	handle, err := pcapgo.NewReader(gzReader)
	if err != nil {
		return fmt.Errorf("failed to create PCAP reader for compressed file: %v", err)
	}

	return d.processPacketSource(handle, filename)
}

// ProcessInterface captures packets from a network interface
func (d *Decoder) ProcessInterface(interfaceName string) error {
	handle, err := pcap.OpenLive(interfaceName, int32(d.config.SnapLen), !d.config.NoPromiscuous, d.config.ReadTimeout)
	if err != nil {
		return fmt.Errorf("failed to open interface %s: %v", interfaceName, err)
	}
	defer handle.Close()

	// Set BPF filter if specified
	if d.config.BPFFilter != "" {
		if err := handle.SetBPFFilter(d.config.BPFFilter); err != nil {
			return fmt.Errorf("failed to set BPF filter: %v", err)
		}
	}

	return d.processPacketSource(handle, interfaceName)
}

// processPacketSource processes packets from any packet source
func (d *Decoder) processPacketSource(source gopacket.PacketDataSource, sourceName string) error {
    packetSource := gopacket.NewPacketSource(source, layers.LayerTypeEthernet)
    packetChan := packetSource.Packets()

    // Create worker pool carrying parsed core.Packet
    packetQueue := make(chan *core.Packet, d.config.BufferSize)

    // Start workers
    for i := 0; i < d.config.Workers; i++ {
        d.wg.Add(1)
        go d.packetWorker(packetQueue)
    }

    // Process packets
    packetCount := 0
    frame := 0
    for {
        select {
        case gpkt, ok := <-packetChan:
            if !ok {
                // Channel closed, we're done
                close(packetQueue)
                d.wg.Wait()
                return nil
            }

            // Check max packets limit
            if d.config.MaxPackets > 0 && packetCount >= d.config.MaxPackets {
                close(packetQueue)
                d.wg.Wait()
                return nil
            }

            // Convert to core.Packet immediately
            frame++
            ci := gpkt.Metadata().CaptureInfo
            corePkt, err := core.NewPacket(gpkt.Data(), ci, frame, sourceName)
            if err != nil {
                if d.config.Verbose {
                    log.Printf("Error creating core packet: %v", err)
                }
                d.updateStats(func(s *Statistics) { s.PacketsDropped++ })
                continue
            }

            // Send packet to worker pool
            select {
            case packetQueue <- corePkt:
                packetCount++
            case <-d.ctx.Done():
                close(packetQueue)
                d.wg.Wait()
                return d.ctx.Err()
            }

        case <-d.ctx.Done():
            close(packetQueue)
            d.wg.Wait()
            return d.ctx.Err()
        }
    }
}

// packetWorker processes packets in a worker goroutine
func (d *Decoder) packetWorker(packetQueue <-chan *core.Packet) {
    defer d.wg.Done()
    for packet := range packetQueue {
        if err := d.pluginChain.ProcessPacket(packet); err != nil {
            if d.config.Verbose {
                log.Printf("Error processing packet: %v", err)
            }
            d.applyStats(func(s *Statistics) {
                s.PacketsDropped++
            })
        } else {
            d.applyStats(func(s *Statistics) {
                s.PacketsProcessed++
                s.BytesProcessed += uint64(packet.Length)
            })
        }
    }
}

// applyStats safely updates statistics (internal helper)
func (d *Decoder) applyStats(updateFunc func(*Statistics)) {
    d.stats.mutex.Lock()
    defer d.stats.mutex.Unlock()
    updateFunc(d.stats)
}

// GetStatistics returns current processing statistics
func (d *Decoder) GetStatistics() Statistics {
    d.stats.mutex.RLock()
    defer d.stats.mutex.RUnlock()
    stats := *d.stats
    stats.EndTime = time.Now()
    return stats
}

// PrintStatistics prints processing statistics
func (d *Decoder) PrintStatistics() {
    stats := d.GetStatistics()
    duration := stats.EndTime.Sub(stats.StartTime)
    
    fmt.Printf("\n=== Processing Statistics ===\n")
    fmt.Printf("Packets Processed: %d\n", stats.PacketsProcessed)
    fmt.Printf("Packets Dropped: %d\n", stats.PacketsDropped)
    fmt.Printf("Bytes Processed: %d\n", stats.BytesProcessed)
    fmt.Printf("Processing Time: %v\n", duration)
    
    if duration > 0 {
        pps := float64(stats.PacketsProcessed) / duration.Seconds()
        bps := float64(stats.BytesProcessed) / duration.Seconds()
        fmt.Printf("Packets/sec: %.2f\n", pps)
        fmt.Printf("Bytes/sec: %.2f\n", bps)
    }
}

// Stop gracefully stops the decoder
func (d *Decoder) Stop() {
	d.cancel()
}

// Close cleans up resources
func (d *Decoder) Close() error {
	d.cancel()
	d.wg.Wait()
	
	if d.outputHandler != nil {
		if err := d.outputHandler.Flush(); err != nil {
			return err
		}
		return d.outputHandler.Close()
	}
	
	return nil
}

// ListInterfaces returns available network interfaces
func ListInterfaces() ([]string, error) {
    devices, err := pcap.FindAllDevs()
    if err != nil {
        return nil, err
    }
    
    var interfaces []string
    for _, device := range devices {
        interfaces = append(interfaces, device.Name)
    }
    
    return interfaces, nil
}

// ValidateFile checks if a file is a valid PCAP file
func ValidateFile(filename string) error {
    file, err := os.Open(filename)
    if err != nil {
        return err
    }
    defer file.Close()

    // Prepare reader (handle gzip if needed)
    var reader io.Reader = file
    if strings.HasSuffix(filename, ".gz") {
        gzReader, err := gzip.NewReader(file)
        if err != nil {
            return fmt.Errorf("invalid gzip file: %v", err)
        }
        defer gzReader.Close()
        reader = gzReader
    }

    // Try to read PCAP header
    _, err = pcapgo.NewReader(reader)
    if err != nil {
        return fmt.Errorf("invalid PCAP file: %v", err)
    }

    return nil
}

// GetFileInfo returns information about a PCAP file
func GetFileInfo(filename string) (map[string]interface{}, error) {
    info := make(map[string]interface{})
	
	// Get file stats
	stat, err := os.Stat(filename)
	if err != nil {
		return nil, err
	}
	
    info["filename"] = filename
    info["size"] = stat.Size()
    info["modified"] = stat.ModTime()
    info["compressed"] = strings.HasSuffix(filename, ".gz")
	
	// Try to get packet count (this is expensive for large files)
	file, err := os.Open(filename)
	if err != nil {
    return info, nil
}

// --- Compatibility helpers for tests ---
// 函数级别注释：
// 以下函数为测试兼容性添加的包装/辅助，匹配旧版测试的期望签名。

// processPacket processes a single packet through the plugin chain and updates stats.
// 兼容旧测试：直接处理单个数据包并累加统计。
func (d *Decoder) processPacket(packet *core.Packet) error {
    if err := d.pluginChain.ProcessPacket(packet); err != nil {
        d.applyStats(func(s *Statistics) { s.PacketsDropped++ })
        return err
    }
    d.applyStats(func(s *Statistics) {
        s.PacketsProcessed++
        s.BytesProcessed += uint64(packet.Length)
    })
    return nil
}

// extractNetworkInfo returns src/dst IPs and ports and protocol from a core.Packet.
// 兼容旧测试：以字符串与整数形式返回网络四元组与协议。
func extractNetworkInfo(packet *core.Packet) (string, int, string, int, string) {
    var srcIPStr, dstIPStr string
    if sip := packet.SrcIP(); sip != nil {
        srcIPStr = sip.String()
    }
    if dip := packet.DstIP(); dip != nil {
        dstIPStr = dip.String()
    }
    return srcIPStr, int(packet.SrcPort()), dstIPStr, int(packet.DstPort()), packet.Protocol()
}

// updateStats updates stats given a packet (compat wrapper expected by tests).
// 兼容旧测试：用数据包长度累加统计。
func (d *Decoder) updateStats(packet *core.Packet) {
    d.applyStats(func(s *Statistics) {
        s.PacketsProcessed++
        s.BytesProcessed += uint64(packet.Length)
    })
}

// GetStats returns current statistics (compat wrapper expected by tests).
// 兼容旧测试：返回统计副本。
func (d *Decoder) GetStats() *Statistics {
    d.stats.mutex.RLock()
    defer d.stats.mutex.RUnlock()
    copy := *d.stats
    return &copy
}

// printStats prints statistics (compat wrapper expected by tests).
// 兼容旧测试：调用新的打印实现。
func (d *Decoder) printStats() { d.PrintStatistics() }

// validatePcapFile validates a pcap file (compat wrapper expected by tests).
// 兼容旧测试：调用 ValidateFile。
func validatePcapFile(filename string) error { return ValidateFile(filename) }

// FileInfo provides basic file info for tests.
// 类级别注释：
// FileInfo 用于测试，提供 Name 与 Size 字段以匹配断言。
type FileInfo struct {
    Name string
    Size int64
}

// getFileInfo returns basic file info (compat wrapper expected by tests).
// 兼容旧测试：返回具名与大小字段的结构体。
func getFileInfo(filename string) (FileInfo, error) {
    stat, err := os.Stat(filename)
    if err != nil {
        return FileInfo{}, err
    }
    return FileInfo{Name: filepath.Base(filename), Size: stat.Size()}, nil
}
	defer file.Close()
	
	var reader io.Reader = file
	if strings.HasSuffix(filename, ".gz") {
		gzReader, err := gzip.NewReader(file)
		if err != nil {
			return info, nil
		}
		defer gzReader.Close()
		reader = gzReader
	}
	
	pcapReader, err := pcapgo.NewReader(reader)
	if err != nil {
		return info, nil
	}
	
	// Count packets (limit to avoid long delays)
	packetCount := 0
	maxCount := 10000
	
	for packetCount < maxCount {
		_, _, err := pcapReader.ReadPacketData()
		if err != nil {
			if err == io.EOF {
				break
			}
			return info, nil
		}
		packetCount++
	}
	
	info["packet_count"] = packetCount
	if packetCount >= maxCount {
		info["packet_count_estimated"] = true
	}
	
	return info, nil
}