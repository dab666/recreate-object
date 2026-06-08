package decode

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

	"github.com/dshell/go_dshell/pkg/core"
	"github.com/dshell/go_dshell/pkg/output"
	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
	"github.com/google/gopacket/pcap"
	"github.com/google/gopacket/pcapgo"
)

// Decoder handles packet input, packet parsing, plugin execution and output.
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

// Config holds decoder configuration.
type Config struct {
	InputFiles    []string
	Interface     string
	BPFFilter     string
	OutputFormat  string
	OutputFile    string
	MaxPackets    int
	Timeout       time.Duration
	BufferSize    int
	Workers       int
	Verbose       bool
	PluginArgs    map[string]interface{}
	NoPromiscuous bool
	SnapLen       int
	ReadTimeout   time.Duration
}

// Statistics tracks decoder processing statistics.
type Statistics struct {
	PacketsProcessed     int64
	PacketsDropped       int64
	ConnectionsProcessed int64
	ConnectionsTotal     int64
	ConnectionsActive    int64
	BytesProcessed       int64
	StartTime            time.Time
	EndTime              time.Time
	ProcessingTime       time.Duration
	mutex                sync.RWMutex
}

// NewDecoder creates a decoder and initializes its output handler.
func NewDecoder(config *Config) (*Decoder, error) {
	if config == nil {
		config = &Config{}
	}
	applyConfigDefaults(config)

	ctx, cancel := context.WithCancel(context.Background())
	outputHandler, err := output.NewOutputHandler(config.OutputFormat, nil)
	if err != nil {
		cancel()
		return nil, fmt.Errorf("create output handler: %w", err)
	}

	if config.OutputFile != "" {
		file, err := os.Create(config.OutputFile)
		if err != nil {
			cancel()
			return nil, fmt.Errorf("create output file: %w", err)
		}
		outputHandler.SetWriter(file)
	}

	return &Decoder{
		plugins:       make([]core.Plugin, 0),
		pluginChain:   core.NewPluginChain(),
		outputHandler: outputHandler,
		config:        config,
		stats: &Statistics{
			StartTime: time.Now(),
		},
		ctx:    ctx,
		cancel: cancel,
	}, nil
}

func applyConfigDefaults(config *Config) {
	if config.OutputFormat == "" {
		config.OutputFormat = "default"
	}
	if config.BufferSize <= 0 {
		config.BufferSize = 1000
	}
	if config.Workers <= 0 {
		config.Workers = 4
	}
	if config.SnapLen <= 0 {
		config.SnapLen = 65536
	}
	if config.ReadTimeout <= 0 {
		config.ReadTimeout = time.Second
	}
	if config.PluginArgs == nil {
		config.PluginArgs = make(map[string]interface{})
	}
}

// AddPlugin adds a plugin to the decoder chain.
func (d *Decoder) AddPlugin(plugin core.Plugin) {
	d.plugins = append(d.plugins, plugin)
	d.pluginChain.AddPlugin(plugin)
}

// GetPlugins returns a copy of the configured plugin list.
func (d *Decoder) GetPlugins() []core.Plugin {
	plugins := make([]core.Plugin, len(d.plugins))
	copy(plugins, d.plugins)
	return plugins
}

// SetOutputHandler replaces the decoder output handler.
func (d *Decoder) SetOutputHandler(handler output.OutputHandler) {
	d.outputHandler = handler
}

// ProcessFiles processes explicit files, or Config.InputFiles when none are supplied.
func (d *Decoder) ProcessFiles(files ...string) error {
	if len(files) == 0 {
		files = d.config.InputFiles
	}
	for _, file := range files {
		if strings.TrimSpace(file) == "" {
			continue
		}
		if err := d.ProcessFile(file); err != nil {
			return fmt.Errorf("process file %s: %w", file, err)
		}
	}
	return nil
}

// ProcessFile processes a single PCAP file. Files ending in .gz are decompressed first.
func (d *Decoder) ProcessFile(filename string) error {
	if strings.HasSuffix(strings.ToLower(filename), ".gz") {
		return d.processCompressedFile(filename)
	}

	file, err := os.Open(filename)
	if err != nil {
		return fmt.Errorf("open file: %w", err)
	}
	defer file.Close()

	reader, err := pcapgo.NewReader(file)
	if err != nil {
		return fmt.Errorf("create pcap reader: %w", err)
	}

	return d.processPacketSource(reader, filename)
}

func (d *Decoder) processCompressedFile(filename string) error {
	file, err := os.Open(filename)
	if err != nil {
		return fmt.Errorf("open compressed file: %w", err)
	}
	defer file.Close()

	gzReader, err := gzip.NewReader(file)
	if err != nil {
		return fmt.Errorf("create gzip reader: %w", err)
	}
	defer gzReader.Close()

	reader, err := pcapgo.NewReader(gzReader)
	if err != nil {
		return fmt.Errorf("create compressed pcap reader: %w", err)
	}

	return d.processPacketSource(reader, filename)
}

// ProcessInterface captures packets from a live network interface.
func (d *Decoder) ProcessInterface(interfaceName string) error {
	handle, err := pcap.OpenLive(interfaceName, int32(d.config.SnapLen), !d.config.NoPromiscuous, d.config.ReadTimeout)
	if err != nil {
		return fmt.Errorf("open interface %s: %w", interfaceName, err)
	}
	defer handle.Close()

	if d.config.BPFFilter != "" {
		if err := handle.SetBPFFilter(d.config.BPFFilter); err != nil {
			return fmt.Errorf("set bpf filter: %w", err)
		}
	}

	return d.processPacketSource(handle, interfaceName)
}

func (d *Decoder) processPacketSource(source gopacket.PacketDataSource, sourceName string) error {
	packetSource := gopacket.NewPacketSource(source, layers.LayerTypeEthernet)
	packetQueue := make(chan *core.Packet, d.config.BufferSize)

	for i := 0; i < d.config.Workers; i++ {
		d.wg.Add(1)
		go d.packetWorker(packetQueue)
	}

	packetCount := 0
	frame := 0
	for {
		gpkt, err := packetSource.NextPacket()
		if err != nil {
			close(packetQueue)
			d.wg.Wait()
			if err == io.EOF {
				return nil
			}
			return fmt.Errorf("read packet: %w", err)
		}

		if d.config.MaxPackets > 0 && packetCount >= d.config.MaxPackets {
			close(packetQueue)
			d.wg.Wait()
			return nil
		}

		frame++
		ci := gpkt.Metadata().CaptureInfo
		corePkt, err := core.NewPacket(gpkt.Data(), ci, frame, sourceName)
		if err != nil {
			if d.config.Verbose {
				log.Printf("create core packet: %v", err)
			}
			d.applyStats(func(s *Statistics) {
				s.PacketsDropped++
			})
			continue
		}

		select {
		case packetQueue <- corePkt:
			packetCount++
		case <-d.ctx.Done():
			close(packetQueue)
			d.wg.Wait()
			return d.ctx.Err()
		}
	}
}

func (d *Decoder) packetWorker(packetQueue <-chan *core.Packet) {
	defer d.wg.Done()
	for packet := range packetQueue {
		if err := d.processPacket(packet); err != nil && d.config.Verbose {
			log.Printf("process packet: %v", err)
		}
	}
}

func (d *Decoder) processPacket(packet *core.Packet) error {
	if err := d.pluginChain.ProcessPacket(packet); err != nil {
		d.applyStats(func(s *Statistics) {
			s.PacketsDropped++
		})
		return err
	}

	d.applyStats(func(s *Statistics) {
		s.PacketsProcessed++
		s.BytesProcessed += int64(packet.Length)
	})
	return nil
}

func (d *Decoder) applyStats(updateFunc func(*Statistics)) {
	d.stats.mutex.Lock()
	defer d.stats.mutex.Unlock()
	updateFunc(d.stats)
	d.stats.EndTime = time.Now()
	d.stats.ProcessingTime = d.stats.EndTime.Sub(d.stats.StartTime)
}

// GetStatistics returns a point-in-time copy of decoder statistics.
func (d *Decoder) GetStatistics() Statistics {
	d.stats.mutex.RLock()
	stats := *d.stats
	d.stats.mutex.RUnlock()

	stats.EndTime = time.Now()
	stats.ProcessingTime = stats.EndTime.Sub(stats.StartTime)
	return stats
}

// GetStats returns a pointer copy kept for compatibility with existing tests.
func (d *Decoder) GetStats() *Statistics {
	stats := d.GetStatistics()
	return &stats
}

// PrintStatistics writes processing statistics to stdout.
func (d *Decoder) PrintStatistics() {
	stats := d.GetStatistics()

	fmt.Printf("\n=== Processing Statistics ===\n")
	fmt.Printf("Packets Processed: %d\n", stats.PacketsProcessed)
	fmt.Printf("Packets Dropped: %d\n", stats.PacketsDropped)
	fmt.Printf("Bytes Processed: %d\n", stats.BytesProcessed)
	fmt.Printf("Processing Time: %v\n", stats.ProcessingTime)

	if stats.ProcessingTime > 0 {
		seconds := stats.ProcessingTime.Seconds()
		fmt.Printf("Packets/sec: %.2f\n", float64(stats.PacketsProcessed)/seconds)
		fmt.Printf("Bytes/sec: %.2f\n", float64(stats.BytesProcessed)/seconds)
	}
}

func (d *Decoder) printStats() {
	d.PrintStatistics()
}

// Stop gracefully stops packet processing.
func (d *Decoder) Stop() {
	d.cancel()
}

// Close stops workers and flushes the output handler.
func (d *Decoder) Close() error {
	d.cancel()
	d.wg.Wait()

	if d.outputHandler == nil {
		return nil
	}
	if err := d.outputHandler.Flush(); err != nil {
		return err
	}
	return d.outputHandler.Close()
}

// ListInterfaces returns available network interface names.
func ListInterfaces() ([]string, error) {
	devices, err := pcap.FindAllDevs()
	if err != nil {
		return nil, err
	}

	interfaces := make([]string, 0, len(devices))
	for _, device := range devices {
		interfaces = append(interfaces, device.Name)
	}
	return interfaces, nil
}

// ValidateFile checks whether filename can be opened as a pcap file.
func ValidateFile(filename string) error {
	file, err := os.Open(filename)
	if err != nil {
		return err
	}
	defer file.Close()

	var reader io.Reader = file
	if strings.HasSuffix(strings.ToLower(filename), ".gz") {
		gzReader, err := gzip.NewReader(file)
		if err != nil {
			return fmt.Errorf("invalid gzip file: %w", err)
		}
		defer gzReader.Close()
		reader = gzReader
	}

	if _, err := pcapgo.NewReader(reader); err != nil {
		return fmt.Errorf("invalid pcap file: %w", err)
	}
	return nil
}

func validatePcapFile(filename string) error {
	return ValidateFile(filename)
}

// GetFileInfo returns basic file metadata and, for valid pcap files, a bounded packet count.
func GetFileInfo(filename string) (map[string]interface{}, error) {
	info := make(map[string]interface{})
	stat, err := os.Stat(filename)
	if err != nil {
		return nil, err
	}

	info["filename"] = filename
	info["size"] = stat.Size()
	info["modified"] = stat.ModTime()
	info["compressed"] = strings.HasSuffix(strings.ToLower(filename), ".gz")

	file, err := os.Open(filename)
	if err != nil {
		return info, nil
	}
	defer file.Close()

	var reader io.Reader = file
	if info["compressed"].(bool) {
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

	packetCount := 0
	const maxCount = 10000
	for packetCount < maxCount {
		if _, _, err := pcapReader.ReadPacketData(); err != nil {
			if err != io.EOF {
				return info, nil
			}
			break
		}
		packetCount++
	}

	info["packet_count"] = packetCount
	if packetCount >= maxCount {
		info["packet_count_estimated"] = true
	}
	return info, nil
}

// FileInfo provides a small typed file metadata view for tests and examples.
type FileInfo struct {
	Name string
	Size int64
}

func getFileInfo(filename string) (FileInfo, error) {
	stat, err := os.Stat(filename)
	if err != nil {
		return FileInfo{}, err
	}
	return FileInfo{Name: filepath.Base(filename), Size: stat.Size()}, nil
}

func extractNetworkInfo(packet *core.Packet) (string, int, string, int, string) {
	var srcIP, dstIP string
	if ip := packet.SrcIP(); ip != nil {
		srcIP = ip.String()
	}
	if ip := packet.DstIP(); ip != nil {
		dstIP = ip.String()
	}
	return srcIP, int(packet.SrcPort()), dstIP, int(packet.DstPort()), packet.Protocol()
}

func (d *Decoder) updateStats(packet *core.Packet) {
	d.applyStats(func(s *Statistics) {
		s.PacketsProcessed++
		s.BytesProcessed += int64(packet.Length)
	})
}
