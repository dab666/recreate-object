package main

// 文件级别注释：
// Dshell 命令行入口，解析参数并驱动解码流程。
// 更新：修正 imports 到 go.mod 模块路径。
import (
    "context"
    "flag"
    "fmt"
    "log"
    "os"
	"os/signal"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"

    "github.com/dshell/go_dshell/pkg/core"
    "github.com/dshell/go_dshell/pkg/decode"
    "github.com/dshell/go_dshell/pkg/output"
    "github.com/dshell/go_dshell/pkg/plugins"
    
    // Import plugins to register them
    _ "github.com/dshell/go_dshell/pkg/plugins/dns"
    _ "github.com/dshell/go_dshell/pkg/plugins/http"
)

const (
	version = "1.0.0"
	banner  = `
    ____       __         ____
   / __ \     / /        / / /
  / / / /____/ /_  ___  / / / 
 / /_/ / ___/ __ \/ _ \/ / /  
/_____/\___/_/ /_/\___/_/_/   
                              
Dshell Go - Network Forensics Analysis Tool
Version: %s
`
)

// Command line flags
var (
	// Input options
	inputFiles    = flag.String("f", "", "Input PCAP file(s) (comma-separated)")
	inputDir      = flag.String("d", "", "Input directory containing PCAP files")
	interfaceName = flag.String("i", "", "Network interface to capture from")
	bpfFilter     = flag.String("b", "", "BPF filter expression")
	
	// Output options
	outputFormat = flag.String("o", "default", "Output format (default, json, csv, alert, html)")
	outputFile   = flag.String("w", "", "Output file (default: stdout)")
	
	// Processing options
	maxPackets    = flag.Int("c", 0, "Maximum number of packets to process (0 = unlimited)")
	timeout       = flag.Duration("t", 0, "Processing timeout (0 = no timeout)")
	workers       = flag.Int("j", 4, "Number of worker threads")
	bufferSize    = flag.Int("buffer", 1000, "Packet buffer size")
	
	// Plugin options
	pluginList    = flag.String("p", "", "Plugins to load (comma-separated)")
	listPlugins   = flag.Bool("list-plugins", false, "List available plugins")
	pluginInfo    = flag.String("plugin-info", "", "Show information about a specific plugin")
	
	// Network options
	noPromiscuous = flag.Bool("no-promisc", false, "Disable promiscuous mode")
	snapLen       = flag.Int("s", 65536, "Snapshot length for packet capture")
	readTimeout   = flag.Duration("read-timeout", time.Second, "Read timeout for live capture")
	
	// General options
	verbose     = flag.Bool("v", false, "Verbose output")
	quiet       = flag.Bool("q", false, "Quiet mode (suppress non-essential output)")
	showVersion = flag.Bool("version", false, "Show version information")
	showHelp    = flag.Bool("h", false, "Show help")
	
	// Interface listing
	listInterfaces = flag.Bool("list-interfaces", false, "List available network interfaces")
)

func main() {
	flag.Parse()

	// Handle special flags
	if *showVersion {
		fmt.Printf("Dshell Go version %s\n", version)
		os.Exit(0)
	}

	if *showHelp {
		showUsage()
		os.Exit(0)
	}

	if !*quiet {
		fmt.Printf(banner, version)
	}

	if *listInterfaces {
		listNetworkInterfaces()
		os.Exit(0)
	}

	if *listPlugins {
		listAvailablePlugins()
		os.Exit(0)
	}

	if *pluginInfo != "" {
		showPluginInfo(*pluginInfo)
		os.Exit(0)
	}

	// Validate arguments
	if err := validateArguments(); err != nil {
		fmt.Fprintf(os.Stderr, "Error: %v\n", err)
		os.Exit(1)
	}

	// Create decoder configuration
	config := &decode.Config{
		OutputFormat:  *outputFormat,
		OutputFile:    *outputFile,
		MaxPackets:    *maxPackets,
		Timeout:       *timeout,
		BufferSize:    *bufferSize,
		Workers:       *workers,
		Verbose:       *verbose,
		NoPromiscuous: *noPromiscuous,
		SnapLen:       *snapLen,
		ReadTimeout:   *readTimeout,
		BPFFilter:     *bpfFilter,
		PluginArgs:    make(map[string]interface{}),
	}

	// Parse input files
	if *inputFiles != "" {
		config.InputFiles = strings.Split(*inputFiles, ",")
		for i, file := range config.InputFiles {
			config.InputFiles[i] = strings.TrimSpace(file)
		}
	}

	if *inputDir != "" {
		files, err := findPCAPFiles(*inputDir)
		if err != nil {
			fmt.Fprintf(os.Stderr, "Error finding PCAP files: %v\n", err)
			os.Exit(1)
		}
		config.InputFiles = append(config.InputFiles, files...)
	}

	if *interfaceName != "" {
		config.Interface = *interfaceName
	}

	// Create decoder
	decoder, err := decode.NewDecoder(config)
	if err != nil {
		fmt.Fprintf(os.Stderr, "Error creating decoder: %v\n", err)
		os.Exit(1)
	}
	defer decoder.Close()

	// Load plugins
	if err := loadPlugins(decoder, *pluginList); err != nil {
		fmt.Fprintf(os.Stderr, "Error loading plugins: %v\n", err)
		os.Exit(1)
	}

	// Set up signal handling
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	sigChan := make(chan os.Signal, 1)
	signal.Notify(sigChan, syscall.SIGINT, syscall.SIGTERM)

	go func() {
		<-sigChan
		if !*quiet {
			fmt.Println("\nReceived interrupt signal, stopping...")
		}
		decoder.Stop()
		cancel()
	}()

	// Set up timeout if specified
	if *timeout > 0 {
		go func() {
			time.Sleep(*timeout)
			if !*quiet {
				fmt.Printf("\nTimeout reached (%v), stopping...\n", *timeout)
			}
			decoder.Stop()
			cancel()
		}()
	}

	// Start processing
	startTime := time.Now()
	
	if !*quiet {
		fmt.Println("Starting packet processing...")
	}

	var processingErr error

	// Process input based on configuration
	if len(config.InputFiles) > 0 {
		// Process files
		for _, file := range config.InputFiles {
			if !*quiet && *verbose {
				fmt.Printf("Processing file: %s\n", file)
			}
			
			if err := decode.ValidateFile(file); err != nil {
				fmt.Fprintf(os.Stderr, "Warning: Invalid PCAP file %s: %v\n", file, err)
				continue
			}
			
			if err := decoder.ProcessFile(file); err != nil {
				fmt.Fprintf(os.Stderr, "Error processing file %s: %v\n", file, err)
				processingErr = err
				break
			}
		}
	} else if config.Interface != "" {
		// Process live interface
		if !*quiet {
			fmt.Printf("Capturing from interface: %s\n", config.Interface)
		}
		
		if err := decoder.ProcessInterface(config.Interface); err != nil {
			fmt.Fprintf(os.Stderr, "Error processing interface %s: %v\n", config.Interface, err)
			processingErr = err
		}
	} else {
		fmt.Fprintf(os.Stderr, "Error: No input source specified. Use -f, -d, or -i\n")
		os.Exit(1)
	}

	// Wait for context cancellation
	<-ctx.Done()

	// Print statistics
	if !*quiet {
		fmt.Println("\nProcessing completed.")
		duration := time.Since(startTime)
		fmt.Printf("Total processing time: %v\n", duration)
		decoder.PrintStatistics()
	}

	if processingErr != nil {
		os.Exit(1)
	}
}

// validateArguments validates command line arguments
func validateArguments() error {
	// Check that at least one input source is specified
	if *inputFiles == "" && *inputDir == "" && *interfaceName == "" {
		return fmt.Errorf("no input source specified. Use -f, -d, or -i")
	}

	// Validate output format
	validFormats := map[string]bool{
		"default": true, "text": true, "json": true, "csv": true,
		"alert": true, "html": true, "pcap": true, "elasticsearch": true,
	}
	if !validFormats[*outputFormat] {
		return fmt.Errorf("invalid output format: %s", *outputFormat)
	}

	// Validate worker count
	if *workers < 1 {
		return fmt.Errorf("worker count must be at least 1")
	}

	// Validate buffer size
	if *bufferSize < 1 {
		return fmt.Errorf("buffer size must be at least 1")
	}

	// Validate snapshot length
	if *snapLen < 1 {
		return fmt.Errorf("snapshot length must be at least 1")
	}

	return nil
}

// findPCAPFiles finds PCAP files in a directory
func findPCAPFiles(dir string) ([]string, error) {
	var files []string
	
	err := filepath.Walk(dir, func(path string, info os.FileInfo, err error) error {
		if err != nil {
			return err
		}
		
		if !info.IsDir() {
			ext := strings.ToLower(filepath.Ext(path))
			if ext == ".pcap" || ext == ".cap" || ext == ".pcapng" || 
			   (ext == ".gz" && (strings.HasSuffix(strings.ToLower(path), ".pcap.gz") || 
			                     strings.HasSuffix(strings.ToLower(path), ".cap.gz"))) {
				files = append(files, path)
			}
		}
		
		return nil
	})
	
	return files, err
}

// loadPlugins loads the specified plugins
func loadPlugins(decoder *decode.Decoder, pluginList string) error {
	if pluginList == "" {
		// Load default plugins
		defaultPlugins := []string{"web", "dns"}
		for _, name := range defaultPlugins {
			plugin, err := plugins.CreatePlugin(name)
			if err != nil {
				if *verbose {
					fmt.Printf("Warning: Could not load default plugin %s: %v\n", name, err)
				}
				continue
			}
			
			decoder.AddPlugin(plugin)
			if *verbose {
				fmt.Printf("Loaded plugin: %s\n", name)
			}
		}
		return nil
	}

	// Load specified plugins
	pluginNames := strings.Split(pluginList, ",")
	for _, name := range pluginNames {
		name = strings.TrimSpace(name)
		if name == "" {
			continue
		}

		plugin, err := plugins.CreatePlugin(name)
		if err != nil {
			return fmt.Errorf("failed to load plugin %s: %v", name, err)
		}

		decoder.AddPlugin(plugin)
		if *verbose {
			fmt.Printf("Loaded plugin: %s\n", name)
		}
	}

	return nil
}

// listNetworkInterfaces lists available network interfaces
func listNetworkInterfaces() {
	interfaces, err := decode.ListInterfaces()
	if err != nil {
		fmt.Fprintf(os.Stderr, "Error listing interfaces: %v\n", err)
		return
	}

	fmt.Println("Available network interfaces:")
	for i, iface := range interfaces {
		fmt.Printf("  %d. %s\n", i+1, iface)
	}
}

// listAvailablePlugins lists all available plugins
func listAvailablePlugins() {
	pluginNames := plugins.ListPlugins()
	
	fmt.Println("Available plugins:")
	for _, name := range pluginNames {
		info, err := plugins.GetPluginInfo(name)
		if err != nil {
			fmt.Printf("  %s - (error getting info: %v)\n", name, err)
			continue
		}
		
		fmt.Printf("  %-15s - %s (v%s)\n", name, info["description"], info["version"])
	}
}

// showPluginInfo shows detailed information about a specific plugin
func showPluginInfo(pluginName string) {
	info, err := plugins.GetPluginInfo(pluginName)
	if err != nil {
		fmt.Fprintf(os.Stderr, "Error getting plugin info: %v\n", err)
		return
	}

	fmt.Printf("Plugin Information: %s\n", pluginName)
	fmt.Printf("  Name:        %s\n", info["name"])
	fmt.Printf("  Description: %s\n", info["description"])
	fmt.Printf("  Author:      %s\n", info["author"])
	fmt.Printf("  Version:     %s\n", info["version"])
}

// showUsage shows usage information
func showUsage() {
	fmt.Printf("Usage: %s [options]\n\n", os.Args[0])
	fmt.Println("Input Options:")
	fmt.Println("  -f <files>        Input PCAP file(s) (comma-separated)")
	fmt.Println("  -d <directory>    Input directory containing PCAP files")
	fmt.Println("  -i <interface>    Network interface to capture from")
	fmt.Println("  -b <filter>       BPF filter expression")
	fmt.Println()
	fmt.Println("Output Options:")
	fmt.Println("  -o <format>       Output format (default, json, csv, alert, html)")
	fmt.Println("  -w <file>         Output file (default: stdout)")
	fmt.Println()
	fmt.Println("Processing Options:")
	fmt.Println("  -c <count>        Maximum number of packets to process")
	fmt.Println("  -t <duration>     Processing timeout (e.g., 30s, 5m)")
	fmt.Println("  -j <workers>      Number of worker threads (default: 4)")
	fmt.Println("  --buffer <size>   Packet buffer size (default: 1000)")
	fmt.Println()
	fmt.Println("Plugin Options:")
	fmt.Println("  -p <plugins>      Plugins to load (comma-separated)")
	fmt.Println("  --list-plugins    List available plugins")
	fmt.Println("  --plugin-info <name>  Show information about a specific plugin")
	fmt.Println()
	fmt.Println("Network Options:")
	fmt.Println("  --no-promisc      Disable promiscuous mode")
	fmt.Println("  -s <length>       Snapshot length for packet capture")
	fmt.Println("  --read-timeout <duration>  Read timeout for live capture")
	fmt.Println()
	fmt.Println("General Options:")
	fmt.Println("  -v                Verbose output")
	fmt.Println("  -q                Quiet mode")
	fmt.Println("  --version         Show version information")
	fmt.Println("  -h                Show this help")
	fmt.Println("  --list-interfaces List available network interfaces")
	fmt.Println()
	fmt.Println("Examples:")
	fmt.Println("  # Analyze a PCAP file with default plugins")
	fmt.Println("  dshell -f capture.pcap")
	fmt.Println()
	fmt.Println("  # Analyze multiple files with JSON output")
	fmt.Println("  dshell -f file1.pcap,file2.pcap -o json")
	fmt.Println()
	fmt.Println("  # Live capture from interface with specific plugins")
	fmt.Println("  dshell -i eth0 -p web,dns")
	fmt.Println()
	fmt.Println("  # Analyze directory with BPF filter")
	fmt.Println("  dshell -d /path/to/pcaps -b \"tcp port 80\"")
}