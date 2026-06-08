# Dshell Go

A high-performance network forensics analysis tool written in Go, inspired by the original Python Dshell project. This Go implementation provides significant performance improvements while maintaining compatibility with the core Dshell functionality.

## Features

- **High Performance**: Multi-threaded packet processing with configurable worker pools
- **Deep Packet Analysis**: Comprehensive protocol analysis and stream reassembly
- **Extensible Plugin Architecture**: Modular design for easy extension and customization
- **Multiple Output Formats**: Support for JSON, CSV, HTML, Alert, and custom formats
- **Live Capture & File Analysis**: Process both live network traffic and PCAP files
- **IPv4/IPv6 Support**: Full support for both IPv4 and IPv6 protocols
- **Robust Stream Reassembly**: Advanced TCP stream reconstruction
- **BPF Filtering**: Berkeley Packet Filter support for targeted analysis
- **Compressed File Support**: Native support for gzip-compressed PCAP files

## Installation

### Prerequisites

- Go 1.19 or later
- libpcap development libraries

#### Ubuntu/Debian
```bash
sudo apt-get install libpcap-dev
```

#### CentOS/RHEL/Fedora
```bash
sudo yum install libpcap-devel  # CentOS/RHEL
sudo dnf install libpcap-devel  # Fedora
```

#### macOS
```bash
brew install libpcap
```

#### Windows
- Install [WinPcap](https://www.winpcap.org/) or [Npcap](https://nmap.org/npcap/)
- Install [TDM-GCC](https://jmeubank.github.io/tdm-gcc/) or similar

### Build from Source

```bash
# Clone the repository
git clone <repository-url>
cd go_Dshell

# Download dependencies
go mod download

# Build the application
go build -o dshell cmd/dshell/main.go

# Or install globally
go install ./cmd/dshell
```

## Quick Start

### Basic Usage

```bash
# Analyze a PCAP file
./dshell -f capture.pcap

# Live capture from network interface
./dshell -i eth0

# Analyze multiple files with JSON output
./dshell -f file1.pcap,file2.pcap -o json

# Process directory of PCAP files
./dshell -d /path/to/pcap/files
```

### Advanced Usage

```bash
# Use specific plugins
./dshell -f capture.pcap -p web,dns

# Apply BPF filter
./dshell -f capture.pcap -b "tcp port 80 or tcp port 443"

# Limit packet processing
./dshell -f capture.pcap -c 10000

# Multi-threaded processing
./dshell -f capture.pcap -j 8

# Output to file
./dshell -f capture.pcap -o json -w results.json
```

## Command Line Options

### Input Options
- `-f <files>`: Input PCAP file(s) (comma-separated)
- `-d <directory>`: Input directory containing PCAP files
- `-i <interface>`: Network interface to capture from
- `-b <filter>`: BPF filter expression

### Output Options
- `-o <format>`: Output format (default, json, csv, alert, html)
- `-w <file>`: Output file (default: stdout)

### Processing Options
- `-c <count>`: Maximum number of packets to process
- `-t <duration>`: Processing timeout (e.g., 30s, 5m)
- `-j <workers>`: Number of worker threads (default: 4)
- `--buffer <size>`: Packet buffer size (default: 1000)

### Plugin Options
- `-p <plugins>`: Plugins to load (comma-separated)
- `--list-plugins`: List available plugins
- `--plugin-info <name>`: Show information about a specific plugin

### Network Options
- `--no-promisc`: Disable promiscuous mode
- `-s <length>`: Snapshot length for packet capture
- `--read-timeout <duration>`: Read timeout for live capture

### General Options
- `-v`: Verbose output
- `-q`: Quiet mode
- `--version`: Show version information
- `-h`: Show help
- `--list-interfaces`: List available network interfaces

## Available Plugins

### HTTP Plugin (web)
Analyzes HTTP traffic and extracts requests/responses.

**Features:**
- HTTP request/response parsing
- Header extraction
- Body content analysis (configurable)
- User-Agent pattern matching
- Status code monitoring
- URL parsing and analysis

**Configuration:**
```bash
# Enable body extraction
./dshell -f capture.pcap -p web --extract-body

# Filter specific HTTP methods
./dshell -f capture.pcap -p web --methods GET,POST

# Set maximum body size
./dshell -f capture.pcap -p web --max-body-size 4096
```

### DNS Plugin (dns)
Analyzes DNS traffic and extracts queries/responses.

**Features:**
- DNS query/response parsing
- Suspicious domain detection
- Unusual query type identification
- Domain length analysis (DGA detection)
- Response code monitoring
- Support for all common DNS record types

**Configuration:**
```bash
# Track only queries
./dshell -f capture.pcap -p dns --track-queries --no-track-responses

# Custom suspicious domains
./dshell -f capture.pcap -p dns --suspicious-domains malware.com,botnet.org

# Domain whitelist
./dshell -f capture.pcap -p dns --domain-whitelist google.com,microsoft.com
```

## Output Formats

### Default/Text Output
```
[web] HTTP GET /index.html -> 200 OK src_ip=192.168.1.100 dst_ip=10.0.0.1 method=GET url=/index.html
```

### JSON Output
```json
{
  "data": "HTTP GET /index.html -> 200 OK",
  "timestamp": "2023-12-07T10:30:45Z",
  "plugin": "web",
  "src_ip": "192.168.1.100",
  "dst_ip": "10.0.0.1",
  "method": "GET",
  "url": "/index.html",
  "status_code": 200
}
```

### CSV Output
```csv
timestamp,plugin,data,src_ip,dst_ip,method,url,status_code
2023-12-07T10:30:45Z,web,"HTTP GET /index.html -> 200 OK",192.168.1.100,10.0.0.1,GET,/index.html,200
```

### Alert Output
```
*** ALERT [2023-12-07 10:30:45] Suspicious User-Agent detected: malware-bot/1.0 ***
  src_ip: 192.168.1.100
  dst_ip: 10.0.0.1
  user_agent: malware-bot/1.0
```

## Architecture

### Core Components

- **Core Package**: Fundamental data structures (Packet, Connection, Blob)
- **Decode Package**: Packet processing and PCAP handling
- **Output Package**: Multiple output format support
- **Plugins Package**: Extensible plugin architecture

### Plugin Development

Create custom plugins by implementing the `Plugin` interface:

```go
package myplugin

import (
    "go_Dshell/pkg/core"
    "go_Dshell/pkg/plugins"
)

type MyPlugin struct {
    *plugins.BasePacketPlugin
}

func NewMyPlugin() *MyPlugin {
    return &MyPlugin{
        BasePacketPlugin: plugins.NewBasePacketPlugin(
            "myplugin",
            "My custom plugin",
            "Author Name",
            "1.0.0",
        ),
    }
}

func (mp *MyPlugin) ProcessPacket(packet *core.Packet) error {
    // Your packet processing logic here
    return mp.BasePacketPlugin.ProcessPacket(packet)
}

// Register the plugin
func init() {
    plugins.RegisterPlugin("myplugin", func() core.Plugin {
        return NewMyPlugin()
    })
}
```

## Performance Optimization

### Multi-threading
- Use `-j` flag to set optimal worker count (typically CPU cores)
- Adjust buffer size with `--buffer` for memory vs. latency trade-offs

### Memory Management
- Go's garbage collector automatically manages memory
- Large PCAP files are processed in streaming fashion
- Connection cleanup prevents memory leaks

### BPF Filtering
- Apply filters early to reduce processing overhead
- Use specific filters for targeted analysis

## Verification Materials

Chinese verification materials for the rewrite request are available in
[`docs/verification-materials.md`](docs/verification-materials.md).

To reproduce tests, benchmarks, and source line statistics on Windows
PowerShell:

```powershell
.\scripts\verify.ps1
```

## Troubleshooting

### Common Issues

1. **Permission Denied (Live Capture)**
   ```bash
   sudo ./dshell -i eth0
   # Or add user to appropriate group
   sudo usermod -a -G wireshark $USER
   ```

2. **Library Not Found**
   ```bash
   # Ensure libpcap is installed
   sudo apt-get install libpcap-dev
   ```

3. **Interface Not Found**
   ```bash
   # List available interfaces
   ./dshell --list-interfaces
   ```

### Debug Mode
```bash
# Enable verbose output
./dshell -f capture.pcap -v

# Check plugin loading
./dshell --list-plugins
./dshell --plugin-info web
```

## Contributing

1. Fork the repository
2. Create a feature branch
3. Make your changes
4. Add tests for new functionality
5. Submit a pull request

### Development Setup

```bash
# Install development dependencies
go mod download

# Run tests
go test ./...

# Run with race detection
go run -race cmd/dshell/main.go -f test.pcap

# Build with debug info
go build -gcflags="all=-N -l" -o dshell-debug cmd/dshell/main.go
```

## License

This project is licensed under the MIT License - see the LICENSE file for details.

## Acknowledgments

- Original Dshell project by the US Army Research Laboratory
- gopacket library for packet processing
- Go community for excellent networking libraries

## Changelog

### Version 1.0.0
- Initial Go implementation
- Core packet processing engine
- HTTP and DNS plugins
- Multiple output formats
- Live capture and file analysis
- Multi-threaded processing
- BPF filtering support
