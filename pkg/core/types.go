package core

import (
	"net"
	"sync"
	"time"

	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
)

// Packet represents a network packet with metadata
type Packet struct {
	Timestamp    time.Time
	Length       int
	CaptureInfo  gopacket.CaptureInfo
	Data         []byte
	Layers       []gopacket.Layer
	NetworkLayer gopacket.NetworkLayer
	LinkLayer    gopacket.LinkLayer
	
	// Parsed protocol information
	Ethernet *layers.Ethernet
	IPv4     *layers.IPv4
	IPv6     *layers.IPv6
	TCP      *layers.TCP
	UDP      *layers.UDP
	
	// Additional metadata
	Frame    int
	PCAPFile string
}

// Connection represents a network connection between two endpoints
type Connection struct {
	ID           string
	ClientAddr   net.IP
	ServerAddr   net.IP
	ClientPort   uint16
	ServerPort   uint16
	Protocol     string
	State        ConnectionState
	StartTime    time.Time
	EndTime      time.Time
	
	// Packet storage
	ClientPackets []*Packet
	ServerPackets []*Packet
	
	// Blob storage for reassembled data
	ClientBlobs []*Blob
	ServerBlobs []*Blob
	
	// Statistics
	ClientBytes   int64
	ServerBytes   int64
	TotalBytes    int64
	ClientPkts    int64
	ServerPkts    int64
	
	// Synchronization
	mutex sync.RWMutex
}

// ConnectionState represents the state of a connection
type ConnectionState int

const (
	StateInit ConnectionState = iota
	StateEstablished
	StateFinishing
	StateClosed
)

// Blob represents reassembled data from a connection
type Blob struct {
	Connection  *Connection
	Direction   Direction
	Data        []byte
	StartTime   time.Time
	EndTime     time.Time
	Packets     []*Packet
	SeqNumbers  []uint32
	
	// Reassembly information
	IsReassembled bool
	HasGaps       bool
	
	mutex sync.RWMutex
}

// Direction represents data flow direction
type Direction int

const (
	ClientToServer Direction = iota
	ServerToClient
)

// Plugin interface that all plugins must implement
type Plugin interface {
	Name() string
	Description() string
	Author() string
	BPF() string
	
	// Lifecycle methods
	PreModule() error
	PostModule() error
	PreFile(filename string) error
	PostFile() error
	
	// Packet processing
	Filter(packet *Packet) bool
	ConsumePacket(packet *Packet) error
	ProducePackets() []*Packet
	
	// Configuration
	HandleOptions(options map[string]interface{}) error
	
	// Cleanup
	Flush() error
	Purge() error
}

// PacketPlugin is the base implementation for packet-based plugins
type PacketPlugin struct {
	name           string
	description    string
	longDescription string
	author         string
	bpf            string
	
	// Statistics
	SeenPacketCount    int64
	HandledPacketCount int64
	
	// Output queue
	packetQueue []*Packet
	mutex       sync.RWMutex
	
	// Output handler
	Output OutputHandler
}

// ConnectionPlugin extends PacketPlugin for connection-based analysis
type ConnectionPlugin struct {
	PacketPlugin
	
	// Connection tracking
	connections map[string]*Connection
	connMutex   sync.RWMutex
	
	// Connection limits and timeouts
	MaxConnections int
	ConnTimeout    time.Duration
	
	// Statistics
	SeenConnCount    int64
	HandledConnCount int64
	
	// Connection queue
	connectionQueue []*Connection
}

// OutputHandler interface for different output formats
type OutputHandler interface {
	Write(data interface{}, fields map[string]interface{}) error
	Flush() error
	Close() error
}

// PluginChain manages the execution of multiple plugins
type PluginChain struct {
	plugins []Plugin
	mutex   sync.RWMutex
}

// PacketSource interface for different packet sources
type PacketSource interface {
	NextPacket() (*Packet, error)
	Close() error
	Stats() (received, dropped int, err error)
}

// Config holds global configuration
type Config struct {
	// Input options
	InputFiles    []string
	Interface     string
	BPF           string
	Count         int
	
	// Processing options
	Parallel      bool
	NumProcs      int
	DefragIP      bool
	NoVLAN        bool
	
	// Output options
	OutputFormat  string
	OutputFile    string
	NoBuffer      bool
	
	// Plugin options
	PluginNames   []string
	PluginOptions map[string]map[string]interface{}
	
	// Logging
	Debug         bool
	Verbose       bool
	
	// Performance
	MaxConnections int
	ConnTimeout    time.Duration
}

// Error types
type DshellError struct {
	Type    string
	Message string
	Cause   error
}

func (e *DshellError) Error() string {
	if e.Cause != nil {
		return e.Type + ": " + e.Message + " (caused by: " + e.Cause.Error() + ")"
	}
	return e.Type + ": " + e.Message
}

// Common error types
var (
	ErrSequenceNumber = &DshellError{Type: "SequenceNumberError", Message: "sequence number error during reassembly"}
	ErrDataError      = &DshellError{Type: "DataError", Message: "invalid data format"}
	ErrPluginError    = &DshellError{Type: "PluginError", Message: "plugin execution error"}
)