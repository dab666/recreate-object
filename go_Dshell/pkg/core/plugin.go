package core

import (
	"fmt"
	"time"

	"github.com/sirupsen/logrus"
)

// PacketPlugin implementation
func NewPacketPlugin(name, description, author, bpf string) *PacketPlugin {
	return &PacketPlugin{
		name:               name,
		description:        description,
		author:             author,
		bpf:                bpf,
		SeenPacketCount:    0,
		HandledPacketCount: 0,
		packetQueue:        make([]*Packet, 0),
		Output:             nil, // Will be set by the decoder
	}
}

// Plugin interface methods for PacketPlugin
func (p *PacketPlugin) Name() string {
	return p.name
}

func (p *PacketPlugin) Description() string {
	return p.description
}

func (p *PacketPlugin) Author() string {
	return p.author
}

func (p *PacketPlugin) BPF() string {
	return p.bpf
}

func (p *PacketPlugin) PreModule() error {
	logrus.Debugf("PreModule called for plugin %s", p.name)
	return nil
}

func (p *PacketPlugin) PostModule() error {
	logrus.Debugf("PostModule called for plugin %s", p.name)
	return nil
}

func (p *PacketPlugin) PreFile(filename string) error {
	logrus.Debugf("PreFile called for plugin %s with file %s", p.name, filename)
	return nil
}

func (p *PacketPlugin) PostFile() error {
	logrus.Debugf("PostFile called for plugin %s", p.name)
	return nil
}

func (p *PacketPlugin) Filter(packet *Packet) bool {
	// Default implementation accepts all packets
	return true
}

func (p *PacketPlugin) ConsumePacket(packet *Packet) error {
	p.mutex.Lock()
	defer p.mutex.Unlock()
	
	p.SeenPacketCount++
	
	if p.Filter(packet) {
		p.HandledPacketCount++
		
		// Process the packet (override in specific plugins)
		if err := p.PacketHandler(packet); err != nil {
			return fmt.Errorf("packet handler failed: %w", err)
		}
		
		// Add to queue for next plugin
		p.packetQueue = append(p.packetQueue, packet)
	}
	
	return nil
}

func (p *PacketPlugin) ProducePackets() []*Packet {
	p.mutex.Lock()
	defer p.mutex.Unlock()
	
	packets := make([]*Packet, len(p.packetQueue))
	copy(packets, p.packetQueue)
	p.packetQueue = p.packetQueue[:0] // Clear the queue
	
	return packets
}

func (p *PacketPlugin) HandleOptions(options map[string]interface{}) error {
	// Default implementation does nothing
	return nil
}

func (p *PacketPlugin) Flush() error {
	// Default implementation does nothing
	return nil
}

func (p *PacketPlugin) Purge() error {
	p.mutex.Lock()
	defer p.mutex.Unlock()
	
	p.packetQueue = p.packetQueue[:0]
	return nil
}

// PacketHandler is the main packet processing method (override in specific plugins)
func (p *PacketPlugin) PacketHandler(packet *Packet) error {
	// Default implementation does nothing
	return nil
}

// Write sends data to the output handler
func (p *PacketPlugin) Write(data interface{}, fields map[string]interface{}) error {
	if fields == nil {
		fields = make(map[string]interface{})
	}
	
	// Add plugin information
	fields["plugin"] = p.name
	
	return p.Output.Write(data, fields)
}

// ConnectionPlugin implementation
func NewConnectionPlugin(name, description, author, bpf string, maxConnections int, connTimeout time.Duration) *ConnectionPlugin {
	return &ConnectionPlugin{
		PacketPlugin: *NewPacketPlugin(name, description, author, bpf),
		connections:  make(map[string]*Connection),
		MaxConnections: maxConnections,
		ConnTimeout:    connTimeout,
		SeenConnCount:    0,
		HandledConnCount: 0,
		connectionQueue:  make([]*Connection, 0),
	}
}

// Override ConsumePacket for connection-based processing
func (cp *ConnectionPlugin) ConsumePacket(packet *Packet) error {
	cp.PacketPlugin.mutex.Lock()
	defer cp.PacketPlugin.mutex.Unlock()
	
	cp.SeenPacketCount++
	
	if cp.Filter(packet) {
		cp.HandledPacketCount++
		
		// Handle connection-based processing
		if err := cp.ConnectionHandler(packet); err != nil {
			return fmt.Errorf("connection handler failed: %w", err)
		}
	}
	
	return nil
}

// ConnectionHandler processes packets in the context of connections
func (cp *ConnectionPlugin) ConnectionHandler(packet *Packet) error {
	cp.connMutex.Lock()
	defer cp.connMutex.Unlock()
	
	// Get or create connection
	connID := generateConnectionID(packet)
	conn, exists := cp.connections[connID]
	
	if !exists {
		// Check connection limits
		if len(cp.connections) >= cp.MaxConnections {
			cp.cleanupOldConnections()
		}
		
		conn = NewConnection(packet)
		cp.connections[connID] = conn
		cp.SeenConnCount++
		
		// Call connection init handler
		if err := cp.ConnectionInitHandler(conn); err != nil {
			return fmt.Errorf("connection init handler failed: %w", err)
		}
	} else {
		conn.AddPacket(packet)
	}
	
	// Process blobs if needed
	if err := cp.BlobHandler(conn, packet); err != nil {
		return fmt.Errorf("blob handler failed: %w", err)
	}
	
	// Check if connection should be closed
	if conn.IsClosed() || cp.shouldCloseConnection(conn) {
		if err := cp.ConnectionCloseHandler(conn); err != nil {
			return fmt.Errorf("connection close handler failed: %w", err)
		}
		
		delete(cp.connections, connID)
		cp.HandledConnCount++
	}
	
	return nil
}

// cleanupOldConnections removes old connections to stay within limits
func (cp *ConnectionPlugin) cleanupOldConnections() {
	now := time.Now()
	toDelete := make([]string, 0)
	
	for id, conn := range cp.connections {
		if conn.IsClosed() || now.Sub(conn.EndTime) > cp.ConnTimeout {
			toDelete = append(toDelete, id)
		}
	}
	
	// Remove oldest connections if still over limit
	if len(toDelete) == 0 && len(cp.connections) >= cp.MaxConnections {
		// Find oldest connection
		var oldestID string
		var oldestTime time.Time
		
		for id, conn := range cp.connections {
			if oldestID == "" || conn.StartTime.Before(oldestTime) {
				oldestID = id
				oldestTime = conn.StartTime
			}
		}
		
		if oldestID != "" {
			toDelete = append(toDelete, oldestID)
		}
	}
	
	for _, id := range toDelete {
		if conn, exists := cp.connections[id]; exists {
			cp.ConnectionCloseHandler(conn)
			delete(cp.connections, id)
		}
	}
}

// shouldCloseConnection determines if a connection should be closed
func (cp *ConnectionPlugin) shouldCloseConnection(conn *Connection) bool {
	// Close if timeout exceeded
	if time.Since(conn.EndTime) > cp.ConnTimeout {
		return true
	}
	
	// Close if explicitly closed
	return conn.IsClosed()
}

// BlobHandler processes packet data in the context of blobs (override in specific plugins)
func (cp *ConnectionPlugin) BlobHandler(conn *Connection, packet *Packet) error {
	// Default implementation does nothing
	return nil
}

// ConnectionInitHandler is called when a new connection is created (override in specific plugins)
func (cp *ConnectionPlugin) ConnectionInitHandler(conn *Connection) error {
	// Default implementation does nothing
	return nil
}

// ConnectionCloseHandler is called when a connection is closed (override in specific plugins)
func (cp *ConnectionPlugin) ConnectionCloseHandler(conn *Connection) error {
	// Default implementation does nothing
	return nil
}

// Override Flush for connection-based plugins
func (cp *ConnectionPlugin) Flush() error {
	cp.connMutex.Lock()
	defer cp.connMutex.Unlock()
	
	// Close all remaining connections
	for id, conn := range cp.connections {
		if err := cp.ConnectionCloseHandler(conn); err != nil {
			logrus.Errorf("Error closing connection %s: %v", id, err)
		}
		delete(cp.connections, id)
	}
	
	return cp.PacketPlugin.Flush()
}

// GetConnections returns all active connections
func (cp *ConnectionPlugin) GetConnections() []*Connection {
	cp.connMutex.RLock()
	defer cp.connMutex.RUnlock()
	
	connections := make([]*Connection, 0, len(cp.connections))
	for _, conn := range cp.connections {
		connections = append(connections, conn)
	}
	
	return connections
}

// GetConnection returns a specific connection by ID
func (cp *ConnectionPlugin) GetConnection(id string) (*Connection, bool) {
	cp.connMutex.RLock()
	defer cp.connMutex.RUnlock()
	
	conn, exists := cp.connections[id]
	return conn, exists
}

// Stats returns plugin statistics
func (cp *ConnectionPlugin) Stats() map[string]interface{} {
	cp.connMutex.RLock()
	defer cp.connMutex.RUnlock()
	
	return map[string]interface{}{
		"seen_packets":      cp.SeenPacketCount,
		"handled_packets":   cp.HandledPacketCount,
		"seen_connections":  cp.SeenConnCount,
		"handled_connections": cp.HandledConnCount,
		"active_connections": len(cp.connections),
	}
}

// PluginChain implementation
func NewPluginChain() *PluginChain {
	return &PluginChain{
		plugins: make([]Plugin, 0),
	}
}

func (pc *PluginChain) AddPlugin(plugin Plugin) {
	pc.mutex.Lock()
	defer pc.mutex.Unlock()
	
	pc.plugins = append(pc.plugins, plugin)
}

func (pc *PluginChain) GetPlugins() []Plugin {
	pc.mutex.RLock()
	defer pc.mutex.RUnlock()
	
	plugins := make([]Plugin, len(pc.plugins))
	copy(plugins, pc.plugins)
	return plugins
}

func (pc *PluginChain) ProcessPacket(packet *Packet) error {
	plugins := pc.GetPlugins()
	
	// Process through the chain
	currentPackets := []*Packet{packet}
	
	for _, plugin := range plugins {
		nextPackets := make([]*Packet, 0)
		
		for _, pkt := range currentPackets {
			if err := plugin.ConsumePacket(pkt); err != nil {
				return fmt.Errorf("plugin %s failed: %w", plugin.Name(), err)
			}
			
			// Collect produced packets
			produced := plugin.ProducePackets()
			nextPackets = append(nextPackets, produced...)
		}
		
		currentPackets = nextPackets
	}
	
	return nil
}

func (pc *PluginChain) Flush() error {
	plugins := pc.GetPlugins()
	
	for _, plugin := range plugins {
		if err := plugin.Flush(); err != nil {
			logrus.Errorf("Error flushing plugin %s: %v", plugin.Name(), err)
		}
	}
	
	return nil
}

func (pc *PluginChain) PreModule() error {
	plugins := pc.GetPlugins()
	
	for _, plugin := range plugins {
		if err := plugin.PreModule(); err != nil {
			return fmt.Errorf("PreModule failed for plugin %s: %w", plugin.Name(), err)
		}
	}
	
	return nil
}

func (pc *PluginChain) PostModule() error {
	plugins := pc.GetPlugins()
	
	for _, plugin := range plugins {
		if err := plugin.PostModule(); err != nil {
			logrus.Errorf("PostModule failed for plugin %s: %v", plugin.Name(), err)
		}
	}
	
	return nil
}

func (pc *PluginChain) PreFile(filename string) error {
	plugins := pc.GetPlugins()
	
	for _, plugin := range plugins {
		if err := plugin.PreFile(filename); err != nil {
			return fmt.Errorf("PreFile failed for plugin %s: %w", plugin.Name(), err)
		}
	}
	
	return nil
}

func (pc *PluginChain) PostFile() error {
	plugins := pc.GetPlugins()
	
	for _, plugin := range plugins {
		if err := plugin.PostFile(); err != nil {
			logrus.Errorf("PostFile failed for plugin %s: %v", plugin.Name(), err)
		}
	}
	
	return nil
}