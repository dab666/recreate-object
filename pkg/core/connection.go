package core

import (
	"fmt"
	"net"
	"sort"
	"sync"
	"time"
)

// NewConnection creates a new connection from the first packet
func NewConnection(firstPacket *Packet) *Connection {
	conn := &Connection{
		ID:            generateConnectionID(firstPacket),
		ClientAddr:    firstPacket.SrcIP(),
		ServerAddr:    firstPacket.DstIP(),
		ClientPort:    firstPacket.SrcPort(),
		ServerPort:    firstPacket.DstPort(),
		Protocol:      firstPacket.Protocol(),
		State:         StateInit,
		StartTime:     firstPacket.Timestamp,
		ClientPackets: make([]*Packet, 0),
		ServerPackets: make([]*Packet, 0),
		ClientBlobs:   make([]*Blob, 0),
		ServerBlobs:   make([]*Blob, 0),
	}
	
	// Add the first packet
	conn.AddPacket(firstPacket)
	
	return conn
}

// generateConnectionID creates a unique ID for the connection
func generateConnectionID(packet *Packet) string {
	// Normalize the connection tuple (smaller IP:port first)
	srcIP := packet.SrcIP()
	dstIP := packet.DstIP()
	srcPort := packet.SrcPort()
	dstPort := packet.DstPort()
	
	// Compare IPs to ensure consistent ordering
	if compareIPs(srcIP, dstIP) > 0 {
		srcIP, dstIP = dstIP, srcIP
		srcPort, dstPort = dstPort, srcPort
	}
	
	return fmt.Sprintf("%s:%d-%s:%d-%s", 
		srcIP, srcPort, dstIP, dstPort, packet.Protocol())
}

// compareIPs compares two IP addresses for ordering
func compareIPs(ip1, ip2 net.IP) int {
	ip1 = ip1.To16()
	ip2 = ip2.To16()
	
	for i := 0; i < len(ip1) && i < len(ip2); i++ {
		if ip1[i] < ip2[i] {
			return -1
		}
		if ip1[i] > ip2[i] {
			return 1
		}
	}
	
	if len(ip1) < len(ip2) {
		return -1
	}
	if len(ip1) > len(ip2) {
		return 1
	}
	
	return 0
}

// AddPacket adds a packet to the connection
func (c *Connection) AddPacket(packet *Packet) {
	c.mutex.Lock()
	defer c.mutex.Unlock()
	
	// Determine direction
	isClientToServer := packet.SrcIP().Equal(c.ClientAddr) && packet.SrcPort() == c.ClientPort
	
	if isClientToServer {
		c.ClientPackets = append(c.ClientPackets, packet)
		c.ClientBytes += int64(packet.Length)
		c.ClientPkts++
	} else {
		c.ServerPackets = append(c.ServerPackets, packet)
		c.ServerBytes += int64(packet.Length)
		c.ServerPkts++
	}
	
	c.TotalBytes = c.ClientBytes + c.ServerBytes
	c.EndTime = packet.Timestamp
	
	// Update connection state based on TCP flags
	if packet.IsTCP() {
		c.updateTCPState(packet, isClientToServer)
	}
}

// updateTCPState updates the connection state based on TCP flags
func (c *Connection) updateTCPState(packet *Packet, isClientToServer bool) {
	if packet.TCP == nil {
		return
	}
	
	tcp := packet.TCP
	
	switch c.State {
	case StateInit:
		if tcp.SYN && !tcp.ACK {
			// SYN packet from client
			c.State = StateInit
		} else if tcp.SYN && tcp.ACK {
			// SYN-ACK packet from server
			c.State = StateEstablished
		}
	case StateEstablished:
		if tcp.FIN || tcp.RST {
			c.State = StateFinishing
		}
	case StateFinishing:
		if tcp.FIN || tcp.RST {
			c.State = StateClosed
		}
	}
}

// Duration returns the duration of the connection
func (c *Connection) Duration() time.Duration {
	c.mutex.RLock()
	defer c.mutex.RUnlock()
	
	if c.EndTime.IsZero() {
		return 0
	}
	return c.EndTime.Sub(c.StartTime)
}

// IsClosed returns true if the connection is closed
func (c *Connection) IsClosed() bool {
	c.mutex.RLock()
	defer c.mutex.RUnlock()
	
	return c.State == StateClosed
}

// IsEstablished returns true if the connection is established
func (c *Connection) IsEstablished() bool {
	c.mutex.RLock()
	defer c.mutex.RUnlock()
	
	return c.State == StateEstablished
}

// GetBlobs returns all blobs for the connection
func (c *Connection) GetBlobs() []*Blob {
	c.mutex.RLock()
	defer c.mutex.RUnlock()
	
	blobs := make([]*Blob, 0, len(c.ClientBlobs)+len(c.ServerBlobs))
	blobs = append(blobs, c.ClientBlobs...)
	blobs = append(blobs, c.ServerBlobs...)
	
	// Sort by start time
	sort.Slice(blobs, func(i, j int) bool {
		return blobs[i].StartTime.Before(blobs[j].StartTime)
	})
	
	return blobs
}

// GetClientPackets returns all client packets
func (c *Connection) GetClientPackets() []*Packet {
	c.mutex.RLock()
	defer c.mutex.RUnlock()
	
	packets := make([]*Packet, len(c.ClientPackets))
	copy(packets, c.ClientPackets)
	return packets
}

// GetServerPackets returns all server packets
func (c *Connection) GetServerPackets() []*Packet {
	c.mutex.RLock()
	defer c.mutex.RUnlock()
	
	packets := make([]*Packet, len(c.ServerPackets))
	copy(packets, c.ServerPackets)
	return packets
}

// GetAllPackets returns all packets sorted by timestamp
func (c *Connection) GetAllPackets() []*Packet {
	c.mutex.RLock()
	defer c.mutex.RUnlock()
	
	allPackets := make([]*Packet, 0, len(c.ClientPackets)+len(c.ServerPackets))
	allPackets = append(allPackets, c.ClientPackets...)
	allPackets = append(allPackets, c.ServerPackets...)
	
	// Sort by timestamp
	sort.Slice(allPackets, func(i, j int) bool {
		return allPackets[i].Timestamp.Before(allPackets[j].Timestamp)
	})
	
	return allPackets
}

// BytesAndCounts returns byte and packet counts for both directions
func (c *Connection) BytesAndCounts() (clientBytes, serverBytes, clientPkts, serverPkts int64) {
	c.mutex.RLock()
	defer c.mutex.RUnlock()
	
	return c.ClientBytes, c.ServerBytes, c.ClientPkts, c.ServerPkts
}

// Info returns connection information for output
func (c *Connection) Info() map[string]interface{} {
	c.mutex.RLock()
	defer c.mutex.RUnlock()
	
	return map[string]interface{}{
		"connection_id":  c.ID,
		"client_ip":      c.ClientAddr.String(),
		"server_ip":      c.ServerAddr.String(),
		"client_port":    c.ClientPort,
		"server_port":    c.ServerPort,
		"protocol":       c.Protocol,
		"state":          c.stateString(),
		"start_time":     c.StartTime,
		"end_time":       c.EndTime,
		"duration":       c.Duration(),
		"client_bytes":   c.ClientBytes,
		"server_bytes":   c.ServerBytes,
		"total_bytes":    c.TotalBytes,
		"client_packets": c.ClientPkts,
		"server_packets": c.ServerPkts,
	}
}

// stateString returns the string representation of the connection state
func (c *Connection) stateString() string {
	switch c.State {
	case StateInit:
		return "init"
	case StateEstablished:
		return "established"
	case StateFinishing:
		return "finishing"
	case StateClosed:
		return "closed"
	default:
		return "unknown"
	}
}

// String returns a string representation of the connection
func (c *Connection) String() string {
	return fmt.Sprintf("Connection[%s %s:%d <-> %s:%d %s]",
		c.Protocol,
		c.ClientAddr,
		c.ClientPort,
		c.ServerAddr,
		c.ServerPort,
		c.stateString())
}

// ConnectionManager manages multiple connections with timeouts and limits
type ConnectionManager struct {
	connections    map[string]*Connection
	mutex          sync.RWMutex
	maxConnections int
	timeout        time.Duration
	
	// Statistics
	totalConnections int64
	activeConnections int64
}

type ConnectionManagerStats struct {
	TotalConnections  int64
	ActiveConnections int64
}

// ConnectionIDForPacket returns the normalized connection ID for a packet.
func ConnectionIDForPacket(packet *Packet) string {
	return generateConnectionID(packet)
}

// NewConnectionManager creates a new connection manager
func NewConnectionManager(maxConnections int, timeout time.Duration) *ConnectionManager {
	return &ConnectionManager{
		connections:    make(map[string]*Connection),
		maxConnections: maxConnections,
		timeout:        timeout,
	}
}

// GetOrCreateConnection gets an existing connection or creates a new one
func (cm *ConnectionManager) GetOrCreateConnection(packet *Packet) *Connection {
	connID := generateConnectionID(packet)
	
	cm.mutex.Lock()
	defer cm.mutex.Unlock()
	
	if conn, exists := cm.connections[connID]; exists {
		return conn
	}
	
	// Check if we need to clean up old connections
	if len(cm.connections) >= cm.maxConnections {
		cm.cleanupOldConnections()
	}
	
	// Create new connection
	conn := NewConnection(packet)
	cm.connections[connID] = conn
	cm.totalConnections++
	cm.activeConnections++
	
	return conn
}

// cleanupOldConnections removes old or closed connections
func (cm *ConnectionManager) cleanupOldConnections() {
	now := time.Now()
	toDelete := make([]string, 0)
	
	for id, conn := range cm.connections {
		if conn.IsClosed() || now.Sub(conn.EndTime) > cm.timeout {
			toDelete = append(toDelete, id)
		}
	}
	
	for _, id := range toDelete {
		delete(cm.connections, id)
		cm.activeConnections--
	}
}

// GetConnection returns a connection by ID
func (cm *ConnectionManager) GetConnection(id string) (*Connection, bool) {
	cm.mutex.RLock()
	defer cm.mutex.RUnlock()
	
	conn, exists := cm.connections[id]
	return conn, exists
}

// AddConnection registers an externally created connection.
func (cm *ConnectionManager) AddConnection(conn *Connection) {
	if conn == nil {
		return
	}
	cm.mutex.Lock()
	defer cm.mutex.Unlock()
	if _, exists := cm.connections[conn.ID]; !exists {
		cm.totalConnections++
		cm.activeConnections++
	}
	cm.connections[conn.ID] = conn
}

// GetAllConnections returns all active connections
func (cm *ConnectionManager) GetAllConnections() []*Connection {
	cm.mutex.RLock()
	defer cm.mutex.RUnlock()
	
	connections := make([]*Connection, 0, len(cm.connections))
	for _, conn := range cm.connections {
		connections = append(connections, conn)
	}
	
	return connections
}

// Stats returns connection manager statistics
func (cm *ConnectionManager) Stats() (total, active int64) {
	cm.mutex.RLock()
	defer cm.mutex.RUnlock()
	
	return cm.totalConnections, cm.activeConnections
}

// GetStats returns typed connection manager statistics.
func (cm *ConnectionManager) GetStats() ConnectionManagerStats {
	total, active := cm.Stats()
	return ConnectionManagerStats{
		TotalConnections:  total,
		ActiveConnections: active,
	}
}

// Close releases tracked connections.
func (cm *ConnectionManager) Close() {
	cm.mutex.Lock()
	defer cm.mutex.Unlock()
	cm.connections = make(map[string]*Connection)
	cm.activeConnections = 0
}
