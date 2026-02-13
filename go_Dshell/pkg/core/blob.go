package core

import (
	"bytes"
	"fmt"
	"sort"
)

// NewBlob creates a new blob from the first packet
func NewBlob(connection *Connection, firstPacket *Packet) *Blob {
	direction := ClientToServer
	if !firstPacket.SrcIP().Equal(connection.ClientAddr) || firstPacket.SrcPort() != connection.ClientPort {
		direction = ServerToClient
	}
	
	blob := &Blob{
		Connection:    connection,
		Direction:     direction,
		Data:          make([]byte, 0),
		StartTime:     firstPacket.Timestamp,
		EndTime:       firstPacket.Timestamp,
		Packets:       make([]*Packet, 0),
		SeqNumbers:    make([]uint32, 0),
		IsReassembled: false,
		HasGaps:       false,
	}
	
	blob.AddPacket(firstPacket)
	return blob
}

// AddPacket adds a packet to the blob
func (b *Blob) AddPacket(packet *Packet) {
	b.mutex.Lock()
	defer b.mutex.Unlock()
	
	b.Packets = append(b.Packets, packet)
	b.EndTime = packet.Timestamp
	
	if packet.IsTCP() && packet.TCP != nil {
		b.SeqNumbers = append(b.SeqNumbers, packet.TCP.Seq)
	}
	
	// Add payload data
	if payload := packet.PayloadData(); len(payload) > 0 {
		b.Data = append(b.Data, payload...)
	}
}

// Reassemble reassembles the blob data from TCP segments
func (b *Blob) Reassemble(allowPadding, allowOverlap bool, padding byte) error {
	b.mutex.Lock()
	defer b.mutex.Unlock()
	
	if !b.hasTCPPackets() {
		// For non-TCP protocols, data is already in order
		b.IsReassembled = true
		return nil
	}
	
	// Create segments with sequence numbers and data
	segments := make([]tcpSegment, 0, len(b.Packets))
	
	for _, packet := range b.Packets {
		if packet.TCP != nil && len(packet.PayloadData()) > 0 {
			segments = append(segments, tcpSegment{
				seq:  packet.TCP.Seq,
				data: packet.PayloadData(),
			})
		}
	}
	
	if len(segments) == 0 {
		b.IsReassembled = true
		return nil
	}
	
	// Sort segments by sequence number
	sort.Slice(segments, func(i, j int) bool {
		return segments[i].seq < segments[j].seq
	})
	
	// Reassemble data
	reassembledData := make([]byte, 0)
	expectedSeq := segments[0].seq
	
	for _, segment := range segments {
		if segment.seq == expectedSeq {
			// Perfect match
			reassembledData = append(reassembledData, segment.data...)
			expectedSeq += uint32(len(segment.data))
		} else if segment.seq > expectedSeq {
			// Gap detected
			gap := segment.seq - expectedSeq
			
			if allowPadding {
				// Fill gap with padding
				for j := uint32(0); j < gap; j++ {
					reassembledData = append(reassembledData, padding)
				}
				reassembledData = append(reassembledData, segment.data...)
				expectedSeq = segment.seq + uint32(len(segment.data))
				b.HasGaps = true
			} else {
				return &DshellError{
					Type:    "SequenceNumberError",
					Message: fmt.Sprintf("gap in sequence at %d, expected %d", segment.seq, expectedSeq),
				}
			}
		} else if segment.seq < expectedSeq {
			// Overlap detected
			overlap := expectedSeq - segment.seq
			
			if allowOverlap {
				if overlap < uint32(len(segment.data)) {
					// Partial overlap, take the non-overlapping part
					nonOverlapData := segment.data[overlap:]
					reassembledData = append(reassembledData, nonOverlapData...)
					expectedSeq += uint32(len(nonOverlapData))
				}
				// Full overlap, skip this segment
			} else {
				return &DshellError{
					Type:    "SequenceNumberError",
					Message: fmt.Sprintf("overlap in sequence at %d, expected %d", segment.seq, expectedSeq),
				}
			}
		}
	}
	
	b.Data = reassembledData
	b.IsReassembled = true
	return nil
}

// tcpSegment represents a TCP segment with sequence number and data
type tcpSegment struct {
	seq  uint32
	data []byte
}

// hasTCPPackets returns true if the blob contains TCP packets
func (b *Blob) hasTCPPackets() bool {
	for _, packet := range b.Packets {
		if packet.IsTCP() {
			return true
		}
	}
	return false
}

// GetPackets returns packets within a specific data range
func (b *Blob) GetPackets(start, end int) []*Packet {
	b.mutex.RLock()
	defer b.mutex.RUnlock()
	
	if start < 0 {
		start = 0
	}
	if end < 0 || end > len(b.Data) {
		end = len(b.Data)
	}
	
	// For simplicity, return all packets if any data is requested
	// In a more sophisticated implementation, we would track which
	// packets contribute to which byte ranges
	if start < len(b.Data) && end > start {
		result := make([]*Packet, len(b.Packets))
		copy(result, b.Packets)
		return result
	}
	
	return []*Packet{}
}

// GetFrames returns frame numbers for packets in a data range
func (b *Blob) GetFrames(start, end int) []int {
	packets := b.GetPackets(start, end)
	frames := make([]int, len(packets))
	
	for i, packet := range packets {
		frames[i] = packet.Frame
	}
	
	return frames
}

// SequenceNumbers returns all sequence numbers in the blob
func (b *Blob) SequenceNumbers() []uint32 {
	b.mutex.RLock()
	defer b.mutex.RUnlock()
	
	seqNums := make([]uint32, len(b.SeqNumbers))
	copy(seqNums, b.SeqNumbers)
	return seqNums
}

// SequenceRange returns the range of sequence numbers
func (b *Blob) SequenceRange() (min, max uint32) {
	b.mutex.RLock()
	defer b.mutex.RUnlock()
	
	if len(b.SeqNumbers) == 0 {
		return 0, 0
	}
	
	min = b.SeqNumbers[0]
	max = b.SeqNumbers[0]
	
	for _, seq := range b.SeqNumbers {
		if seq < min {
			min = seq
		}
		if seq > max {
			max = seq
		}
	}
	
	return min, max
}

// Segments returns sequence number and packet pairs
func (b *Blob) Segments() []SegmentInfo {
	b.mutex.RLock()
	defer b.mutex.RUnlock()
	
	segments := make([]SegmentInfo, 0, len(b.Packets))
	
	for _, packet := range b.Packets {
		if packet.IsTCP() && packet.TCP != nil {
			segments = append(segments, SegmentInfo{
				SeqNumber: packet.TCP.Seq,
				Packet:    packet,
				Data:      packet.PayloadData(),
			})
		}
	}
	
	return segments
}

// SegmentInfo represents information about a TCP segment
type SegmentInfo struct {
	SeqNumber uint32
	Packet    *Packet
	Data      []byte
}

// AllPackets returns all packets in the blob
func (b *Blob) AllPackets() []*Packet {
	b.mutex.RLock()
	defer b.mutex.RUnlock()
	
	packets := make([]*Packet, len(b.Packets))
	copy(packets, b.Packets)
	return packets
}

// DataLength returns the length of the reassembled data
func (b *Blob) DataLength() int {
	b.mutex.RLock()
	defer b.mutex.RUnlock()
	
	return len(b.Data)
}

// GetData returns a copy of the blob data
func (b *Blob) GetData() []byte {
	b.mutex.RLock()
	defer b.mutex.RUnlock()
	
	data := make([]byte, len(b.Data))
	copy(data, b.Data)
	return data
}

// SetData sets the blob data (used for custom reassembly)
func (b *Blob) SetData(data []byte) {
	b.mutex.Lock()
	defer b.mutex.Unlock()
	
	b.Data = make([]byte, len(data))
	copy(b.Data, data)
}

// Info returns blob information for output
func (b *Blob) Info() map[string]interface{} {
	b.mutex.RLock()
	defer b.mutex.RUnlock()
	
	direction := "client_to_server"
	if b.Direction == ServerToClient {
		direction = "server_to_client"
	}
	
	return map[string]interface{}{
		"direction":      direction,
		"start_time":     b.StartTime,
		"end_time":       b.EndTime,
		"data_length":    len(b.Data),
		"packet_count":   len(b.Packets),
		"is_reassembled": b.IsReassembled,
		"has_gaps":       b.HasGaps,
		"seq_count":      len(b.SeqNumbers),
	}
}

// String returns a string representation of the blob
func (b *Blob) String() string {
	direction := "C->S"
	if b.Direction == ServerToClient {
		direction = "S->C"
	}
	
	return fmt.Sprintf("Blob[%s %d bytes %d packets %v-%v]",
		direction,
		len(b.Data),
		len(b.Packets),
		b.StartTime.Format("15:04:05.000"),
		b.EndTime.Format("15:04:05.000"))
}

// Search searches for a pattern in the blob data
func (b *Blob) Search(pattern []byte) []int {
	b.mutex.RLock()
	defer b.mutex.RUnlock()
	
	var matches []int
	data := b.Data
	
	for i := 0; i <= len(data)-len(pattern); i++ {
		if bytes.Equal(data[i:i+len(pattern)], pattern) {
			matches = append(matches, i)
		}
	}
	
	return matches
}

// SearchString searches for a string pattern in the blob data
func (b *Blob) SearchString(pattern string) []int {
	return b.Search([]byte(pattern))
}