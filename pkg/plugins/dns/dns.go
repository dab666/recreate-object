// 文件级别注释：
// DNS 插件：解析 DNS 流量，输出查询与响应信息。
package dns

import (
    "encoding/binary"
    "fmt"
    "net"
    "strings"
    "time"

    "github.com/dshell/go_dshell/pkg/core"
    "github.com/dshell/go_dshell/pkg/plugins"
)

// DNSPlugin analyzes DNS traffic and extracts queries/responses
type DNSPlugin struct {
	*plugins.BasePacketPlugin
	trackQueries    bool
	trackResponses  bool
	suspiciousDomains map[string]bool
	domainWhitelist   map[string]bool
	maxDomainLength   int
}

// Configure validates and applies DNS plugin configuration.
func (dp *DNSPlugin) Configure(config map[string]interface{}) error {
	for key, value := range config {
		switch key {
		case "track_queries", "track_responses":
			if _, ok := value.(bool); !ok {
				return fmt.Errorf("%s must be bool", key)
			}
		case "suspicious_domains", "domain_whitelist":
			if _, ok := value.([]string); !ok {
				return fmt.Errorf("%s must be []string", key)
			}
		case "max_domain_length":
			length, ok := value.(int)
			if !ok || length <= 0 || length > 253 {
				return fmt.Errorf("%s must be an integer between 1 and 253", key)
			}
		}
	}
	dp.SetConfig(config)
	return dp.Initialize()
}

// DNSHeader represents a DNS header
type DNSHeader struct {
	ID      uint16
	Flags   uint16
	QDCount uint16
	ANCount uint16
	NSCount uint16
	ARCount uint16
}

// DNSQuery represents a DNS query
type DNSQuery struct {
	Name  string
	Type  uint16
	Class uint16
}

// DNSAnswer represents a DNS answer
type DNSAnswer struct {
	Name     string
	Type     uint16
	Class    uint16
	TTL      uint32
	RDLength uint16
	RData    []byte
}

// DNSMessage represents a complete DNS message
type DNSMessage struct {
	Header    DNSHeader
	Questions []DNSQuery
	Answers   []DNSAnswer
	Authority []DNSAnswer
	Additional []DNSAnswer
	IsQuery   bool
	Timestamp time.Time
	SourceIP  string
	DestIP    string
	SourcePort int
	DestPort   int
}

// NewDNSPlugin creates a new DNS plugin
func NewDNSPlugin() *DNSPlugin {
	plugin := &DNSPlugin{
		BasePacketPlugin: plugins.NewBasePacketPlugin(
			"dns",
			"DNS traffic analyzer",
			"Dshell Team",
			"1.0.0",
		),
		trackQueries:      true,
		trackResponses:    true,
		suspiciousDomains: make(map[string]bool),
		domainWhitelist:   make(map[string]bool),
		maxDomainLength:   253, // RFC maximum
	}

	// Add some common suspicious patterns
	suspiciousPatterns := []string{
		"dga-", "malware", "botnet", "c2", "command", "control",
		"phishing", "suspicious", "blacklist",
	}
	for _, pattern := range suspiciousPatterns {
		plugin.suspiciousDomains[pattern] = true
	}

	return plugin
}

// Initialize sets up the plugin
func (dp *DNSPlugin) Initialize() error {
	if err := dp.BasePacketPlugin.Initialize(); err != nil {
		return err
	}

	// Configure tracking options
	if trackQueries, exists := dp.GetConfigValue("track_queries"); exists {
		if track, ok := trackQueries.(bool); ok {
			dp.trackQueries = track
		}
	}

	if trackResponses, exists := dp.GetConfigValue("track_responses"); exists {
		if track, ok := trackResponses.(bool); ok {
			dp.trackResponses = track
		}
	}

	// Configure suspicious domains
	if domains, exists := dp.GetConfigValue("suspicious_domains"); exists {
		if domainList, ok := domains.([]string); ok {
			dp.suspiciousDomains = make(map[string]bool)
			for _, domain := range domainList {
				dp.suspiciousDomains[strings.ToLower(domain)] = true
			}
		}
	}

	// Configure domain whitelist
	if domains, exists := dp.GetConfigValue("domain_whitelist"); exists {
		if domainList, ok := domains.([]string); ok {
			dp.domainWhitelist = make(map[string]bool)
			for _, domain := range domainList {
				dp.domainWhitelist[strings.ToLower(domain)] = true
			}
		}
	}

	if maxLength, exists := dp.GetConfigValue("max_domain_length"); exists {
		if length, ok := maxLength.(int); ok && length > 0 {
			dp.maxDomainLength = length
		}
	}

	return nil
}

// ProcessPacket analyzes DNS packets
func (dp *DNSPlugin) ProcessPacket(packet *core.Packet) error {
    if err := dp.BasePacketPlugin.ProcessPacket(packet); err != nil {
        return err
    }

    // Only process UDP packets on port 53 (DNS)
    if !packet.IsUDP() || (int(packet.SrcPort()) != 53 && int(packet.DstPort()) != 53) {
        return nil
    }

	// Parse DNS message
	dnsMessage, err := dp.parseDNSMessage(packet)
	if err != nil {
		return nil // Not a valid DNS message, ignore
	}

	// Process based on message type
	if dnsMessage.IsQuery && dp.trackQueries {
		return dp.processQuery(dnsMessage)
	} else if !dnsMessage.IsQuery && dp.trackResponses {
		return dp.processResponse(dnsMessage)
	}

	return nil
}

// parseDNSMessage parses a DNS message from packet data
func (dp *DNSPlugin) parseDNSMessage(packet *core.Packet) (*DNSMessage, error) {
	// Find UDP payload
	udpPayload := dp.extractUDPPayload(packet)
	if len(udpPayload) < 12 {
		return nil, fmt.Errorf("DNS message too short")
	}

    message := &DNSMessage{
        Timestamp:  packet.Timestamp,
        SourceIP:   packet.SrcIP().String(),
        DestIP:     packet.DstIP().String(),
        SourcePort: int(packet.SrcPort()),
        DestPort:   int(packet.DstPort()),
    }

	// Parse header
	message.Header = DNSHeader{
		ID:      binary.BigEndian.Uint16(udpPayload[0:2]),
		Flags:   binary.BigEndian.Uint16(udpPayload[2:4]),
		QDCount: binary.BigEndian.Uint16(udpPayload[4:6]),
		ANCount: binary.BigEndian.Uint16(udpPayload[6:8]),
		NSCount: binary.BigEndian.Uint16(udpPayload[8:10]),
		ARCount: binary.BigEndian.Uint16(udpPayload[10:12]),
	}

	// Determine if this is a query or response
	message.IsQuery = (message.Header.Flags & 0x8000) == 0

	offset := 12

	// Parse questions
	for i := 0; i < int(message.Header.QDCount); i++ {
		query, newOffset, err := dp.parseQuestion(udpPayload, offset)
		if err != nil {
			return nil, err
		}
		message.Questions = append(message.Questions, query)
		offset = newOffset
	}

	// Parse answers
	for i := 0; i < int(message.Header.ANCount); i++ {
		answer, newOffset, err := dp.parseResourceRecord(udpPayload, offset)
		if err != nil {
			break // Some answers might be malformed, continue
		}
		message.Answers = append(message.Answers, answer)
		offset = newOffset
	}

	// Parse authority records
	for i := 0; i < int(message.Header.NSCount); i++ {
		authority, newOffset, err := dp.parseResourceRecord(udpPayload, offset)
		if err != nil {
			break
		}
		message.Authority = append(message.Authority, authority)
		offset = newOffset
	}

	// Parse additional records
	for i := 0; i < int(message.Header.ARCount); i++ {
		additional, newOffset, err := dp.parseResourceRecord(udpPayload, offset)
		if err != nil {
			break
		}
		message.Additional = append(message.Additional, additional)
		offset = newOffset
	}

	return message, nil
}

// extractUDPPayload extracts UDP payload from packet
func (dp *DNSPlugin) extractUDPPayload(packet *core.Packet) []byte {
	// This is a simplified extraction - in a real implementation,
	// you would parse the actual packet layers
	data := packet.Data
	
	// Skip Ethernet (14 bytes), IP (20 bytes minimum), UDP (8 bytes)
	// This is a rough estimate - proper implementation should parse layers
	if len(data) > 42 {
		return data[42:]
	}
	
	return nil
}

// parseQuestion parses a DNS question
func (dp *DNSPlugin) parseQuestion(data []byte, offset int) (DNSQuery, int, error) {
	name, newOffset, err := dp.parseDomainName(data, offset)
	if err != nil {
		return DNSQuery{}, offset, err
	}

	if newOffset+4 > len(data) {
		return DNSQuery{}, offset, fmt.Errorf("question too short")
	}

	query := DNSQuery{
		Name:  name,
		Type:  binary.BigEndian.Uint16(data[newOffset : newOffset+2]),
		Class: binary.BigEndian.Uint16(data[newOffset+2 : newOffset+4]),
	}

	return query, newOffset + 4, nil
}

// parseResourceRecord parses a DNS resource record
func (dp *DNSPlugin) parseResourceRecord(data []byte, offset int) (DNSAnswer, int, error) {
	name, newOffset, err := dp.parseDomainName(data, offset)
	if err != nil {
		return DNSAnswer{}, offset, err
	}

	if newOffset+10 > len(data) {
		return DNSAnswer{}, offset, fmt.Errorf("resource record too short")
	}

	answer := DNSAnswer{
		Name:     name,
		Type:     binary.BigEndian.Uint16(data[newOffset : newOffset+2]),
		Class:    binary.BigEndian.Uint16(data[newOffset+2 : newOffset+4]),
		TTL:      binary.BigEndian.Uint32(data[newOffset+4 : newOffset+8]),
		RDLength: binary.BigEndian.Uint16(data[newOffset+8 : newOffset+10]),
	}

	newOffset += 10

	if newOffset+int(answer.RDLength) > len(data) {
		return DNSAnswer{}, offset, fmt.Errorf("resource record data too short")
	}

	answer.RData = data[newOffset : newOffset+int(answer.RDLength)]

	return answer, newOffset + int(answer.RDLength), nil
}

// parseDomainName parses a domain name from DNS data
func (dp *DNSPlugin) parseDomainName(data []byte, offset int) (string, int, error) {
	var name strings.Builder
	originalOffset := offset
	jumped := false
	visited := make(map[int]bool)

	for {
		if offset >= len(data) {
			return "", originalOffset, fmt.Errorf("domain name parsing exceeded data length")
		}
		if visited[offset] {
			return "", originalOffset, fmt.Errorf("compression pointer loop")
		}
		visited[offset] = true

		length := int(data[offset])

		// Check for compression pointer
		if length&0xC0 == 0xC0 {
			if offset+1 >= len(data) {
				return "", originalOffset, fmt.Errorf("compression pointer incomplete")
			}
			
			pointer := int(binary.BigEndian.Uint16(data[offset:offset+2]) & 0x3FFF)
			if !jumped {
				originalOffset = offset + 2
				jumped = true
			}
			offset = pointer
			continue
		}

		offset++

		if length == 0 {
			break
		}

		if offset+length > len(data) {
			return "", originalOffset, fmt.Errorf("domain name label exceeds data length")
		}

		if name.Len() > 0 {
			name.WriteByte('.')
		}

		name.Write(data[offset : offset+length])
		offset += length
	}

	if !jumped {
		originalOffset = offset
	}

	return name.String(), originalOffset, nil
}

// processQuery processes a DNS query
func (dp *DNSPlugin) processQuery(message *DNSMessage) error {
	for _, question := range message.Questions {
		fields := map[string]interface{}{
			"query_type":  dp.getQueryTypeName(question.Type),
			"query_class": dp.getQueryClassName(question.Class),
			"domain":      question.Name,
			"src_ip":      message.SourceIP,
			"dst_ip":      message.DestIP,
			"src_port":    message.SourcePort,
			"dst_port":    message.DestPort,
			"dns_id":      message.Header.ID,
		}

		// Check for suspicious domains
		if dp.isSuspiciousDomain(question.Name) {
			dp.Alert(fmt.Sprintf("Suspicious DNS query: %s", question.Name), fields)
		}

		// Check for long domain names (possible DGA)
		if len(question.Name) > dp.maxDomainLength {
			dp.Alert(fmt.Sprintf("Unusually long domain name: %s (%d chars)", question.Name, len(question.Name)), fields)
		}

		// Check for unusual query types
		if dp.isUnusualQueryType(question.Type) {
			dp.Alert(fmt.Sprintf("Unusual DNS query type %d for domain: %s", question.Type, question.Name), fields)
		}

		summary := fmt.Sprintf("DNS Query: %s %s", dp.getQueryTypeName(question.Type), question.Name)
		if err := dp.Output(summary, fields); err != nil {
			return err
		}
	}

	return nil
}

// processResponse processes a DNS response
func (dp *DNSPlugin) processResponse(message *DNSMessage) error {
	// Process questions first
	for _, question := range message.Questions {
		fields := map[string]interface{}{
			"query_type":    dp.getQueryTypeName(question.Type),
			"query_class":   dp.getQueryClassName(question.Class),
			"domain":        question.Name,
			"src_ip":        message.SourceIP,
			"dst_ip":        message.DestIP,
			"src_port":      message.SourcePort,
			"dst_port":      message.DestPort,
			"dns_id":        message.Header.ID,
			"answer_count":  len(message.Answers),
			"response_code": (message.Header.Flags & 0x000F),
		}

		// Process answers
		var answers []string
		for _, answer := range message.Answers {
			answerStr := dp.formatAnswer(answer)
			if answerStr != "" {
				answers = append(answers, answerStr)
			}
		}

		if len(answers) > 0 {
			fields["answers"] = answers
		}

		// Check response code
		responseCode := message.Header.Flags & 0x000F
		if responseCode != 0 {
			fields["error"] = dp.getResponseCodeName(responseCode)
			dp.Alert(fmt.Sprintf("DNS error response for %s: %s", question.Name, dp.getResponseCodeName(responseCode)), fields)
		}

		summary := fmt.Sprintf("DNS Response: %s %s", dp.getQueryTypeName(question.Type), question.Name)
		if len(answers) > 0 {
			summary += fmt.Sprintf(" -> %s", strings.Join(answers, ", "))
		}

		if err := dp.Output(summary, fields); err != nil {
			return err
		}
	}

	return nil
}

// isSuspiciousDomain checks if a domain is suspicious
func (dp *DNSPlugin) isSuspiciousDomain(domain string) bool {
	domain = strings.ToLower(domain)

	// Check whitelist first
	if dp.domainWhitelist[domain] {
		return false
	}

	// Check suspicious patterns
	for pattern := range dp.suspiciousDomains {
		if strings.Contains(domain, pattern) {
			return true
		}
	}

	return false
}

// isUnusualQueryType checks if a query type is unusual
func (dp *DNSPlugin) isUnusualQueryType(qtype uint16) bool {
	commonTypes := map[uint16]bool{
		1:  true, // A
		2:  true, // NS
		5:  true, // CNAME
		6:  true, // SOA
		12: true, // PTR
		15: true, // MX
		16: true, // TXT
		28: true, // AAAA
	}

	return !commonTypes[qtype]
}

// formatAnswer formats a DNS answer for display
func (dp *DNSPlugin) formatAnswer(answer DNSAnswer) string {
	switch answer.Type {
	case 1: // A record
		if len(answer.RData) == 4 {
			return net.IP(answer.RData).String()
		}
	case 28: // AAAA record
		if len(answer.RData) == 16 {
			return net.IP(answer.RData).String()
		}
	case 5: // CNAME
		// Parse domain name from RData
		name, _, err := dp.parseDomainName(answer.RData, 0)
		if err == nil {
			return name
		}
	case 15: // MX record
		if len(answer.RData) >= 2 {
			priority := binary.BigEndian.Uint16(answer.RData[0:2])
			name, _, err := dp.parseDomainName(answer.RData, 2)
			if err == nil {
				return fmt.Sprintf("%d %s", priority, name)
			}
		}
	case 16: // TXT record
		return string(answer.RData)
	}

	return ""
}

// Helper functions for DNS constants
func (dp *DNSPlugin) getQueryTypeName(qtype uint16) string {
	types := map[uint16]string{
		1: "A", 2: "NS", 5: "CNAME", 6: "SOA", 12: "PTR", 15: "MX", 16: "TXT", 28: "AAAA",
	}
	if name, exists := types[qtype]; exists {
		return name
	}
	return fmt.Sprintf("TYPE%d", qtype)
}

func (dp *DNSPlugin) getQueryClassName(qclass uint16) string {
	if qclass == 1 {
		return "IN"
	}
	return fmt.Sprintf("CLASS%d", qclass)
}

func (dp *DNSPlugin) getResponseCodeName(rcode uint16) string {
	codes := map[uint16]string{
		0: "NOERROR", 1: "FORMERR", 2: "SERVFAIL", 3: "NXDOMAIN", 4: "NOTIMP", 5: "REFUSED",
	}
	if name, exists := codes[rcode]; exists {
		return name
	}
	return fmt.Sprintf("RCODE%d", rcode)
}

// String returns a compact human-readable DNS message summary.
func (m *DNSMessage) String() string {
	if m == nil {
		return ""
	}
	var parts []string
	parts = append(parts, fmt.Sprintf("DNS id=%04x", m.Header.ID))
	formatter := NewDNSPlugin()
	for _, question := range m.Questions {
		parts = append(parts, fmt.Sprintf("q=%s type=%s", question.Name, formatter.getQueryTypeName(question.Type)))
	}
	for _, answer := range m.Answers {
		if formatted := formatter.formatAnswer(answer); formatted != "" {
			parts = append(parts, fmt.Sprintf("a=%s", formatted))
		}
	}
	return strings.Join(parts, " ")
}

// Factory function for plugin registration
func NewDNSPluginFactory() core.Plugin {
	return NewDNSPlugin()
}

// Register the plugin
func init() {
	plugins.RegisterPlugin("dns", NewDNSPluginFactory)
}
