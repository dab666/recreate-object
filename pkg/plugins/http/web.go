// 文件级别注释：
// HTTP 插件：分析 HTTP 请求/响应事务，输出关键信息。
package http

import (
	"bufio"
	"bytes"
	"fmt"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"time"

    "github.com/dshell/go_dshell/pkg/core"
    "github.com/dshell/go_dshell/pkg/plugins"
)

// WebPlugin analyzes HTTP traffic and extracts web requests/responses
type WebPlugin struct {
	*plugins.BaseConnectionPlugin
	extractHeaders bool
	extractBody    bool
	maxBodySize    int
	userAgentRegex *regexp.Regexp
	methodFilter   map[string]bool
	trackRequests  bool
	trackResponses bool
	transactions   map[string]*HTTPTransaction
}

// HTTPRequest represents an HTTP request
type HTTPRequest struct {
	Method     string
	URL        string
	URI        string
	Version    string
	Headers    map[string]string
	Body       []byte
	Timestamp  time.Time
	SourceIP   string
	DestIP     string
	SourcePort int
	DestPort   int
}

// HTTPResponse represents an HTTP response
type HTTPResponse struct {
	Version    string
	StatusCode int
	Status     string
	StatusText string
	Headers    map[string]string
	Body       []byte
	Timestamp  time.Time
	SourceIP   string
	DestIP     string
	SourcePort int
	DestPort   int
}

// HTTPTransaction represents a complete HTTP request/response pair
type HTTPTransaction struct {
	ID         string
	Timestamp  time.Time
	SrcIP      string
	DstIP      string
	SrcPort    int
	DstPort    int
	Request    *HTTPRequest
	Response   *HTTPResponse
	Duration   time.Duration
	BytesIn    int
	BytesOut   int
	ConnectionID string
}

// NewWebPlugin creates a new web plugin
func NewWebPlugin() *WebPlugin {
	plugin := &WebPlugin{
		BaseConnectionPlugin: plugins.NewBaseConnectionPlugin(
			"web",
			"HTTP traffic analyzer",
			"Dshell Team",
			"1.0.0",
		),
		extractHeaders: true,
		extractBody:    false,
		maxBodySize:    8192,
		methodFilter:   make(map[string]bool),
		trackRequests:  true,
		trackResponses: true,
		transactions:   make(map[string]*HTTPTransaction),
	}

	// Default to track all HTTP methods
	methods := []string{"GET", "POST", "PUT", "DELETE", "HEAD", "OPTIONS", "PATCH", "TRACE", "CONNECT"}
	for _, method := range methods {
		plugin.methodFilter[method] = true
	}

	return plugin
}

// Configure validates and applies HTTP plugin configuration.
func (wp *WebPlugin) Configure(config map[string]interface{}) error {
	for key, value := range config {
		switch key {
		case "track_requests", "track_responses", "extract_headers", "extract_body":
			if _, ok := value.(bool); !ok {
				return fmt.Errorf("%s must be bool", key)
			}
		case "max_body_size":
			size, ok := value.(int)
			if !ok || size <= 0 {
				return fmt.Errorf("%s must be a positive integer", key)
			}
		case "methods":
			if _, ok := value.([]string); !ok {
				return fmt.Errorf("%s must be []string", key)
			}
		case "user_agent_pattern":
			if _, ok := value.(string); !ok {
				return fmt.Errorf("%s must be string", key)
			}
		}
	}
	wp.SetConfig(config)
	return wp.Initialize()
}

// Initialize sets up the plugin
func (wp *WebPlugin) Initialize() error {
	if err := wp.BaseConnectionPlugin.Initialize(); err != nil {
		return err
	}

	if trackRequests, exists := wp.GetConfigValue("track_requests"); exists {
		if track, ok := trackRequests.(bool); ok {
			wp.trackRequests = track
		}
	}
	if trackResponses, exists := wp.GetConfigValue("track_responses"); exists {
		if track, ok := trackResponses.(bool); ok {
			wp.trackResponses = track
		}
	}

	// Compile user agent regex if needed
	if uaPattern, exists := wp.GetConfigValue("user_agent_pattern"); exists {
		if pattern, ok := uaPattern.(string); ok && pattern != "" {
			regex, err := regexp.Compile(pattern)
			if err != nil {
				return fmt.Errorf("invalid user agent regex: %v", err)
			}
			wp.userAgentRegex = regex
		}
	}

	// Configure extraction options
	if extractHeaders, exists := wp.GetConfigValue("extract_headers"); exists {
		if extract, ok := extractHeaders.(bool); ok {
			wp.extractHeaders = extract
		}
	}

	if extractBody, exists := wp.GetConfigValue("extract_body"); exists {
		if extract, ok := extractBody.(bool); ok {
			wp.extractBody = extract
		}
	}

	if maxBodySize, exists := wp.GetConfigValue("max_body_size"); exists {
		if size, ok := maxBodySize.(int); ok && size > 0 {
			wp.maxBodySize = size
		}
	}

	// Configure method filter
	if methods, exists := wp.GetConfigValue("methods"); exists {
		if methodList, ok := methods.([]string); ok {
			wp.methodFilter = make(map[string]bool)
			for _, method := range methodList {
				wp.methodFilter[strings.ToUpper(method)] = true
			}
		}
	}

	return nil
}

// ProcessConnection analyzes HTTP traffic in a connection
func (wp *WebPlugin) ProcessConnection(conn *core.Connection) error {
    if err := wp.BaseConnectionPlugin.ProcessConnection(conn); err != nil {
        return err
    }

    // Only process TCP connections on HTTP ports
    if !wp.isHTTPConnection(conn) {
        return nil
    }

    // Build blobs from connection packets (client/server)
    var clientBlob, serverBlob *core.Blob
    clientPackets := conn.GetClientPackets()
    if len(clientPackets) > 0 {
        clientBlob = core.NewBlob(conn, clientPackets[0])
        for i := 1; i < len(clientPackets); i++ {
            clientBlob.AddPacket(clientPackets[i])
        }
    }
    serverPackets := conn.GetServerPackets()
    if len(serverPackets) > 0 {
        serverBlob = core.NewBlob(conn, serverPackets[0])
        for i := 1; i < len(serverPackets); i++ {
            serverBlob.AddPacket(serverPackets[i])
        }
    }

	if clientBlob == nil && len(conn.ClientBlobs) > 0 {
		clientBlob = conn.ClientBlobs[0]
	}
	if serverBlob == nil && len(conn.ServerBlobs) > 0 {
		serverBlob = conn.ServerBlobs[0]
	}
	if clientBlob == nil || serverBlob == nil {
		return nil
	}

	// Parse HTTP transactions
	transactions, err := wp.parseHTTPTransactions(conn, clientBlob, serverBlob)
	if err != nil {
		return err
	}

	// Output each transaction
	for _, transaction := range transactions {
		if transaction.ID == "" {
			transaction.ID = fmt.Sprintf("%s-%d", conn.ID, len(wp.transactions)+1)
		}
		if transaction.Timestamp.IsZero() {
			transaction.Timestamp = time.Now()
		}
		wp.transactions[transaction.ID] = transaction
		if err := wp.outputTransaction(transaction); err != nil {
			wp.Log("error", fmt.Sprintf("Failed to output transaction: %v", err), nil)
		}
	}

	return nil
}

// isHTTPConnection checks if this connection is likely HTTP traffic
func (wp *WebPlugin) isHTTPConnection(conn *core.Connection) bool {
	// Check common HTTP ports
	httpPorts := map[int]bool{
		80: true, 443: true, 8080: true, 8443: true, 8000: true, 8888: true,
		3000: true, 5000: true, 9000: true, 9080: true, 9443: true,
	}

    return httpPorts[int(conn.ServerPort)] || httpPorts[int(conn.ClientPort)]
}

// parseHTTPTransactions extracts HTTP request/response pairs from connection blobs
func (wp *WebPlugin) parseHTTPTransactions(conn *core.Connection, clientBlob, serverBlob *core.Blob) ([]*HTTPTransaction, error) {
	var transactions []*HTTPTransaction

	// Parse requests from client blob
	var requests []*HTTPRequest
	if wp.trackRequests {
		var err error
		requests, err = wp.parseHTTPRequests(clientBlob, conn)
		if err != nil {
			return nil, err
		}
	}

	// Parse responses from server blob
	var responses []*HTTPResponse
	if wp.trackResponses {
		var err error
		responses, err = wp.parseHTTPResponses(serverBlob, conn)
		if err != nil {
			return nil, err
		}
	}

	// Match requests with responses
	for i, request := range requests {
		var response *HTTPResponse
		if i < len(responses) {
			response = responses[i]
		}

        transaction := &HTTPTransaction{
			ID:           fmt.Sprintf("%s-%d", conn.ID, i+1),
			Timestamp:    request.Timestamp,
			SrcIP:        request.SourceIP,
			DstIP:        request.DestIP,
			SrcPort:      request.SourcePort,
			DstPort:      request.DestPort,
            Request:      request,
            Response:     response,
            ConnectionID: conn.ID,
        }

		if request != nil {
			transaction.BytesOut = len(request.Body)
		}
		if response != nil {
			transaction.BytesIn = len(response.Body)
			if request != nil {
				transaction.Duration = response.Timestamp.Sub(request.Timestamp)
			}
		}

		transactions = append(transactions, transaction)
	}

	return transactions, nil
}

// parseHTTPRequests parses HTTP requests from a blob
func (wp *WebPlugin) parseHTTPRequests(blob *core.Blob, conn *core.Connection) ([]*HTTPRequest, error) {
	var requests []*HTTPRequest
	data := blob.GetData()

	reader := bufio.NewReader(bytes.NewReader(data))
	
	for {
		request, err := wp.parseHTTPRequest(reader, conn)
		if err != nil {
			break
		}
		if request != nil {
			requests = append(requests, request)
		}
	}

	return requests, nil
}

func (wp *WebPlugin) parseHTTPRequestBytes(data []byte) *HTTPRequest {
	conn := &core.Connection{}
	request, err := wp.parseHTTPRequestReader(bufio.NewReader(bytes.NewReader(data)), conn)
	if err != nil {
		return nil
	}
	return request
}

// parseHTTPRequest parses a single HTTP request
func (wp *WebPlugin) parseHTTPRequest(reader *bufio.Reader, conn *core.Connection) (*HTTPRequest, error) {
	return wp.parseHTTPRequestReader(reader, conn)
}

func (wp *WebPlugin) parseHTTPRequestReader(reader *bufio.Reader, conn *core.Connection) (*HTTPRequest, error) {
    // Read request line
    line, _, err := reader.ReadLine()
    if err != nil {
        return nil, err
    }

	requestLine := string(line)
	parts := strings.Fields(requestLine)
	if len(parts) < 3 {
		return nil, fmt.Errorf("invalid request line")
	}

	method := parts[0]
	uri := parts[1]
	version := parts[2]

	// Check method filter
	if !wp.methodFilter[method] {
		return nil, nil
	}

    request := &HTTPRequest{
        Method:     method,
        URL:        uri,
		URI:        uri,
        Version:    version,
        Headers:    make(map[string]string),
        Timestamp:  time.Now(),
        SourceIP:   ipString(conn.ClientAddr),
        DestIP:     ipString(conn.ServerAddr),
        SourcePort: int(conn.ClientPort),
        DestPort:   int(conn.ServerPort),
    }

	// Parse headers
	if wp.extractHeaders {
		for {
            line, _, err := reader.ReadLine()
            if err != nil {
                break
            }
			
			headerLine := string(line)
			if headerLine == "" {
				break // End of headers
			}

			if colonIndex := strings.Index(headerLine, ":"); colonIndex > 0 {
				key := strings.TrimSpace(headerLine[:colonIndex])
				value := strings.TrimSpace(headerLine[colonIndex+1:])
				request.Headers[key] = value
			}
		}
	}

	// Parse body if enabled
	if wp.extractBody {
		if contentLengthStr, exists := request.Headers["Content-Length"]; exists {
			if contentLength, err := strconv.Atoi(contentLengthStr); err == nil && contentLength > 0 {
				bodySize := contentLength
				if bodySize > wp.maxBodySize {
					bodySize = wp.maxBodySize
				}

				body := make([]byte, bodySize)
				n, _ := reader.Read(body)
				request.Body = body[:n]
			}
		}
	}

	return request, nil
}

// parseHTTPResponses parses HTTP responses from a blob
func (wp *WebPlugin) parseHTTPResponses(blob *core.Blob, conn *core.Connection) ([]*HTTPResponse, error) {
	var responses []*HTTPResponse
	data := blob.GetData()

	reader := bufio.NewReader(bytes.NewReader(data))
	
	for {
		response, err := wp.parseHTTPResponse(reader, conn)
		if err != nil {
			break
		}
		if response != nil {
			responses = append(responses, response)
		}
	}

	return responses, nil
}

func (wp *WebPlugin) parseHTTPResponseBytes(data []byte) *HTTPResponse {
	conn := &core.Connection{}
	response, err := wp.parseHTTPResponseReader(bufio.NewReader(bytes.NewReader(data)), conn)
	if err != nil {
		return nil
	}
	return response
}

// parseHTTPResponse parses a single HTTP response
func (wp *WebPlugin) parseHTTPResponse(reader *bufio.Reader, conn *core.Connection) (*HTTPResponse, error) {
	return wp.parseHTTPResponseReader(reader, conn)
}

func (wp *WebPlugin) parseHTTPResponseReader(reader *bufio.Reader, conn *core.Connection) (*HTTPResponse, error) {
    // Read status line
    line, _, err := reader.ReadLine()
    if err != nil {
        return nil, err
    }

	statusLine := string(line)
	parts := strings.Fields(statusLine)
	if len(parts) < 2 {
		return nil, fmt.Errorf("invalid status line")
	}

	version := parts[0]
	statusCodeStr := parts[1]
	statusCode, err := strconv.Atoi(statusCodeStr)
	if err != nil {
		return nil, fmt.Errorf("invalid status code")
	}

	status := strings.Join(parts[2:], " ")

    response := &HTTPResponse{
        Version:    version,
        StatusCode: statusCode,
        Status:     status,
		StatusText: status,
        Headers:    make(map[string]string),
        Timestamp:  time.Now(),
        SourceIP:   ipString(conn.ServerAddr),
        DestIP:     ipString(conn.ClientAddr),
        SourcePort: int(conn.ServerPort),
        DestPort:   int(conn.ClientPort),
    }

	// Parse headers
	if wp.extractHeaders {
		for {
            line, _, err := reader.ReadLine()
            if err != nil {
                break
            }
			
			headerLine := string(line)
			if headerLine == "" {
				break // End of headers
			}

			if colonIndex := strings.Index(headerLine, ":"); colonIndex > 0 {
				key := strings.TrimSpace(headerLine[:colonIndex])
				value := strings.TrimSpace(headerLine[colonIndex+1:])
				response.Headers[key] = value
			}
		}
	}

	// Parse body if enabled
	if wp.extractBody {
		if contentLengthStr, exists := response.Headers["Content-Length"]; exists {
			if contentLength, err := strconv.Atoi(contentLengthStr); err == nil && contentLength > 0 {
				bodySize := contentLength
				if bodySize > wp.maxBodySize {
					bodySize = wp.maxBodySize
				}

				body := make([]byte, bodySize)
				n, _ := reader.Read(body)
				response.Body = body[:n]
			}
		}
	}

	return response, nil
}

// outputTransaction outputs an HTTP transaction
func (wp *WebPlugin) outputTransaction(transaction *HTTPTransaction) error {
	fields := map[string]interface{}{
		"connection_id": transaction.ConnectionID,
		"bytes_in":      transaction.BytesIn,
		"bytes_out":     transaction.BytesOut,
	}

	if transaction.Duration > 0 {
		fields["duration_ms"] = transaction.Duration.Milliseconds()
	}

	// Add request information
	if req := transaction.Request; req != nil {
		fields["method"] = req.Method
		fields["url"] = req.URL
		fields["version"] = req.Version
		fields["src_ip"] = req.SourceIP
		fields["dst_ip"] = req.DestIP
		fields["src_port"] = req.SourcePort
		fields["dst_port"] = req.DestPort
		fields["request_timestamp"] = req.Timestamp

		// Add interesting headers
		if wp.extractHeaders && len(req.Headers) > 0 {
			if userAgent, exists := req.Headers["User-Agent"]; exists {
				fields["user_agent"] = userAgent
				
				// Check user agent pattern if configured
				if wp.userAgentRegex != nil && wp.userAgentRegex.MatchString(userAgent) {
					wp.Alert(fmt.Sprintf("Suspicious User-Agent detected: %s", userAgent), fields)
				}
			}
			
			if host, exists := req.Headers["Host"]; exists {
				fields["host"] = host
			}
			
			if referer, exists := req.Headers["Referer"]; exists {
				fields["referer"] = referer
			}
		}

		// Parse URL for additional information
		if parsedURL, err := url.Parse(req.URL); err == nil {
			if parsedURL.Path != "" {
				fields["path"] = parsedURL.Path
			}
			if parsedURL.RawQuery != "" {
				fields["query"] = parsedURL.RawQuery
			}
		}
	}

	// Add response information
	if resp := transaction.Response; resp != nil {
		fields["status_code"] = resp.StatusCode
		fields["status"] = resp.Status
		fields["response_timestamp"] = resp.Timestamp

		if wp.extractHeaders && len(resp.Headers) > 0 {
			if contentType, exists := resp.Headers["Content-Type"]; exists {
				fields["content_type"] = contentType
			}
			
			if server, exists := resp.Headers["Server"]; exists {
				fields["server"] = server
			}
		}

		// Alert on interesting status codes
		if resp.StatusCode >= 400 {
			wp.Alert(fmt.Sprintf("HTTP Error %d: %s", resp.StatusCode, resp.Status), fields)
		}
	}

	// Create summary message
	if transaction.Request == nil {
		return nil
	}
	summary := fmt.Sprintf("HTTP %s %s", transaction.Request.Method, transaction.Request.URL)
	if transaction.Response != nil {
		summary += fmt.Sprintf(" -> %d %s", transaction.Response.StatusCode, transaction.Response.Status)
	}

	return wp.Output(summary, fields)
}

func ipString(ip interface{ String() string }) string {
	if ip == nil {
		return ""
	}
	return ip.String()
}

func (r *HTTPRequest) String() string {
	if r == nil {
		return ""
	}
	uri := r.URL
	if uri == "" {
		uri = r.URI
	}
	return fmt.Sprintf("%s %s %s", r.Method, uri, r.Version)
}

func (r *HTTPResponse) String() string {
	if r == nil {
		return ""
	}
	status := r.Status
	if status == "" {
		status = r.StatusText
	}
	return fmt.Sprintf("%s %d %s", r.Version, r.StatusCode, status)
}

func (t *HTTPTransaction) String() string {
	if t == nil {
		return ""
	}
	var parts []string
	if t.ID != "" {
		parts = append(parts, t.ID)
	}
	if t.Request != nil {
		parts = append(parts, t.Request.String())
	}
	if t.Response != nil {
		parts = append(parts, t.Response.String())
	}
	return strings.Join(parts, " ")
}

// Factory function for plugin registration
func NewWebPluginFactory() core.Plugin {
	return NewWebPlugin()
}

// Register the plugin
func init() {
	plugins.RegisterPlugin("web", NewWebPluginFactory)
}
