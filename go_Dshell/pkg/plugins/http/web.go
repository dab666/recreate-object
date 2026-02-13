// 文件级别注释：
// HTTP 插件：分析 HTTP 请求/响应事务，输出关键信息。
package http

import (
	"bufio"
	"bytes"
	"fmt"
	"net/http"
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
}

// HTTPRequest represents an HTTP request
type HTTPRequest struct {
	Method     string
	URL        string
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
	}

	// Default to track all HTTP methods
	methods := []string{"GET", "POST", "PUT", "DELETE", "HEAD", "OPTIONS", "PATCH", "TRACE", "CONNECT"}
	for _, method := range methods {
		plugin.methodFilter[method] = true
	}

	return plugin
}

// Initialize sets up the plugin
func (wp *WebPlugin) Initialize() error {
	if err := wp.BaseConnectionPlugin.Initialize(); err != nil {
		return err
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
	requests, err := wp.parseHTTPRequests(clientBlob, conn)
	if err != nil {
		return nil, err
	}

	// Parse responses from server blob
	responses, err := wp.parseHTTPResponses(serverBlob, conn)
	if err != nil {
		return nil, err
	}

	// Match requests with responses
	for i, request := range requests {
		var response *HTTPResponse
		if i < len(responses) {
			response = responses[i]
		}

        transaction := &HTTPTransaction{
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

// parseHTTPRequest parses a single HTTP request
func (wp *WebPlugin) parseHTTPRequest(reader *bufio.Reader, conn *core.Connection) (*HTTPRequest, error) {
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
        Version:    version,
        Headers:    make(map[string]string),
        Timestamp:  time.Now(),
        SourceIP:   conn.ClientAddr.String(),
        DestIP:     conn.ServerAddr.String(),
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

// parseHTTPResponse parses a single HTTP response
func (wp *WebPlugin) parseHTTPResponse(reader *bufio.Reader, conn *core.Connection) (*HTTPResponse, error) {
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
        Headers:    make(map[string]string),
        Timestamp:  time.Now(),
        SourceIP:   conn.ServerAddr.String(),
        DestIP:     conn.ClientAddr.String(),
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
	summary := fmt.Sprintf("HTTP %s %s", transaction.Request.Method, transaction.Request.URL)
	if transaction.Response != nil {
		summary += fmt.Sprintf(" -> %d %s", transaction.Response.StatusCode, transaction.Response.Status)
	}

	return wp.Output(summary, fields)
}

// Factory function for plugin registration
func NewWebPluginFactory() core.Plugin {
	return NewWebPlugin()
}

// Register the plugin
func init() {
	plugins.RegisterPlugin("web", NewWebPluginFactory)
}