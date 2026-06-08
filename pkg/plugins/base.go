// 文件级别注释：
// 插件基础类型与通用行为，提供输出、配置与统计。
package plugins

import (
    "fmt"
    "sync"
    "time"

    "github.com/dshell/go_dshell/pkg/core"
    "github.com/dshell/go_dshell/pkg/output"
)

// BasePlugin provides common functionality for all plugins
type BasePlugin struct {
    name          string
    description   string
    author        string
    version       string
    bpf           string
    outputHandler output.OutputHandler
    config        map[string]interface{}
    stats         PluginStats
    mutex         sync.RWMutex
}

func (bp *BasePlugin) setName(name string) {
    bp.name = name
}

func (bp *BasePlugin) setDescription(description string) {
    bp.description = description
}

func (bp *BasePlugin) setAuthor(author string) {
    bp.author = author
}

func (bp *BasePlugin) setVersion(version string) {
    bp.version = version
}

// PluginStats tracks plugin-specific statistics
type PluginStats struct {
	PacketsProcessed uint64
	ConnectionsProcessed uint64
	AlertsGenerated uint64
	StartTime       time.Time
	LastActivity    time.Time
}

// NewBasePlugin creates a new base plugin
func NewBasePlugin(name, description, author, version string) *BasePlugin {
	return &BasePlugin{
		name:        name,
		description: description,
		author:      author,
		version:     version,
		config:      make(map[string]interface{}),
		stats: PluginStats{
			StartTime: time.Now(),
		},
	}
}

// SetName updates the plugin name.
func (bp *BasePlugin) SetName(name string) {
    if bp == nil {
        return
    }
    bp.mutex.Lock()
    defer bp.mutex.Unlock()
    bp.setName(name)
}

// SetDescription updates the plugin description.
func (bp *BasePlugin) SetDescription(description string) {
    if bp == nil {
        return
    }
    bp.mutex.Lock()
    defer bp.mutex.Unlock()
    bp.setDescription(description)
}

// SetAuthor updates the plugin author.
func (bp *BasePlugin) SetAuthor(author string) {
    if bp == nil {
        return
    }
    bp.mutex.Lock()
    defer bp.mutex.Unlock()
    bp.setAuthor(author)
}

// SetVersion updates the plugin version.
func (bp *BasePlugin) SetVersion(version string) {
    if bp == nil {
        return
    }
    bp.mutex.Lock()
    defer bp.mutex.Unlock()
    bp.setVersion(version)
}

// GetName returns the plugin name
func (bp *BasePlugin) GetName() string {
    return bp.name
}

// Name returns the plugin name (core.Plugin compatibility)
func (bp *BasePlugin) Name() string { return bp.name }

// GetDescription returns the plugin description
func (bp *BasePlugin) GetDescription() string {
    return bp.description
}

// Description returns the plugin description (core.Plugin compatibility)
func (bp *BasePlugin) Description() string { return bp.description }

// GetAuthor returns the plugin author
func (bp *BasePlugin) GetAuthor() string {
    return bp.author
}

// Author returns the plugin author (core.Plugin compatibility)
func (bp *BasePlugin) Author() string { return bp.author }

// GetVersion returns the plugin version
func (bp *BasePlugin) GetVersion() string {
    return bp.version
}

// BPF returns the plugin BPF filter (core.Plugin compatibility)
func (bp *BasePlugin) BPF() string { return bp.bpf }

// SetOutputHandler sets the output handler for the plugin
func (bp *BasePlugin) SetOutputHandler(handler output.OutputHandler) {
    bp.mutex.Lock()
    defer bp.mutex.Unlock()
    bp.outputHandler = handler
}

// GetOutputHandler returns the current output handler
func (bp *BasePlugin) GetOutputHandler() output.OutputHandler {
	bp.mutex.RLock()
	defer bp.mutex.RUnlock()
	return bp.outputHandler
}

// SetConfig sets plugin configuration
func (bp *BasePlugin) SetConfig(config map[string]interface{}) {
    bp.mutex.Lock()
    defer bp.mutex.Unlock()
    bp.config = config
}

// Configure applies configuration. Specific plugins may override this method
// when configuration needs validation or immediate side effects.
func (bp *BasePlugin) Configure(config map[string]interface{}) error {
    bp.SetConfig(config)
    return bp.Initialize()
}

// GetConfig returns plugin configuration
func (bp *BasePlugin) GetConfig() map[string]interface{} {
	bp.mutex.RLock()
	defer bp.mutex.RUnlock()
	configCopy := make(map[string]interface{})
	for k, v := range bp.config {
		configCopy[k] = v
	}
	return configCopy
}

// GetConfigValue returns a specific configuration value
func (bp *BasePlugin) GetConfigValue(key string) (interface{}, bool) {
    bp.mutex.RLock()
    defer bp.mutex.RUnlock()
    value, exists := bp.config[key]
    return value, exists
}

// HandleOptions updates plugin configuration (core.Plugin compatibility)
func (bp *BasePlugin) HandleOptions(options map[string]interface{}) error {
    bp.SetConfig(options)
    return nil
}

// Output sends data to the output handler
func (bp *BasePlugin) Output(data interface{}, fields map[string]interface{}) error {
	bp.mutex.RLock()
	handler := bp.outputHandler
	bp.mutex.RUnlock()

	if handler == nil {
		return fmt.Errorf("no output handler set for plugin %s", bp.name)
	}

	// Add plugin information to fields
	if fields == nil {
		fields = make(map[string]interface{})
	}
	fields["plugin"] = bp.name
	fields["plugin_version"] = bp.version

	return handler.Write(data, fields)
}

// Alert sends an alert with high priority
func (bp *BasePlugin) Alert(message string, fields map[string]interface{}) error {
	if fields == nil {
		fields = make(map[string]interface{})
	}
	fields["alert"] = true
	fields["priority"] = "high"

	bp.updateStats(func(stats *PluginStats) {
		stats.AlertsGenerated++
	})

	return bp.Output(message, fields)
}

// Log sends a log message
func (bp *BasePlugin) Log(level, message string, fields map[string]interface{}) error {
	if fields == nil {
		fields = make(map[string]interface{})
	}
	fields["log_level"] = level

	return bp.Output(message, fields)
}

// updateStats safely updates plugin statistics
func (bp *BasePlugin) updateStats(updateFunc func(*PluginStats)) {
	bp.mutex.Lock()
	defer bp.mutex.Unlock()
	updateFunc(&bp.stats)
	bp.stats.LastActivity = time.Now()
}

// GetStats returns current plugin statistics
func (bp *BasePlugin) GetStats() PluginStats {
	bp.mutex.RLock()
	defer bp.mutex.RUnlock()
	return bp.stats
}

// Initialize performs plugin initialization (override in specific plugins)
func (bp *BasePlugin) Initialize() error {
    return nil
}

// Cleanup performs plugin cleanup (override in specific plugins)
func (bp *BasePlugin) Cleanup() error {
    return nil
}

// PreModule hook (core.Plugin compatibility)
func (bp *BasePlugin) PreModule() error { return nil }

// PostModule hook (core.Plugin compatibility)
func (bp *BasePlugin) PostModule() error { return nil }

// PreFile hook (core.Plugin compatibility)
func (bp *BasePlugin) PreFile(filename string) error { return nil }

// PostFile hook (core.Plugin compatibility)
func (bp *BasePlugin) PostFile() error { return nil }

// BasePacketPlugin provides base functionality for packet-level plugins
type BasePacketPlugin struct {
    *BasePlugin
    producedQueue []*core.Packet
}

func (bpp *BasePacketPlugin) ensureBase() {
    if bpp.BasePlugin == nil {
        bpp.BasePlugin = NewBasePlugin("", "", "", "")
    }
}

// NewBasePacketPlugin creates a new base packet plugin
func NewBasePacketPlugin(name, description, author, version string) *BasePacketPlugin {
    return &BasePacketPlugin{
        BasePlugin: NewBasePlugin(name, description, author, version),
        producedQueue: make([]*core.Packet, 0),
    }
}

func (bpp *BasePacketPlugin) SetName(name string) {
    bpp.ensureBase()
    bpp.BasePlugin.SetName(name)
}

func (bpp *BasePacketPlugin) SetDescription(description string) {
    bpp.ensureBase()
    bpp.BasePlugin.SetDescription(description)
}

func (bpp *BasePacketPlugin) SetAuthor(author string) {
    bpp.ensureBase()
    bpp.BasePlugin.SetAuthor(author)
}

func (bpp *BasePacketPlugin) SetVersion(version string) {
    bpp.ensureBase()
    bpp.BasePlugin.SetVersion(version)
}

func (bpp *BasePacketPlugin) Name() string {
    bpp.ensureBase()
    return bpp.BasePlugin.Name()
}

func (bpp *BasePacketPlugin) Description() string {
    bpp.ensureBase()
    return bpp.BasePlugin.Description()
}

func (bpp *BasePacketPlugin) Author() string {
    bpp.ensureBase()
    return bpp.BasePlugin.Author()
}

func (bpp *BasePacketPlugin) BPF() string {
    bpp.ensureBase()
    return bpp.BasePlugin.BPF()
}

func (bpp *BasePacketPlugin) SetOutputHandler(handler output.OutputHandler) {
    bpp.ensureBase()
    bpp.BasePlugin.SetOutputHandler(handler)
}

func (bpp *BasePacketPlugin) GetOutputHandler() output.OutputHandler {
    bpp.ensureBase()
    return bpp.BasePlugin.GetOutputHandler()
}

func (bpp *BasePacketPlugin) SetConfig(config map[string]interface{}) {
    bpp.ensureBase()
    bpp.BasePlugin.SetConfig(config)
}

func (bpp *BasePacketPlugin) GetConfigValue(key string) (interface{}, bool) {
    bpp.ensureBase()
    return bpp.BasePlugin.GetConfigValue(key)
}

func (bpp *BasePacketPlugin) HandleOptions(options map[string]interface{}) error {
    bpp.ensureBase()
    return bpp.BasePlugin.HandleOptions(options)
}

func (bpp *BasePacketPlugin) PreModule() error {
    bpp.ensureBase()
    return bpp.BasePlugin.PreModule()
}

func (bpp *BasePacketPlugin) PostModule() error {
    bpp.ensureBase()
    return bpp.BasePlugin.PostModule()
}

func (bpp *BasePacketPlugin) PreFile(filename string) error {
    bpp.ensureBase()
    return bpp.BasePlugin.PreFile(filename)
}

func (bpp *BasePacketPlugin) PostFile() error {
    bpp.ensureBase()
    return bpp.BasePlugin.PostFile()
}

// ProcessPacket processes a packet (must be implemented by specific plugins)
func (bpp *BasePacketPlugin) ProcessPacket(packet *core.Packet) error {
    bpp.ensureBase()
    bpp.updateStats(func(stats *PluginStats) {
        stats.PacketsProcessed++
    })
    return nil
}

// Filter default implementation accepts all packets (core.Plugin compatibility)
func (bpp *BasePacketPlugin) Filter(packet *core.Packet) bool { return true }

// ConsumePacket processes packet and enqueues it for next plugins (core.Plugin compatibility)
func (bpp *BasePacketPlugin) ConsumePacket(packet *core.Packet) error {
    bpp.ensureBase()
    if err := bpp.ProcessPacket(packet); err != nil {
        return err
    }
    bpp.producedQueue = append(bpp.producedQueue, packet)
    return nil
}

// ProducePackets returns produced packets (core.Plugin compatibility)
func (bpp *BasePacketPlugin) ProducePackets() []*core.Packet {
    bpp.ensureBase()
    produced := bpp.producedQueue
    bpp.producedQueue = make([]*core.Packet, 0)
    return produced
}

// Flush default no-op (core.Plugin compatibility)
func (bpp *BasePacketPlugin) Flush() error { return nil }

// Purge clears queues (core.Plugin compatibility)
func (bpp *BasePacketPlugin) Purge() error {
    bpp.ensureBase()
    bpp.producedQueue = bpp.producedQueue[:0]
    return nil
}

// BaseConnectionPlugin provides base functionality for connection-level plugins
type BaseConnectionPlugin struct {
    *BasePlugin
    connectionManager *core.ConnectionManager
}

func (bcp *BaseConnectionPlugin) ensureBase() {
    if bcp.BasePlugin == nil {
        bcp.BasePlugin = NewBasePlugin("", "", "", "")
    }
    if bcp.connectionManager == nil {
        bcp.connectionManager = core.NewConnectionManager(10000, time.Minute)
    }
}

// NewBaseConnectionPlugin creates a new base connection plugin
func NewBaseConnectionPlugin(name, description, author, version string) *BaseConnectionPlugin {
    return &BaseConnectionPlugin{
        BasePlugin:        NewBasePlugin(name, description, author, version),
        connectionManager: core.NewConnectionManager(10000, time.Minute),
    }
}

func (bcp *BaseConnectionPlugin) SetName(name string) {
    bcp.ensureBase()
    bcp.BasePlugin.SetName(name)
}

func (bcp *BaseConnectionPlugin) SetDescription(description string) {
    bcp.ensureBase()
    bcp.BasePlugin.SetDescription(description)
}

func (bcp *BaseConnectionPlugin) SetAuthor(author string) {
    bcp.ensureBase()
    bcp.BasePlugin.SetAuthor(author)
}

func (bcp *BaseConnectionPlugin) SetOutputHandler(handler output.OutputHandler) {
    bcp.ensureBase()
    bcp.BasePlugin.SetOutputHandler(handler)
}

func (bcp *BaseConnectionPlugin) Name() string {
    bcp.ensureBase()
    return bcp.BasePlugin.Name()
}

func (bcp *BaseConnectionPlugin) Description() string {
    bcp.ensureBase()
    return bcp.BasePlugin.Description()
}

func (bcp *BaseConnectionPlugin) Author() string {
    bcp.ensureBase()
    return bcp.BasePlugin.Author()
}

func (bcp *BaseConnectionPlugin) BPF() string {
    bcp.ensureBase()
    return bcp.BasePlugin.BPF()
}

func (bcp *BaseConnectionPlugin) HandleOptions(options map[string]interface{}) error {
    bcp.ensureBase()
    return bcp.BasePlugin.HandleOptions(options)
}

func (bcp *BaseConnectionPlugin) PreModule() error {
    bcp.ensureBase()
    return bcp.BasePlugin.PreModule()
}

func (bcp *BaseConnectionPlugin) PostModule() error {
    bcp.ensureBase()
    return bcp.BasePlugin.PostModule()
}

func (bcp *BaseConnectionPlugin) PreFile(filename string) error {
    bcp.ensureBase()
    return bcp.BasePlugin.PreFile(filename)
}

func (bcp *BaseConnectionPlugin) PostFile() error {
    bcp.ensureBase()
    return bcp.BasePlugin.PostFile()
}

// ProcessPacket processes a packet and manages connections
func (bcp *BaseConnectionPlugin) ProcessPacket(packet *core.Packet) error {
    bcp.ensureBase()
    bcp.updateStats(func(stats *PluginStats) {
        stats.PacketsProcessed++
    })

	// Get or create connection
	connID := core.ConnectionIDForPacket(packet)
	_, existed := bcp.connectionManager.GetConnection(connID)
	conn := bcp.connectionManager.GetOrCreateConnection(packet)
	if conn == nil {
		return fmt.Errorf("failed to get or create connection")
	}

	if existed {
		conn.AddPacket(packet)
	}

    // Process connection if needed
    return bcp.ProcessConnection(conn)
}

// Filter default implementation accepts all packets (core.Plugin compatibility)
func (bcp *BaseConnectionPlugin) Filter(packet *core.Packet) bool { return true }

// ConsumePacket processes packet in connection context (core.Plugin compatibility)
func (bcp *BaseConnectionPlugin) ConsumePacket(packet *core.Packet) error {
    bcp.ensureBase()
    return bcp.ProcessPacket(packet)
}

// ProducePackets returns no packets for connection plugins (core.Plugin compatibility)
func (bcp *BaseConnectionPlugin) ProducePackets() []*core.Packet { return nil }

// Flush/Purge for connection plugin (core.Plugin compatibility)
func (bcp *BaseConnectionPlugin) Flush() error { return nil }
func (bcp *BaseConnectionPlugin) Purge() error { return nil }

// ProcessConnection processes a connection (must be implemented by specific plugins)
func (bcp *BaseConnectionPlugin) ProcessConnection(conn *core.Connection) error {
    bcp.ensureBase()
	bcp.updateStats(func(stats *PluginStats) {
		stats.ConnectionsProcessed++
	})
	return nil
}

// GetConnectionManager returns the connection manager
func (bcp *BaseConnectionPlugin) GetConnectionManager() *core.ConnectionManager {
	return bcp.connectionManager
}

// Cleanup performs connection plugin cleanup
func (bcp *BaseConnectionPlugin) Cleanup() error {
    // ConnectionManager currently has no explicit Cleanup API; perform base cleanup.
    return bcp.BasePlugin.Cleanup()
}

// PluginRegistry manages available plugins
type PluginRegistry struct {
	plugins map[string]func() core.Plugin
	mutex   sync.RWMutex
}

// NewPluginRegistry creates a new plugin registry
func NewPluginRegistry() *PluginRegistry {
	return &PluginRegistry{
		plugins: make(map[string]func() core.Plugin),
	}
}

// Register registers a plugin factory function
func (pr *PluginRegistry) Register(name string, factory func() core.Plugin) {
	pr.mutex.Lock()
	defer pr.mutex.Unlock()
	pr.plugins[name] = factory
}

// Create creates a plugin instance by name
func (pr *PluginRegistry) Create(name string) (core.Plugin, error) {
	pr.mutex.RLock()
	factory, exists := pr.plugins[name]
	pr.mutex.RUnlock()

	if !exists {
		return nil, fmt.Errorf("plugin %s not found", name)
	}

	return factory(), nil
}

// List returns all registered plugin names
func (pr *PluginRegistry) List() []string {
	pr.mutex.RLock()
	defer pr.mutex.RUnlock()

	names := make([]string, 0, len(pr.plugins))
	for name := range pr.plugins {
		names = append(names, name)
	}
	return names
}

// GetInfo returns information about a plugin
func (pr *PluginRegistry) GetInfo(name string) (map[string]string, error) {
    plugin, err := pr.Create(name)
    if err != nil {
        return nil, err
    }

    info := map[string]string{
        "name":        plugin.Name(),
        "description": plugin.Description(),
        "author":      plugin.Author(),
    }
    // Optional version if plugin exposes it
    if v, ok := plugin.(interface{ GetVersion() string }); ok {
        info["version"] = v.GetVersion()
    }

    return info, nil
}

// Global plugin registry instance
var GlobalRegistry = NewPluginRegistry()

// RegisterPlugin registers a plugin in the global registry
func RegisterPlugin(name string, factory func() core.Plugin) {
	GlobalRegistry.Register(name, factory)
}

// CreatePlugin creates a plugin from the global registry
func CreatePlugin(name string) (core.Plugin, error) {
	return GlobalRegistry.Create(name)
}

// ListPlugins returns all registered plugin names
func ListPlugins() []string {
	return GlobalRegistry.List()
}

// GetPluginInfo returns information about a plugin
func GetPluginInfo(name string) (map[string]string, error) {
	return GlobalRegistry.GetInfo(name)
}
