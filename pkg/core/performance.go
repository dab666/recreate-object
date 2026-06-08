package core

import (
	"context"
	"runtime"
	"runtime/debug"
	"sync"
	"sync/atomic"
	"time"
)

// PerformanceConfig holds performance-related configuration
type PerformanceConfig struct {
	// Worker pool settings
	MaxWorkers       int           `json:"max_workers"`
	WorkerQueueSize  int           `json:"worker_queue_size"`
	WorkerTimeout    time.Duration `json:"worker_timeout"`
	
	// Memory management
	MaxMemoryMB      int64         `json:"max_memory_mb"`
	GCPercent        int           `json:"gc_percent"`
	
	// Connection management
	MaxConnections   int           `json:"max_connections"`
	ConnectionTTL    time.Duration `json:"connection_ttl"`
	CleanupInterval  time.Duration `json:"cleanup_interval"`
	
	// Buffer settings
	PacketBufferSize int           `json:"packet_buffer_size"`
	ReadBufferSize   int           `json:"read_buffer_size"`
	WriteBufferSize  int           `json:"write_buffer_size"`
	
	// Batch processing
	BatchSize        int           `json:"batch_size"`
	BatchTimeout     time.Duration `json:"batch_timeout"`
}

// DefaultPerformanceConfig returns default performance configuration
func DefaultPerformanceConfig() *PerformanceConfig {
	return &PerformanceConfig{
		MaxWorkers:       runtime.NumCPU() * 2,
		WorkerQueueSize:  1000,
		WorkerTimeout:    30 * time.Second,
		MaxMemoryMB:      1024,
		GCPercent:        100,
		MaxConnections:   10000,
		ConnectionTTL:    5 * time.Minute,
		CleanupInterval:  30 * time.Second,
		PacketBufferSize: 65536,
		ReadBufferSize:   4096,
		WriteBufferSize:  4096,
		BatchSize:        100,
		BatchTimeout:     100 * time.Millisecond,
	}
}

// WorkerPool manages a pool of workers for packet processing
type WorkerPool struct {
	workers    int
	queue      chan func()
	wg         sync.WaitGroup
	ctx        context.Context
	cancel     context.CancelFunc
	stats      *WorkerPoolStats
}

// WorkerPoolStats tracks worker pool statistics
type WorkerPoolStats struct {
	// 64-bit fields must be first for proper alignment on 32-bit systems
	TasksProcessed   int64 `json:"tasks_processed"`
	TasksQueued      int64 `json:"tasks_queued"`
	TasksFailed      int64 `json:"tasks_failed"`
	AverageTaskTime  int64 `json:"average_task_time_ns"`
	TotalTaskTime    int64 `json:"total_task_time_ns"`
	// 32-bit fields can follow
	WorkersActive    int32 `json:"workers_active"`
	WorkersIdle      int32 `json:"workers_idle"`
	QueueLength      int32 `json:"queue_length"`
}

// NewWorkerPool creates a new worker pool
func NewWorkerPool(workers, queueSize int) *WorkerPool {
	ctx, cancel := context.WithCancel(context.Background())
	
	pool := &WorkerPool{
		workers: workers,
		queue:   make(chan func(), queueSize),
		ctx:     ctx,
		cancel:  cancel,
		stats:   &WorkerPoolStats{},
	}
	
	// Start workers
	for i := 0; i < workers; i++ {
		pool.wg.Add(1)
		go pool.worker()
	}
	
	return pool
}

// worker is the main worker goroutine
func (wp *WorkerPool) worker() {
	defer wp.wg.Done()
	
	for {
		select {
		case task := <-wp.queue:
			if task == nil {
				return
			}
			
			atomic.AddInt32(&wp.stats.WorkersActive, 1)
			atomic.AddInt32(&wp.stats.WorkersIdle, -1)
			
			start := time.Now()
			
			// Execute task with panic recovery
			func() {
				defer func() {
					if r := recover(); r != nil {
						atomic.AddInt64(&wp.stats.TasksFailed, 1)
					}
				}()
				task()
			}()
			
			duration := time.Since(start)
			atomic.AddInt64(&wp.stats.TasksProcessed, 1)
			atomic.AddInt64(&wp.stats.TotalTaskTime, duration.Nanoseconds())
			
			atomic.AddInt32(&wp.stats.WorkersActive, -1)
			atomic.AddInt32(&wp.stats.WorkersIdle, 1)
			
		case <-wp.ctx.Done():
			return
		}
	}
}

// Submit submits a task to the worker pool
func (wp *WorkerPool) Submit(task func()) bool {
	select {
	case wp.queue <- task:
		atomic.AddInt64(&wp.stats.TasksQueued, 1)
		atomic.AddInt32(&wp.stats.QueueLength, 1)
		return true
	default:
		return false
	}
}

// SubmitWithTimeout submits a task with timeout
func (wp *WorkerPool) SubmitWithTimeout(task func(), timeout time.Duration) bool {
	timer := time.NewTimer(timeout)
	defer timer.Stop()
	
	select {
	case wp.queue <- task:
		atomic.AddInt64(&wp.stats.TasksQueued, 1)
		atomic.AddInt32(&wp.stats.QueueLength, 1)
		return true
	case <-timer.C:
		return false
	}
}

// Stats returns current worker pool statistics
func (wp *WorkerPool) Stats() WorkerPoolStats {
	stats := *wp.stats
	stats.QueueLength = int32(len(wp.queue))
	
	// Calculate average task time
	totalTasks := atomic.LoadInt64(&stats.TasksProcessed)
	if totalTasks > 0 {
		stats.AverageTaskTime = atomic.LoadInt64(&stats.TotalTaskTime) / totalTasks
	}
	
	return stats
}

// Close shuts down the worker pool
func (wp *WorkerPool) Close() {
	wp.cancel()
	close(wp.queue)
	wp.wg.Wait()
}

// MemoryManager manages memory usage and garbage collection
type MemoryManager struct {
	maxMemoryBytes int64
	gcPercent      int
	stats          *MemoryStats
	ticker         *time.Ticker
	done           chan bool
}

// MemoryStats tracks memory usage statistics
type MemoryStats struct {
	// 64-bit fields must be first for proper alignment on 32-bit systems
	AllocatedBytes     int64 `json:"allocated_bytes"`
	TotalAllocBytes    int64 `json:"total_alloc_bytes"`
	SystemBytes        int64 `json:"system_bytes"`
	GCRuns             int64 `json:"gc_runs"`
	LastGCTime         int64 `json:"last_gc_time"`
	GCPauseTotal       int64 `json:"gc_pause_total_ns"`
	// Other fields can follow
	NumGoroutines      int   `json:"num_goroutines"`
}

// NewMemoryManager creates a new memory manager
func NewMemoryManager(maxMemoryMB int64, gcPercent int) *MemoryManager {
	mm := &MemoryManager{
		maxMemoryBytes: maxMemoryMB * 1024 * 1024,
		gcPercent:      gcPercent,
		stats:          &MemoryStats{},
		ticker:         time.NewTicker(5 * time.Second),
		done:           make(chan bool),
	}
	
	// Set GC percentage
	debug.SetGCPercent(gcPercent)
	
	// Start monitoring
	go mm.monitor()
	
	return mm
}

// monitor monitors memory usage
func (mm *MemoryManager) monitor() {
	for {
		select {
		case <-mm.ticker.C:
			mm.updateStats()
			mm.checkMemoryUsage()
		case <-mm.done:
			return
		}
	}
}

// updateStats updates memory statistics
func (mm *MemoryManager) updateStats() {
	var m runtime.MemStats
	runtime.ReadMemStats(&m)
	
	mm.stats.AllocatedBytes = int64(m.Alloc)
	mm.stats.TotalAllocBytes = int64(m.TotalAlloc)
	mm.stats.SystemBytes = int64(m.Sys)
	mm.stats.GCRuns = int64(m.NumGC)
	mm.stats.LastGCTime = int64(m.LastGC)
	mm.stats.GCPauseTotal = int64(m.PauseTotalNs)
	mm.stats.NumGoroutines = runtime.NumGoroutine()
}

// checkMemoryUsage checks if memory usage exceeds limits
func (mm *MemoryManager) checkMemoryUsage() {
	if mm.stats.AllocatedBytes > mm.maxMemoryBytes {
		// Force garbage collection
		runtime.GC()
		runtime.GC() // Run twice for better cleanup
	}
}

// Stats returns current memory statistics
func (mm *MemoryManager) Stats() MemoryStats {
	mm.updateStats()
	return *mm.stats
}

// ForceGC forces garbage collection
func (mm *MemoryManager) ForceGC() {
	runtime.GC()
}

// Close shuts down the memory manager
func (mm *MemoryManager) Close() {
	mm.ticker.Stop()
	close(mm.done)
}

// PacketBuffer is a high-performance packet buffer
type PacketBuffer struct {
	buffer []byte
	size   int
	head   int
	tail   int
	mutex  sync.RWMutex
}

// NewPacketBuffer creates a new packet buffer
func NewPacketBuffer(size int) *PacketBuffer {
	return &PacketBuffer{
		buffer: make([]byte, size),
		size:   size,
	}
}

// Write writes data to the buffer
func (pb *PacketBuffer) Write(data []byte) int {
	pb.mutex.Lock()
	defer pb.mutex.Unlock()
	
	available := pb.available()
	if len(data) > available {
		data = data[:available]
	}
	
	written := 0
	for i, b := range data {
		pb.buffer[pb.tail] = b
		pb.tail = (pb.tail + 1) % pb.size
		written = i + 1
	}
	
	return written
}

// Read reads data from the buffer
func (pb *PacketBuffer) Read(data []byte) int {
	pb.mutex.RLock()
	defer pb.mutex.RUnlock()
	
	used := pb.used()
	if len(data) > used {
		data = data[:used]
	}
	
	read := 0
	for i := range data {
		data[i] = pb.buffer[pb.head]
		pb.head = (pb.head + 1) % pb.size
		read = i + 1
	}
	
	return read
}

// available returns available space in buffer
func (pb *PacketBuffer) available() int {
	if pb.tail >= pb.head {
		return pb.size - (pb.tail - pb.head) - 1
	}
	return pb.head - pb.tail - 1
}

// used returns used space in buffer
func (pb *PacketBuffer) used() int {
	if pb.tail >= pb.head {
		return pb.tail - pb.head
	}
	return pb.size - (pb.head - pb.tail)
}

// Clear clears the buffer
func (pb *PacketBuffer) Clear() {
	pb.mutex.Lock()
	defer pb.mutex.Unlock()
	
	pb.head = 0
	pb.tail = 0
}

// BatchProcessor processes items in batches for better performance
type BatchProcessor struct {
	batchSize    int
	timeout      time.Duration
	processor    func([]interface{}) error
	buffer       []interface{}
	mutex        sync.Mutex
	timer        *time.Timer
	done         chan bool
}

// NewBatchProcessor creates a new batch processor
func NewBatchProcessor(batchSize int, timeout time.Duration, processor func([]interface{}) error) *BatchProcessor {
	bp := &BatchProcessor{
		batchSize: batchSize,
		timeout:   timeout,
		processor: processor,
		buffer:    make([]interface{}, 0, batchSize),
		done:      make(chan bool),
	}
	
	return bp
}

// Add adds an item to the batch
func (bp *BatchProcessor) Add(item interface{}) error {
	bp.mutex.Lock()
	defer bp.mutex.Unlock()
	
	bp.buffer = append(bp.buffer, item)
	
	// Reset timer
	if bp.timer != nil {
		bp.timer.Stop()
	}
	bp.timer = time.AfterFunc(bp.timeout, bp.flush)
	
	// Process if batch is full
	if len(bp.buffer) >= bp.batchSize {
		return bp.processBatch()
	}
	
	return nil
}

// flush processes the current batch due to timeout
func (bp *BatchProcessor) flush() {
	bp.mutex.Lock()
	defer bp.mutex.Unlock()
	
	if len(bp.buffer) > 0 {
		bp.processBatch()
	}
}

// processBatch processes the current batch
func (bp *BatchProcessor) processBatch() error {
	if len(bp.buffer) == 0 {
		return nil
	}
	
	batch := make([]interface{}, len(bp.buffer))
	copy(batch, bp.buffer)
	bp.buffer = bp.buffer[:0]
	
	if bp.timer != nil {
		bp.timer.Stop()
		bp.timer = nil
	}
	
	return bp.processor(batch)
}

// Flush forces processing of the current batch
func (bp *BatchProcessor) Flush() error {
	bp.mutex.Lock()
	defer bp.mutex.Unlock()
	
	return bp.processBatch()
}

// Close shuts down the batch processor
func (bp *BatchProcessor) Close() error {
	if bp.timer != nil {
		bp.timer.Stop()
	}
	close(bp.done)
	return bp.Flush()
}