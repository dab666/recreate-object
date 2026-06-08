package core

import (
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func TestWorkerPool(t *testing.T) {
	pool := NewWorkerPool(4, 100)
	defer pool.Close()
	
	var counter int64
	var wg sync.WaitGroup
	
	// Submit 100 tasks
	for i := 0; i < 100; i++ {
		wg.Add(1)
		task := func() {
			defer wg.Done()
			atomic.AddInt64(&counter, 1)
			time.Sleep(1 * time.Millisecond)
		}
		
		if !pool.Submit(task) {
			t.Errorf("Failed to submit task %d", i)
		}
	}
	
	wg.Wait()
	
	if counter != 100 {
		t.Errorf("Expected counter to be 100, got %d", counter)
	}
	
	stats := pool.Stats()
	if stats.TasksProcessed != 100 {
		t.Errorf("Expected 100 tasks processed, got %d", stats.TasksProcessed)
	}
}

func TestWorkerPoolTimeout(t *testing.T) {
	pool := NewWorkerPool(1, 1) // 1 worker, 1 queue slot
	defer pool.Close()
	
	// Use a channel to synchronize task execution
	started := make(chan bool, 1)
	
	// Submit a long-running task that will occupy the worker
	success1 := pool.Submit(func() { 
		started <- true
		time.Sleep(200 * time.Millisecond) 
	})
	if !success1 {
		t.Fatal("First task should be submitted successfully")
	}
	
	// Wait for the first task to start
	<-started
	
	// Submit another task to fill the queue
	success2 := pool.Submit(func() { time.Sleep(100 * time.Millisecond) })
	if !success2 {
		t.Fatal("Second task should be submitted successfully")
	}
	
	// This should timeout because worker is busy and queue is full
	success := pool.SubmitWithTimeout(func() {}, 50*time.Millisecond)
	if success {
		t.Error("Expected timeout, but task was submitted")
	}
}

func TestMemoryManager(t *testing.T) {
	mm := NewMemoryManager(100, 100) // 100MB limit
	defer mm.Close()
	
	// Wait for initial stats
	time.Sleep(100 * time.Millisecond)
	
	stats := mm.Stats()
	if stats.NumGoroutines <= 0 {
		t.Error("Expected positive number of goroutines")
	}
	
	if stats.AllocatedBytes <= 0 {
		t.Error("Expected positive allocated bytes")
	}
}

func TestPacketBuffer(t *testing.T) {
	buffer := NewPacketBuffer(1024)
	
	// Test write
	data := []byte("Hello, World!")
	written := buffer.Write(data)
	if written != len(data) {
		t.Errorf("Expected to write %d bytes, wrote %d", len(data), written)
	}
	
	// Test read
	readData := make([]byte, len(data))
	read := buffer.Read(readData)
	if read != len(data) {
		t.Errorf("Expected to read %d bytes, read %d", len(data), read)
	}
	
	if string(readData) != string(data) {
		t.Errorf("Expected %s, got %s", string(data), string(readData))
	}
}

func TestPacketBufferOverflow(t *testing.T) {
	buffer := NewPacketBuffer(10)
	
	// Write more than buffer size
	data := make([]byte, 20)
	for i := range data {
		data[i] = byte(i)
	}
	
	written := buffer.Write(data)
	if written >= len(data) {
		t.Error("Expected partial write due to buffer overflow")
	}
}

func TestBatchProcessor(t *testing.T) {
	var processedItems []interface{}
	var mutex sync.Mutex
	
	processor := func(items []interface{}) error {
		mutex.Lock()
		defer mutex.Unlock()
		processedItems = append(processedItems, items...)
		return nil
	}
	
	bp := NewBatchProcessor(5, 100*time.Millisecond, processor)
	defer bp.Close()
	
	// Add items one by one
	for i := 0; i < 12; i++ {
		bp.Add(i)
	}
	
	// Wait for processing
	time.Sleep(200 * time.Millisecond)
	
	mutex.Lock()
	count := len(processedItems)
	mutex.Unlock()
	
	if count != 12 {
		t.Errorf("Expected 12 processed items, got %d", count)
	}
}

func TestBatchProcessorTimeout(t *testing.T) {
	var processedBatches int
	var mutex sync.Mutex
	
	processor := func(items []interface{}) error {
		mutex.Lock()
		defer mutex.Unlock()
		processedBatches++
		return nil
	}
	
	bp := NewBatchProcessor(10, 50*time.Millisecond, processor)
	defer bp.Close()
	
	// Add only 3 items (less than batch size)
	for i := 0; i < 3; i++ {
		bp.Add(i)
	}
	
	// Wait for timeout
	time.Sleep(100 * time.Millisecond)
	
	mutex.Lock()
	batches := processedBatches
	mutex.Unlock()
	
	if batches != 1 {
		t.Errorf("Expected 1 batch processed due to timeout, got %d", batches)
	}
}

func BenchmarkWorkerPool(b *testing.B) {
	pool := NewWorkerPool(4, 1000)
	defer pool.Close()
	
	b.ResetTimer()
	
	for i := 0; i < b.N; i++ {
		pool.Submit(func() {
			// Simulate some work
			time.Sleep(1 * time.Microsecond)
		})
	}
}

func BenchmarkPacketBuffer(b *testing.B) {
	buffer := NewPacketBuffer(65536)
	data := make([]byte, 1024)
	
	b.ResetTimer()
	
	for i := 0; i < b.N; i++ {
		buffer.Write(data)
		buffer.Read(data)
	}
}

func BenchmarkBatchProcessor(b *testing.B) {
	processor := func(items []interface{}) error {
		return nil
	}
	
	bp := NewBatchProcessor(100, 10*time.Millisecond, processor)
	defer bp.Close()
	
	b.ResetTimer()
	
	for i := 0; i < b.N; i++ {
		bp.Add(i)
	}
}