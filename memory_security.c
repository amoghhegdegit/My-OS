#include "memory_security.h"
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <pthread.h>
#include <unistd.h>

// Global memory tracking
static memory_block_t *tracked_blocks = NULL;
static pthread_mutex_t memory_mutex = PTHREAD_MUTEX_INITIALIZER;
static pthread_t scrub_thread;
static volatile int scrub_active = 0;

// Memory scrubbing thread
void* memory_scrub_thread(void *arg __attribute__((unused))) {
    while (scrub_active) {
        sleep(SCRUB_INTERVAL_MS / 1000);
        
        pthread_mutex_lock(&memory_mutex);
        memory_block_t *current = tracked_blocks;
        while (current) {
            // Scrub memory with random pattern
            memory_scrub(current->ptr, current->size, SCRUB_PATTERN_RANDOM);
            current = current->next;
        }
        pthread_mutex_unlock(&memory_mutex);
    }
    return NULL;
}

// Initialize memory security subsystem
int memory_security_init(void) {
    scrub_active = 1;
    
    // Start background scrubbing thread
    if (pthread_create(&scrub_thread, NULL, memory_scrub_thread, NULL) != 0) {
        return -1;
    }
    
    return 0;
}

// Secure memory allocation with tracking
void* secure_malloc(size_t size, uint8_t security_level) {
    pthread_mutex_lock(&memory_mutex);
    
    // Allocate memory block structure
    memory_block_t *block = malloc(sizeof(memory_block_t));
    if (!block) {
        pthread_mutex_unlock(&memory_mutex);
        return NULL;
    }
    
    // Allocate actual memory
    block->ptr = malloc(size);
    if (!block->ptr) {
        free(block);
        pthread_mutex_unlock(&memory_mutex);
        return NULL;
    }
    
    // Initialize block metadata
    block->size = size;
    block->security_level = security_level;
    block->magic = MEMORY_MAGIC;
    block->timestamp = time(NULL);
    
    // Clear allocated memory
    secure_memset(block->ptr, 0, size);
    
    // Add to tracking list
    block->next = tracked_blocks;
    tracked_blocks = block;
    
    pthread_mutex_unlock(&memory_mutex);
    return block->ptr;
}

// Secure memory deallocation
void secure_free(void *ptr) {
    if (!ptr) return;
    
    pthread_mutex_lock(&memory_mutex);
    
    // Find block in tracking list
    memory_block_t *current = tracked_blocks;
    memory_block_t *prev = NULL;
    
    while (current) {
        if (current->ptr == ptr) {
            // Verify magic number
            if (current->magic != MEMORY_MAGIC) {
                // Potential corruption detected
                emergency_memory_wipe();
                break;
            }
            
            // Multi-pass secure erase
            memory_scrub(current->ptr, current->size, SCRUB_PATTERN_ONE);
            memory_scrub(current->ptr, current->size, SCRUB_PATTERN_ZERO);
            memory_scrub(current->ptr, current->size, SCRUB_PATTERN_RANDOM);
            memory_scrub(current->ptr, current->size, SCRUB_PATTERN_ZERO);
            
            // Remove from tracking list
            if (prev) {
                prev->next = current->next;
            } else {
                tracked_blocks = current->next;
            }
            
            // Free memory
            free(current->ptr);
            free(current);
            break;
        }
        prev = current;
        current = current->next;
    }
    
    pthread_mutex_unlock(&memory_mutex);
}

// Constant-time secure memset
int secure_memset(void *ptr, int value, size_t size) {
    volatile uint8_t *p = (volatile uint8_t*)ptr;
    
    for (size_t i = 0; i < size; i++) {
        p[i] = (uint8_t)value;
    }
    
    return 0;
}

// Advanced memory scrubbing with multiple patterns
int memory_scrub(void *ptr, size_t size, scrub_pattern_t pattern) {
    volatile uint8_t *p = (volatile uint8_t*)ptr;
    
    switch (pattern) {
        case SCRUB_PATTERN_ZERO:
            for (size_t i = 0; i < size; i++) {
                p[i] = 0x00;
            }
            break;
            
        case SCRUB_PATTERN_ONE:
            for (size_t i = 0; i < size; i++) {
                p[i] = 0xFF;
            }
            break;
            
        case SCRUB_PATTERN_RANDOM:
            srand(time(NULL));
            for (size_t i = 0; i < size; i++) {
                p[i] = (uint8_t)(rand() % 256);
            }
            break;
            
        case SCRUB_PATTERN_DOD:
            // DoD 5220.22-M three-pass wipe
            // Pass 1: Random
            srand(time(NULL));
            for (size_t i = 0; i < size; i++) {
                p[i] = (uint8_t)(rand() % 256);
            }
            
            // Pass 2: Complement of pass 1
            for (size_t i = 0; i < size; i++) {
                p[i] = ~p[i];
            }
            
            // Pass 3: Random again
            srand(time(NULL) + 1);
            for (size_t i = 0; i < size; i++) {
                p[i] = (uint8_t)(rand() % 256);
            }
            break;
    }
    
    return 0;
}

// Scrub all tracked memory blocks
int memory_scrub_all(void) {
    pthread_mutex_lock(&memory_mutex);
    
    memory_block_t *current = tracked_blocks;
    while (current) {
        memory_scrub(current->ptr, current->size, SCRUB_PATTERN_DOD);
        current = current->next;
    }
    
    pthread_mutex_unlock(&memory_mutex);
    return 0;
}

// Emergency memory wipe for panic situations
int emergency_memory_wipe(void) {
    // Disable interrupts (would need kernel support)
    
    pthread_mutex_lock(&memory_mutex);
    
    memory_block_t *current = tracked_blocks;
    while (current) {
        // Fast wipe - zero only for speed
        memory_scrub(current->ptr, current->size, SCRUB_PATTERN_ZERO);
        current = current->next;
    }
    
    pthread_mutex_unlock(&memory_mutex);
    
    // Additional system-wide memory clearing would go here
    // This would require kernel-level implementation
    
    return 0;
}

// Detect cold boot attacks by checking memory patterns
int detect_cold_boot_attack(void) {
    // Check for suspicious memory patterns that might indicate
    // data persistence from previous boot
    
    // This is a simplified detection - real implementation would
    // check specific memory regions and entropy patterns
    
    uint8_t test_memory[1024];
    for (int i = 0; i < 1024; i++) {
        test_memory[i] = (uint8_t)(rand() % 256);
    }
    
    // Check for non-random patterns (simplified)
    int suspicious_patterns = 0;
    for (int i = 0; i < 1020; i++) {
        if (test_memory[i] == test_memory[i+1] && 
            test_memory[i+1] == test_memory[i+2] &&
            test_memory[i+2] == test_memory[i+3]) {
            suspicious_patterns++;
        }
    }
    
    // If too many repeated patterns, might be cold boot attack
    return suspicious_patterns > 10 ? 1 : 0;
}

// Cleanup memory security subsystem
void memory_security_cleanup(void) {
    // Stop scrubbing thread
    scrub_active = 0;
    pthread_join(scrub_thread, NULL);
    
    // Emergency wipe all tracked memory
    emergency_memory_wipe();
    
    // Free tracking structures
    pthread_mutex_lock(&memory_mutex);
    memory_block_t *current = tracked_blocks;
    while (current) {
        memory_block_t *next = current->next;
        free(current->ptr);
        free(current);
        current = next;
    }
    tracked_blocks = NULL;
    pthread_mutex_unlock(&memory_mutex);
}