#ifndef MEMORY_SECURITY_H
#define MEMORY_SECURITY_H

#include <stdint.h>
#include <stddef.h>

// Memory block structure with security metadata
typedef struct memory_block {
    void *ptr;                    // Pointer to allocated memory
    size_t size;                  // Size of allocation
    uint8_t security_level;       // Security classification
    uint32_t magic;               // Magic number for integrity
    uint64_t timestamp;           // Allocation timestamp
    struct memory_block *next;    // Linked list for tracking
} memory_block_t;

// Memory scrubbing patterns
typedef enum {
    SCRUB_PATTERN_ZERO = 0,
    SCRUB_PATTERN_ONE = 1,
    SCRUB_PATTERN_RANDOM = 2,
    SCRUB_PATTERN_DOD = 3         // DoD 5220.22-M standard
} scrub_pattern_t;

// Function prototypes
int memory_security_init(void);
void* secure_malloc(size_t size, uint8_t security_level);
void secure_free(void *ptr);
int secure_memset(void *ptr, int value, size_t size);
int memory_scrub(void *ptr, size_t size, scrub_pattern_t pattern);
int memory_scrub_all(void);
int emergency_memory_wipe(void);
int detect_cold_boot_attack(void);
void memory_security_cleanup(void);

// Memory protection constants
#define MEMORY_MAGIC 0xDEADBEEF
#define MAX_TRACKED_BLOCKS 1024
#define SCRUB_INTERVAL_MS 30000    // 30 seconds

#endif