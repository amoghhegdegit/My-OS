#ifndef TOR_MANAGER_H
#define TOR_MANAGER_H

#include <stdint.h>
#include <stddef.h>
#include <time.h>

// Tor circuit structure
typedef struct tor_circuit {
    uint32_t circuit_id;          // Circuit identifier
    char guard_node[64];          // Guard node address
    char middle_node[64];         // Middle relay address
    char exit_node[64];           // Exit node address
    time_t created_time;          // Circuit creation time
    time_t last_used;            // Last usage timestamp
    uint64_t bytes_sent;         // Traffic statistics
    uint64_t bytes_received;
    uint8_t diversity_score;     // Geographic/AS diversity score
    uint8_t security_level;      // Security classification
    struct tor_circuit *next;    // Linked list
} tor_circuit_t;

// Network traffic padding structure
typedef struct {
    uint8_t *dummy_data;         // Padding data
    size_t padding_size;         // Size of padding
    uint32_t interval_ms;        // Padding interval
    uint8_t active;              // Padding active flag
} traffic_padding_t;

// Stream isolation context
typedef struct stream_context {
    uint32_t stream_id;          // Stream identifier
    char application[32];        // Source application
    uint32_t circuit_id;         // Associated circuit
    uint8_t isolation_level;     // Isolation requirement
    struct stream_context *next; // Linked list
} stream_context_t;

// Function prototypes
int tor_manager_init(void);
tor_circuit_t* tor_create_circuit(uint8_t security_level);
int tor_rotate_circuits(void);
int tor_send_data(const uint8_t *data, size_t len, uint32_t circuit_id);
int tor_enable_stream_isolation(const char *app_name, uint8_t level);
int tor_start_traffic_padding(uint32_t interval_ms, size_t padding_size);
int tor_emergency_lockdown(void);
int tor_analyze_traffic_correlation(void);
void tor_manager_cleanup(void);

// Constants
#define MAX_CIRCUITS 32
#define CIRCUIT_ROTATION_INTERVAL 600  // 10 minutes
#define DIVERSITY_THRESHOLD 3
#define EMERGENCY_WIPE_DELAY 5000      // 5 seconds

#endif