#ifndef THREAT_MONITOR_H
#define THREAT_MONITOR_H

#include <stdint.h>
#include <stddef.h>
#include <time.h>

// Threat detection structure
typedef struct threat_signature {
    uint32_t signature_id;        // Unique signature identifier
    char name[64];               // Threat name
    uint8_t pattern[256];        // Malware signature pattern
    size_t pattern_length;       // Length of signature
    uint8_t severity;            // Threat severity (1-10)
    uint32_t detection_count;    // Number of detections
    time_t last_detected;        // Last detection timestamp
    struct threat_signature *next;
} threat_signature_t;

// System call monitoring
typedef struct syscall_monitor {
    uint32_t syscall_number;     // System call number
    char process_name[64];       // Process making the call
    uint32_t pid;               // Process ID
    time_t timestamp;           // Call timestamp
    uint8_t suspicious;         // Suspicious flag
} syscall_monitor_t;

// Behavioral anomaly detection
typedef struct behavior_baseline {
    uint32_t normal_syscalls_per_sec;  // Normal syscall rate
    uint32_t normal_network_conn;      // Normal network connections
    uint32_t normal_file_access;       // Normal file accesses
    float entropy_threshold;           // Data entropy threshold
    time_t baseline_created;           // Baseline creation time
} behavior_baseline_t;

// Threat response actions
typedef enum {
    RESPONSE_LOG = 1,           // Log the threat
    RESPONSE_QUARANTINE = 2,    // Quarantine process
    RESPONSE_KILL = 3,          // Kill process
    RESPONSE_ISOLATE = 4,       // VM isolation
    RESPONSE_LOCKDOWN = 5,      // System lockdown
    RESPONSE_WIPE = 6          // Emergency wipe
} threat_response_t;

// Function prototypes
int threat_monitor_init(void);
int load_threat_signatures(const char *signature_file);
int scan_memory_region(void *start, size_t size);
int monitor_system_calls(uint32_t pid);
int detect_behavioral_anomaly(uint32_t pid);
int respond_to_threat(uint32_t threat_id, threat_response_t response);
int emergency_threat_response(void);
void threat_monitor_cleanup(void);

// Constants
#define MAX_SIGNATURES 10000
#define SCAN_INTERVAL_MS 5000      // 5 second intervals
#define ANOMALY_THRESHOLD 3        // Anomaly detection threshold
#define EMERGENCY_THREAT_LEVEL 8   // Emergency response threshold

#endif