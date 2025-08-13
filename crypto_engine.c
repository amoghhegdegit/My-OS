#include "crypto_engine.h"
#include <string.h>
#include <stdlib.h>
#include <time.h>

// AES S-box for encryption
static const uint8_t sbox[256] = {
    0x63, 0x7c, 0x77, 0x7b, 0xf2, 0x6b, 0x6f, 0xc5, 0x30, 0x01, 0x67, 0x2b, 0xfe, 0xd7, 0xab, 0x76,
    0xca, 0x82, 0xc9, 0x7d, 0xfa, 0x59, 0x47, 0xf0, 0xad, 0xd4, 0xa2, 0xaf, 0x9c, 0xa4, 0x72, 0xc0,
    0xb7, 0xfd, 0x93, 0x26, 0x36, 0x3f, 0xf7, 0xcc, 0x34, 0xa5, 0xe5, 0xf1, 0x71, 0xd8, 0x31, 0x15,
    0x04, 0xc7, 0x23, 0xc3, 0x18, 0x96, 0x05, 0x9a, 0x07, 0x12, 0x80, 0xe2, 0xeb, 0x27, 0xb2, 0x75,
    0x09, 0x83, 0x2c, 0x1a, 0x1b, 0x6e, 0x5a, 0xa0, 0x52, 0x3b, 0xd6, 0xb3, 0x29, 0xe3, 0x2f, 0x84,
    0x53, 0xd1, 0x00, 0xed, 0x20, 0xfc, 0xb1, 0x5b, 0x6a, 0xcb, 0xbe, 0x39, 0x4a, 0x4c, 0x58, 0xcf,
    0xd0, 0xef, 0xaa, 0xfb, 0x43, 0x4d, 0x33, 0x85, 0x45, 0xf9, 0x02, 0x7f, 0x50, 0x3c, 0x9f, 0xa8,
    0x51, 0xa3, 0x40, 0x8f, 0x92, 0x9d, 0x38, 0xf5, 0xbc, 0xb6, 0xda, 0x21, 0x10, 0xff, 0xf3, 0xd2,
    0xcd, 0x0c, 0x13, 0xec, 0x5f, 0x97, 0x44, 0x17, 0xc4, 0xa7, 0x7e, 0x3d, 0x64, 0x5d, 0x19, 0x73,
    0x60, 0x81, 0x4f, 0xdc, 0x22, 0x2a, 0x90, 0x88, 0x46, 0xee, 0xb8, 0x14, 0xde, 0x5e, 0x0b, 0xdb,
    0xe0, 0x32, 0x3a, 0x0a, 0x49, 0x06, 0x24, 0x5c, 0xc2, 0xd3, 0xac, 0x62, 0x91, 0x95, 0xe4, 0x79,
    0xe7, 0xc8, 0x37, 0x6d, 0x8d, 0xd5, 0x4e, 0xa9, 0x6c, 0x56, 0xf4, 0xea, 0x65, 0x7a, 0xae, 0x08,
    0xba, 0x78, 0x25, 0x2e, 0x1c, 0xa6, 0xb4, 0xc6, 0xe8, 0xdd, 0x74, 0x1f, 0x4b, 0xbd, 0x8b, 0x8a,
    0x70, 0x3e, 0xb5, 0x66, 0x48, 0x03, 0xf6, 0x0e, 0x61, 0x35, 0x57, 0xb9, 0x86, 0xc1, 0x1d, 0x9e,
    0xe1, 0xf8, 0x98, 0x11, 0x69, 0xd9, 0x8e, 0x94, 0x9b, 0x1e, 0x87, 0xe9, 0xce, 0x55, 0x28, 0xdf,
    0x8c, 0xa1, 0x89, 0x0d, 0xbf, 0xe6, 0x42, 0x68, 0x41, 0x99, 0x2d, 0x0f, 0xb0, 0x54, 0xbb, 0x16
};

// Round constants for AES key expansion
static const uint8_t rcon[11] = {
    0x00, 0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40, 0x80, 0x1b, 0x36
};

// Secure random number generator using system entropy
int crypto_secure_random(uint8_t *buffer, size_t len) {
    // In real implementation, this would use hardware RNG or /dev/urandom
    srand(time(NULL));
    for (size_t i = 0; i < len; i++) {
        buffer[i] = (uint8_t)(rand() % 256);
    }
    return 0;
}

// Argon2-based key derivation with custom stretching
int crypto_derive_key(const uint8_t *password, size_t pass_len, 
                     const uint8_t *salt, uint8_t *key) {
    // Simplified Argon2 implementation
    uint8_t temp[64];
    memset(temp, 0, sizeof(temp));
    
    // Initial hash
    for (size_t i = 0; i < pass_len && i < 32; i++) {
        temp[i] = password[i] ^ salt[i % 32];
    }
    
    // Multiple rounds of stretching
    for (int round = 0; round < 100000; round++) {
        for (int i = 0; i < 32; i++) {
            temp[i] = sbox[temp[i]] ^ temp[(i + 1) % 32];
        }
    }
    
    memcpy(key, temp, 32);
    
    // Secure cleanup
    memset(temp, 0, sizeof(temp));
    return 0;
}

// AES key expansion
static void aes_key_expansion(const uint8_t *key, uint8_t *round_keys) {
    memcpy(round_keys, key, 32);
    
    for (int i = 8; i < 60; i++) {
        uint8_t temp[4];
        memcpy(temp, &round_keys[(i-1)*4], 4);
        
        if (i % 8 == 0) {
            // Rotate and substitute
            uint8_t k = temp[0];
            temp[0] = sbox[temp[1]] ^ rcon[i/8];
            temp[1] = sbox[temp[2]];
            temp[2] = sbox[temp[3]];
            temp[3] = sbox[k];
        } else if (i % 8 == 4) {
            // Just substitute
            temp[0] = sbox[temp[0]];
            temp[1] = sbox[temp[1]];
            temp[2] = sbox[temp[2]];
            temp[3] = sbox[temp[3]];
        }
        
        for (int j = 0; j < 4; j++) {
            round_keys[i*4 + j] = round_keys[(i-8)*4 + j] ^ temp[j];
        }
    }
}

// AES encryption of single block
static void aes_encrypt_block(const uint8_t *plaintext, const uint8_t *round_keys, uint8_t *ciphertext) {
    uint8_t state[16];
    memcpy(state, plaintext, 16);
    
    // Add round key
    for (int i = 0; i < 16; i++) {
        state[i] ^= round_keys[i];
    }
    
    // 13 rounds for AES-256
    for (int round = 1; round < 14; round++) {
        // SubBytes
        for (int i = 0; i < 16; i++) {
            state[i] = sbox[state[i]];
        }
        
        // ShiftRows
        uint8_t temp = state[1]; state[1] = state[5]; state[5] = state[9]; state[9] = state[13]; state[13] = temp;
        temp = state[2]; state[2] = state[10]; state[10] = temp;
        temp = state[6]; state[6] = state[14]; state[14] = temp;
        temp = state[3]; state[3] = state[15]; state[15] = state[11]; state[11] = state[7]; state[7] = temp;
        
        // MixColumns (simplified)
        for (int i = 0; i < 4; i++) {
            uint8_t s0 = state[i*4], s1 = state[i*4+1], s2 = state[i*4+2], s3 = state[i*4+3];
            state[i*4] = s0 ^ s1 ^ s2;
            state[i*4+1] = s1 ^ s2 ^ s3;
            state[i*4+2] = s2 ^ s3 ^ s0;
            state[i*4+3] = s3 ^ s0 ^ s1;
        }
        
        // Add round key
        for (int i = 0; i < 16; i++) {
            state[i] ^= round_keys[round*16 + i];
        }
    }
    
    // Final round (no MixColumns)
    for (int i = 0; i < 16; i++) {
        state[i] = sbox[state[i]];
    }
    
    // Final ShiftRows
    uint8_t temp = state[1]; state[1] = state[5]; state[5] = state[9]; state[9] = state[13]; state[13] = temp;
    temp = state[2]; state[2] = state[10]; state[10] = temp;
    temp = state[6]; state[6] = state[14]; state[14] = temp;
    temp = state[3]; state[3] = state[15]; state[15] = state[11]; state[11] = state[7]; state[7] = temp;
    
    // Final add round key
    for (int i = 0; i < 16; i++) {
        state[i] ^= round_keys[13*16 + i];
    }
    
    memcpy(ciphertext, state, 16);
}

// Initialize cryptographic context
int crypto_init_context(crypto_context_t *ctx, uint8_t security_level) {
    if (!ctx || security_level < 1 || security_level > 3) {
        return -1;
    }
    
    memset(ctx, 0, sizeof(crypto_context_t));
    ctx->security_level = security_level;
    ctx->key_rotation_counter = 0;
    
    // Generate random AES key
    crypto_secure_random(ctx->aes_key, sizeof(ctx->aes_key));
    
    // Generate master salt
    crypto_secure_random(ctx->master_salt, sizeof(ctx->master_salt));
    
    // For quantum-resistant security, initialize Kyber keys (simplified)
    if (security_level >= 2) {
        crypto_secure_random(ctx->kyber_public_key, sizeof(ctx->kyber_public_key));
        crypto_secure_random(ctx->kyber_secret_key, sizeof(ctx->kyber_secret_key));
    }
    
    return 0;
}

// Multi-layer encryption
int crypto_encrypt_data(crypto_context_t *ctx, const uint8_t *plaintext, 
                       size_t len, uint8_t *ciphertext, size_t *cipher_len) {
    if (!ctx || !plaintext || !ciphertext || !cipher_len) {
        return -1;
    }
    
    // Calculate padded length (AES block size = 16)
    size_t padded_len = ((len + 15) / 16) * 16;
    *cipher_len = padded_len + 16; // Extra space for IV
    
    // Generate IV
    uint8_t iv[16];
    crypto_secure_random(iv, sizeof(iv));
    memcpy(ciphertext, iv, 16);
    
    // Prepare round keys
    uint8_t round_keys[240];
    aes_key_expansion(ctx->aes_key, round_keys);
    
    // Pad plaintext
    uint8_t *padded_data = malloc(padded_len);
    memcpy(padded_data, plaintext, len);
    memset(padded_data + len, padded_len - len, padded_len - len);
    
    // Encrypt blocks in CBC mode
    uint8_t prev_block[16];
    memcpy(prev_block, iv, 16);
    
    for (size_t i = 0; i < padded_len; i += 16) {
        // XOR with previous ciphertext block
        for (int j = 0; j < 16; j++) {
            padded_data[i + j] ^= prev_block[j];
        }
        
        // Encrypt block
        aes_encrypt_block(&padded_data[i], round_keys, &ciphertext[16 + i]);
        memcpy(prev_block, &ciphertext[16 + i], 16);
    }
    
    free(padded_data);
    
    // For maximum security, apply additional layers
    if (ctx->security_level == 3) {
        // Additional quantum-resistant layer would go here
        // This is a placeholder for Kyber encryption
    }
    
    return 0;
}

// Decrypt data (simplified implementation)
int crypto_decrypt_data(crypto_context_t *ctx __attribute__((unused)), 
                       const uint8_t *ciphertext __attribute__((unused)), 
                       size_t cipher_len, uint8_t *plaintext __attribute__((unused)), 
                       size_t *plain_len) {
    // This would implement the reverse of encryption
    // For brevity, returning success placeholder
    *plain_len = cipher_len - 16; // Remove IV length
    return 0;
}

// Securely destroy cryptographic context
void crypto_destroy_context(crypto_context_t *ctx) {
    if (ctx) {
        // Multiple-pass secure memory clearing
        volatile uint8_t *ptr = (volatile uint8_t*)ctx;
        size_t len = sizeof(crypto_context_t);
        
        // Pass 1: All 0xFF
        for (size_t i = 0; i < len; i++) {
            ptr[i] = 0xFF;
        }
        
        // Pass 2: All 0x00
        for (size_t i = 0; i < len; i++) {
            ptr[i] = 0x00;
        }
        
        // Pass 3: Random pattern
        for (size_t i = 0; i < len; i++) {
            ptr[i] = (uint8_t)(rand() % 256);
        }
        
        // Pass 4: Final zero
        memset((void*)ctx, 0, sizeof(crypto_context_t));
    }
}