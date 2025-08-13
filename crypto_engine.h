#ifndef CRYPTO_ENGINE_H
#define CRYPTO_ENGINE_H

#include <stdint.h>
#include <stddef.h>

// Cryptographic context for multi-layer encryption
typedef struct {
    uint8_t aes_key[32];           // AES-256 key
    uint8_t kyber_public_key[800]; // Kyber-512 public key
    uint8_t kyber_secret_key[1632]; // Kyber-512 secret key
    uint8_t master_salt[32];       // Master salt for key derivation
    uint32_t key_rotation_counter; // Key rotation counter
    uint8_t security_level;        // 1=standard, 2=quantum-resistant, 3=maximum
} crypto_context_t;

// Function prototypes
int crypto_init_context(crypto_context_t *ctx, uint8_t security_level);
int crypto_encrypt_data(crypto_context_t *ctx, const uint8_t *plaintext, 
                       size_t len, uint8_t *ciphertext, size_t *cipher_len);
int crypto_decrypt_data(crypto_context_t *ctx, const uint8_t *ciphertext, 
                       size_t cipher_len, uint8_t *plaintext, size_t *plain_len);
int crypto_derive_key(const uint8_t *password, size_t pass_len, 
                     const uint8_t *salt, uint8_t *key);
int crypto_secure_random(uint8_t *buffer, size_t len);
void crypto_destroy_context(crypto_context_t *ctx);

#endif