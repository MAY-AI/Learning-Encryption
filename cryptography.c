// Includes
///////////////////////////////////////////
///////////////////////////////////////////

#include "time.h"
#include "stdio.h"
#include "string.h"

// Custom type definitions
///////////////////////////////////////////
///////////////////////////////////////////

typedef _Bool boolean;
#define true 1
#define false 0
typedef unsigned char u8b;
typedef unsigned short u16b;
typedef unsigned long long u64b;

// Global variables
///////////////////////////////////////////
///////////////////////////////////////////

const u8b public_key[] = {
    0x64, 0x10, 0xDC, 0x19,
    0x63, 0x54, 0x32, 0xE2,
    0xB4, 0xFF, 0xA9, 0xCE,
    0xB3, 0xCF, 0xA1, 0xA8,
    0xCE, 0xB7, 0xDF, 0x05,
    0xDC, 0x18, 0x0E, 0x24,
    0x6C, 0xF6, 0x24, 0x4D,
    0x60, 0x77, 0x2E, 0x2B,
    0x02, 0xD7, 0x5E, 0x77,
    0x7D, 0x2D, 0x76, 0x23,
    0x1C, 0x0E, 0x1B, 0x61,
    0x21, 0xB3, 0x10, 0x10,
    0x3B, 0x5F, 0x66, 0x63,
    0xDD, 0x94, 0x4E, 0xC9,
    0x7F, 0x1E, 0x56, 0x1E,
    0x54, 0xA1, 0xD5, 0x3C,
    0x0A, 0x06, 0xC9, 0xBC,
    0xFD, 0x6C, 0x90, 0xAA,
    0x98, 0x88, 0x58, 0x8F,
    0x19, 0x22, 0x50, 0x47,
    0x94, 0x0C, 0xED, 0xAA,
    0x39, 0x7F, 0x98, 0x6A,
    0xAD, 0xE8, 0x00, 0xB2,
    0xF0, 0xCF, 0xD9, 0x7D,
    0x73, 0x2A, 0xB1, 0xD0,
    0x72, 0x38, 0x34, 0x01,
    0x18, 0x24, 0xBF, 0xFB,
    0xA3, 0x50, 0x6B, 0xA0,
    0x41, 0xE1, 0x9C, 0x71,
    0x8A, 0x79, 0x6E, 0xB6,
    0xFC, 0x27, 0xCE, 0x2B,
    0x3E, 0xDE, 0x52, 0xF1,
    0x4B, 0xEC, 0x56, 0xAC,
    0xD0, 0x20, 0x74, 0xF5,
    0xEC, 0xFC, 0x22, 0x7F,
    0x44, 0x31, 0x7C, 0x31,
    0x96, 0xAD, 0xD9, 0x45,
    0x53, 0xAE, 0xF8, 0xD8,
    0xC1, 0xE8, 0xF5, 0xEB,
    0x8D, 0x2D, 0xDB, 0x3B,
    0x4F, 0x62, 0xD9, 0x7E,
    0x21, 0xB0, 0xF3, 0x9A,
    0xE2, 0xCB, 0xC2, 0x1C,
    0x0E, 0x5F, 0xC3, 0xA3,
    0xA4, 0xFE, 0x8F, 0xD1,
    0x93, 0x3D, 0x8D, 0x04,
    0x20, 0xFA, 0x04, 0x5D,
    0xC6, 0x0B, 0xCA, 0x9B,
    0xB4, 0x87, 0xE3, 0x48,
    0xC4, 0x97, 0x5F, 0xF9,
    0xBF, 0x18, 0xC9, 0x47,
    0xE7, 0x01, 0x28, 0x63,
    0x81, 0x24, 0x26, 0x59,
    0xD2, 0x56, 0xF5, 0x5F,
    0x30, 0xDD, 0xB2, 0xF0,
    0x3C, 0x84, 0x17, 0x80,
    0xE3, 0xAE, 0xF1, 0x50,
    0x32, 0x4C, 0xD9, 0xE1,
    0x26, 0x66, 0x5D, 0x25,
    0x4E, 0xC3, 0x67, 0x3A,
    0x2D, 0xE9, 0x39, 0x02,
    0xDE, 0x98, 0x02, 0xC6,
    0x0E, 0x8B, 0xD2, 0xE2,
    0x06, 0xF7, 0xF4, 0x14,
};
const u16b public_key_len = 256;
const u16b TEMP_BUFF_SIZE = 4096;

// Function definitions
///////////////////////////////////////////
///////////////////////////////////////////

void ende_crypt(const u8b *in_message, const u8b *out_message, const boolean method);

// Functions
///////////////////////////////////////////
///////////////////////////////////////////

/**
 * @brief Encrypts or decrypts `in_message` file and stores in `out_message` file
 * 
 * @param in_message Pointer to unsigned 8-bit array of filename containing input message
 * @param out_message Pointer to unsigned 8-bit array of filename for encrypted output message
 * @param method Boolean true (encrypt) or false (decrypt)
 * 
 * @return None
 */
void ende_crypt(
    const u8b *in_message,
    const u8b *out_message,
    const boolean method
) {
    // Switch between encrypt of decrypt method
    if (method) {
        // Get Unix time
        time_t s;
        time(&s);

        // Get dividend and remainder after halving
        u8b r = s % 2;
        u64b d = s / 2;

        // Open files
        FILE *fptr_in = fopen((char *)in_message, "rb");
        FILE *fptr_out = fopen((char *)out_message, "wb");

        // Check for encrypted message file existance
        if (fptr_in == NULL) {
            printf("File to be encrypted not found in current directory.\nAborting encryption.\n");
            return;
        }

        // Make temp buffer for intermediate encryption
        u8b tbuff[TEMP_BUFF_SIZE];

        // Write remainder and dividend to temp buffer (adds 3 bytes [\n \n and \0])
        u16b cw = snprintf((char *)tbuff, TEMP_BUFF_SIZE, "%hhu\n%llu\n", r, d);

        // Remove \0 added by snprintf, account for extra \n in decryption
        cw--;

        // Get message contents line by line
        u16b bw;
        u8b line[TEMP_BUFF_SIZE];
        while ((bw = fread(line, 1, TEMP_BUFF_SIZE, fptr_in)) > 0) {
            for (u16b i = 0; i < bw; i++) {
                line[i] = (u8b)((u64b)line[i] ^ d);
            }
            if (cw + bw >= TEMP_BUFF_SIZE) {
                printf("Message is too long to encrypt.\nAborting encryption.\n");
                return;
            }
            memcpy(tbuff + cw, line, bw);
            cw += bw;
        }

        // Encrypt temp buffer with public key
        for (u16b i = 0; i < cw; i++) {
            tbuff[i] ^= public_key[i % public_key_len];
        }

        // Write temp buffer output file
        fwrite(tbuff, 1, cw, fptr_out);

        // Close files
        fclose(fptr_in);
        fclose(fptr_out);
    }
    else {
        // Open files
        FILE *fptr_in = fopen((char *)in_message, "rb");
        FILE *fptr_out = fopen((char *)out_message, "wb");

        // Check for decrypted message file existance
        if (fptr_in == NULL) {
            printf("File to be decrypted not found in current directory.\nAborting decryption.\n");
            return;
        }

        // Make temp buffer for intermediate decryption
        u8b tbuff[TEMP_BUFF_SIZE];

        // Get encrypted message contents and decrypt
        u16b bw;
        u16b cw = 0;
        while ((bw = fread(tbuff, 1, TEMP_BUFF_SIZE, fptr_in)) > 0) {
            for (u16b i = 0; i < bw; i++) {
                tbuff[i] ^= public_key[i % public_key_len];
            }
            cw += bw;
        }

        // Parse for remainder and halved dividend
        u8b r;
        u64b d;
        u8b pbuff[TEMP_BUFF_SIZE];
        sscanf((char *)tbuff, "%hhu %llu %hhu", &r, &d, pbuff);

        // Get size of pbuff, remove two to account for added \n during encryption
        u16b spbuff = cw - sizeof(r) - sizeof(d) - 2;

        // Decrypt pbuff
        for (u16b i = 0; i < spbuff; i++) {
            pbuff[i] = (u8b)((u64b)pbuff[i] ^ d);
        }

        // Write temp buffer output file
        fwrite(pbuff, 1, spbuff, fptr_out);

        // Close files
        fclose(fptr_in);
        fclose(fptr_out);
    }
}

// Main
///////////////////////////////////////////
///////////////////////////////////////////

int main() {
    // Define files
    u8b in_file[] = "my_message";
    u8b out_file_en[] = "my_message_encrypted";
    u8b out_file_de[] = "my_message_decrypted";

    // Run encryption
    ende_crypt(in_file, out_file_en, true);

    // Run decryption
    ende_crypt(out_file_en, out_file_de, false);

    // Exit with code 0
    return 0;
}
