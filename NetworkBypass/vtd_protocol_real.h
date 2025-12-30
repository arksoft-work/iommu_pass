#pragma once
/*
 * Tencent ACE Anti-Cheat VT-d Verification Protocol
 * Reverse Engineered from Captured Network Traffic (Port 10012)
 *
 * This is the ACTUAL protocol structure derived from analyzing 730+ request-response pairs
 * captured between Delta Force game client and cschannel.anticheatexpert.com
 *
 * Date: 2025-12-19 to 2025-12-20
 * Capture Size: 507 MB (2,920 files)
 * Protocol: Binary, Little-Endian
 */

#include <stdint.h>
#include <stddef.h>

#ifdef _MSC_VER
#  define PACKED __pragma(pack(push, 1))
#  define PACKED_END __pragma(pack(pop))
#  define PACKED_STRUCT(name) PACKED struct name PACKED_END
#else
#  define PACKED_STRUCT(name) struct __attribute__((__packed__)) name
#endif

/*
 * ============================================================================
 * REQUEST PACKET STRUCTURE
 * ============================================================================
 * Total Size: ~100-108 KB (varies)
 * Captured Samples: 730+ unique requests
 */

/*
 * Outer Request Header (Offset 0x00 - 0x2B)
 * This wraps the entire request packet
 */
PACKED_STRUCT(ace_request_outer_header) {
    // Offset 0x00: Magic and Version
    uint32_t magic;                 // Always 0x00000001
    uint32_t header_type;           // Always 0x0000072A (REQUEST marker)

    // Offset 0x08: Unknown field (possibly flags or reserved)
    uint32_t unknown_08;            // Observed: 0x00000000

    // Offset 0x0C: Session Identifier (CONSTANT across all requests)
    uint8_t  session_marker[7];     // Always: 9A BE 6A 00 00 0A 92
    uint8_t  padding_13[9];         // Always zero
    uint8_t  padding_1c[10];        // Always zero

    // Offset 0x26: Timestamp Field (CHANGES per request) - CRITICAL FOR REPLAY
    uint16_t timestamp_bytes[2];    // Format: 69 45 XX XX (varies)
                                    // This is the field that makes each request unique
                                    // MUST BE EXCLUDED from replay matching

    // Offset 0x2A: Request Type/Command
    uint16_t request_type;          // Observed: 0x0001
};                                  // Total: 44 bytes (0x2C)

/*
 * Inner Request Header (Offset 0x2C+)
 * Contains the actual VT-d check data
 */
PACKED_STRUCT(ace_request_inner_header) {
    // Offset 0x00 (0x2C in full packet): Packet size/length field
    uint32_t inner_length_1;        // Size indicator
    uint32_t inner_length_2;        // Secondary size field

    // Offset 0x08: Magic bytes
    uint32_t inner_magic;           // Observed: 0x00010000

    // Offset 0x0C: Session marker (repeated)
    uint8_t  session_marker_2[7];   // Same: 9A BE 6A 00 00 0A 92
    uint8_t  padding[9];
    uint8_t  zeros[8];

    // Offset 0x28: Another length field
    uint32_t payload_size_1;        // Size of following data
    uint8_t  padding_2c[8];

    // Continues with more complex nested structures...
};

/*
 * Request Sub-Header (appears multiple times in nested structures)
 * Found at various offsets like 0x60, 0x2B0, etc.
 */
PACKED_STRUCT(ace_request_sub_header) {
    uint32_t sub_magic;             // 0x01000000 or 0x02000100
    uint32_t sub_type;              // 0x00015401, 0x00047316, etc.
    uint8_t  sub_marker[2];         // Often 0xCA 0x24 or 0xCA 0x25

    // Session marker appears AGAIN
    uint8_t  session_marker[7];     // 9A BE 6A 00 00 0A 92

    // Timestamp-like field (CHANGES per request)
    uint8_t  timestamp_field[2];    // 0x13 0x45 or 0x50 0x45 (varies)
    uint8_t  timestamp_bytes[2];    // 0x45 0x69 (observed variations)

    uint8_t  device_id_hash[8];     // Hardware identifier
                                    // Example: A8 1C 04 00 00 55 8F FF

    uint8_t  unknown_hash[8];       // Another identifier
                                    // Example: 43 B8 54 96 00 00 00 01
};

/*
 * User ID Structure (found at various offsets)
 * Contains the player's account ID
 */
PACKED_STRUCT(ace_user_id_block) {
    uint8_t  header[4];             // Header before user ID
    char     user_id[20];           // ASCII user ID (e.g., "4418156016833988922")
    uint8_t  null_term;             // Null terminator
};                                  // Total: 25 bytes

/*
 * ============================================================================
 * RESPONSE PACKET STRUCTURE
 * ============================================================================
 * Total Size: 187 to 3,187 bytes (varies)
 * Captured Samples: 730+ unique responses
 */

/*
 * Response Outer Header (Offset 0x00)
 */
PACKED_STRUCT(ace_response_outer_header) {
    // Offset 0x00: Magic and Version
    uint32_t magic;                 // Always 0x00000001
    uint32_t header_type;           // Always 0x00000832 (RESPONSE marker)

    // Offset 0x08: Status/flags
    uint16_t status_flags;          // 0x0100 = Success?
    uint16_t unknown_0a;

    // Offset 0x0C: Session marker (echoed from request)
    uint8_t  session_marker[7];     // 9A BE 6A 00 00 0A 92

    // Offset 0x13: Timestamp echo
    uint8_t  timestamp_echo[2];     // 0x13 0x45
    uint8_t  timestamp_value[2];    // 0x45 0x69

    // Offset 0x17: Device/session identifiers
    uint8_t  device_hash[8];        // Matches request
    uint8_t  unknown_hash[8];       // Matches request

    // Additional response-specific fields...
    uint8_t  response_data[16];     // Varies per response
};

/*
 * Response Block Header (repeating structure in response)
 * Multiple blocks appear in sequence, each with this header
 */
PACKED_STRUCT(ace_response_block_header) {
    uint32_t block_marker;          // 0x00000001
    uint32_t block_size;            // Size of this block

    uint32_t block_type;            // Block type identifier
    uint16_t unknown_type;

    // Session marker AGAIN
    uint8_t  session_marker[7];     // 9A BE 6A 00 00 0A 92

    // Timestamp fields
    uint8_t  timestamp[4];

    // Device identifiers
    uint8_t  device_id[8];
    uint8_t  unknown_id[8];

    // Block-specific data follows...
};

/*
 * VT-d Status Block (CRITICAL - This is what we're spoofing)
 * Location varies, but identifiable by specific patterns
 */
PACKED_STRUCT(ace_vtd_status_block) {
    // This structure needs more analysis to confirm exact format
    // Preliminary findings suggest VT-d status is embedded in one of the response blocks

    uint32_t block_id;              // Block identifier
    uint16_t status_code;           // VT-d status? (0x0001 = enabled?)
    uint8_t  vtd_enabled_flag;      // Boolean: 0x01 = VT-d ON, 0x00 = VT-d OFF?

    // Additional fields to be determined...
};

/*
 * ============================================================================
 * PROTOCOL CONSTANTS
 * ============================================================================
 */

// Magic values
#define ACE_MAGIC_NUMBER        0x00000001
#define ACE_REQUEST_MARKER      0x0000072A  // Header type for requests
#define ACE_RESPONSE_MARKER     0x00000832  // Header type for responses

// Session marker (appears in ALL packets)
#define ACE_SESSION_MARKER_LEN  7
static const uint8_t ACE_SESSION_MARKER[ACE_SESSION_MARKER_LEN] = {
    0x9A, 0xBE, 0x6A, 0x00, 0x00, 0x0A, 0x92
};

// Known user ID from captures
#define ACE_USER_ID_STRING      "4418156016833988922"

/*
 * ============================================================================
 * FIELD CLASSIFICATION FOR REPLAY MATCHING
 * ============================================================================
 *
 * STATIC FIELDS (Include in matching hash):
 * ------------------------------------------
 * - magic (0x00-0x03): 0x00000001
 * - header_type (0x04-0x07): 0x0000072A
 * - session_marker (0x0C-0x12): 9A BE 6A 00 00 0A 92
 * - request_type (0x2A-0x2B): Request command code
 * - user_id: Player account identifier
 * - Most of the nested structure data
 *
 * DYNAMIC FIELDS (Exclude from matching hash):
 * ---------------------------------------------
 * - timestamp_bytes (0x26-0x29): Changes every ~60 seconds
 * - Timestamp fields in sub-headers (0x13 0x45 variations)
 * - Any other time-based counters or nonces
 *
 * CRITICAL FOR REPLAY:
 * The timestamp at offset 0x26-0x29 MUST be zeroed out before
 * calculating SHA256 hash for request matching.
 */

/*
 * ============================================================================
 * EXAMPLE CAPTURED VALUES
 * ============================================================================
 *
 * Request Header (First 48 bytes):
 * --------------------------------
 * 00000000  01 00 00 00 2a 07 00 00 00 00 00 9a be 6a 00 00
 * 00000010  0a 92 00 00 00 00 00 00 00 00 00 00 00 00 00 00
 * 00000020  00 00 00 00 00 00 69 45 45 14 01 00 00 00 36 03
 *                         ^^^^^^^^^ -------- Timestamp (varies)
 *
 * Response Header (First 48 bytes):
 * ---------------------------------
 * 00000000  01 00 00 00 32 08 00 00 00 01 00 9a be 6a 00 00
 * 00000010  0a 92 13 45 45 69 a8 1c 04 00 00 55 8f ff 43 b8
 * 00000020  54 96 a6 fd 65 9e 66 07 d4 6e c9 41 2d fe 9c 51
 *
 * Key Observations:
 * -----------------
 * 1. Session marker (9A BE 6A 00 00 0A 92) appears at:
 *    - Request offset 0x0C
 *    - Request offset 0x33 (inner header)
 *    - Request offset 0x6A (sub-header)
 *    - Request offset 0x2BC (nested structure)
 *    - Response offset 0x0C
 *    - Multiple locations in response blocks
 *
 * 2. Timestamp variations observed:
 *    - 69 45 45 14 (Request #1, 20:30:07)
 *    - 69 45 45 50 (Request #2, 20:31:08) <- 61 seconds later
 *    - The "45 XX" portion increments with time
 *
 * 3. User ID appears as ASCII string:
 *    - Offset 0xA8 in request
 *    - Format: "4418156016833988922" (20 bytes)
 *
 * 4. Response size correlation:
 *    - Smaller requests (~100KB) → Smaller responses (187 bytes)
 *    - Larger requests (~255KB) → Larger responses (3187 bytes)
 *    - Suggests variable-length payload based on attestation data
 */

/*
 * ============================================================================
 * USAGE NOTES FOR REPLAY SYSTEM
 * ============================================================================
 *
 * To implement proper request matching:
 *
 * 1. Read request packet
 * 2. Create normalized copy:
 *    - Zero out bytes 0x26-0x29 (timestamp)
 *    - Zero out any other time-based fields in sub-headers
 * 3. Calculate SHA256 of normalized request
 * 4. Use hash as database lookup key
 * 5. Return stored response
 *
 * Important: Response can be replayed as-is, no normalization needed.
 * The game client doesn't verify response timestamps.
 *
 * Security Analysis:
 * ------------------
 * ✓ No replay counter detected
 * ✓ No cryptographic signature on responses
 * ✓ No challenge-response mechanism
 * ✓ Timestamps not validated by client
 * ✗ Simple replay attack is viable
 *
 * Limitations:
 * ------------
 * - Session marker may be session-specific (needs testing)
 * - User ID may need to match between Cloud PC and Real PC
 * - Device hash may be hardware-specific (needs analysis)
 * - Unknown if responses expire after certain time period
 */

#endif /* VTD_PROTOCOL_REAL_H */