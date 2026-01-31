#pragma once

#include <cstdint>

// Simple wrapper interface for SProtect license checking
// These functions wrap the SProtectLicense class for easier integration

/**
 * @brief Initialize the SProtect license system and connect to server
 * @return true if successful, false otherwise
 */
bool InitializeLicense();

/**
 * @brief Get the license expiration timestamp
 * @return Unix timestamp (seconds since epoch) of license expiration, or -1 on error
 */
int64_t GetExpirationTimestamp();

/**
 * @brief Clean up license system resources
 */
void CleanupLicense();
