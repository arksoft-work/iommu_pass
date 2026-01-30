#pragma once

#include <cstdint>

/**
 * @brief Initialize the SProtect license system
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
