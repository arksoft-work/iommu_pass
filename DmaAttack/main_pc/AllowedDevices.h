#pragma once

#include <cstdint>
#include <string>
#include <vector>

// Structure to define an allowed DMA device
struct AllowedDevice {
    // Device identification (match criteria)
    uint16_t vendorId;           // PCI Vendor ID (e.g., 0x10EE for Xilinx)
    uint16_t deviceId;           // PCI Device ID (e.g., 0x7038)

    // Optional match criteria (0xFFFF = don't care / match any)
    uint16_t subsysVendorId;     // Subsystem Vendor ID (0xFFFF = any)
    uint16_t subsysId;           // Subsystem ID (0xFFFF = any)
    uint8_t  revisionMin;        // Minimum revision (0xFF = any)
    uint8_t  revisionMax;        // Maximum revision (0xFF = any)

    // Device description
    const wchar_t* friendlyName; // User-friendly name for this device
    const wchar_t* notes;        // Additional notes (FPGA model, firmware version, etc.)

    // Matching function
    bool Matches(uint16_t vid, uint16_t did,
                 uint16_t subVid, uint16_t subId,
                 uint8_t rev) const {
        // VID and DID must match
        if (vendorId != vid || deviceId != did) {
            return false;
        }

        // Check subsystem vendor ID if specified
        if (subsysVendorId != 0xFFFF && subsysVendorId != subVid) {
            return false;
        }

        // Check subsystem ID if specified
        if (subsysId != 0xFFFF && subsysId != subId) {
            return false;
        }

        // Check revision range if specified
        if (revisionMin != 0xFF && rev < revisionMin) {
            return false;
        }
        if (revisionMax != 0xFF && rev > revisionMax) {
            return false;
        }

        return true;
    }
};

// Global allowed device list
// Fill this array with your supported DMA devices
inline const std::vector<AllowedDevice> g_AllowedDevices = {
    // Xilinx FPGA boards (common DMA boards)
    {
        0x8888,                    // Xilinx vendor ID
        0x8581,                    // Device ID
        0xFFFF,                   // Any subsystem vendor
        0xFFFF,                    // Any subsystem ID
        0xFF,                      // Any revision min
        0xFF,                      // Any revision max
        L"UHD Capture Card",
        L"UHD Capture Card"
    }

    // TODO: Add your actual DMA device information here
    // To find your device's VID/DID:
    // 1. Device Manager -> Properties -> Details -> Hardware IDs
    // 2. Look for PCI\VEN_XXXX&DEV_YYYY
    // 3. Fill in the values above

};

// Helper function to check if a device is allowed
inline const AllowedDevice* FindAllowedDevice(uint16_t vendorId, uint16_t deviceId,
                                              uint16_t subsysVendorId, uint16_t subsysId,
                                              uint8_t revision) {
    for (const auto& allowed : g_AllowedDevices) {
        if (allowed.Matches(vendorId, deviceId, subsysVendorId, subsysId, revision)) {
            return &allowed;
        }
    }
    return nullptr;
}

// Helper to check using optionals (for PciDevice struct)
inline const AllowedDevice* FindAllowedDevice(
    const std::optional<uint32_t>& vendorId,
    const std::optional<uint32_t>& deviceId,
    const std::optional<uint32_t>& subsysVendorId,
    const std::optional<uint32_t>& subsysId,
    const std::optional<uint32_t>& revision) {

    if (!vendorId.has_value() || !deviceId.has_value()) {
        return nullptr;
    }

    uint16_t vid = static_cast<uint16_t>(*vendorId & 0xFFFF);
    uint16_t did = static_cast<uint16_t>(*deviceId & 0xFFFF);
    uint16_t subVid = subsysVendorId.has_value() ? static_cast<uint16_t>(*subsysVendorId & 0xFFFF) : 0xFFFF;
    uint16_t subId = subsysId.has_value() ? static_cast<uint16_t>(*subsysId & 0xFFFF) : 0xFFFF;
    uint8_t rev = revision.has_value() ? static_cast<uint8_t>(*revision & 0xFF) : 0xFF;

    return FindAllowedDevice(vid, did, subVid, subId, rev);
}
