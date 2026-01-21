================================================================================
  How to Add Devices to the Allowed List
================================================================================

The mainPC application now only works with explicitly allowed DMA devices.
This document explains how to add your devices to the allowed list.

--------------------------------------------------------------------------------
STEP 1: Find Your Device's Information
--------------------------------------------------------------------------------

Use Device Manager to find your DMA device's VID/DID:

1. Open Device Manager (devmgmt.msc)
2. Find your DMA device (may appear under "Other devices" or "System devices")
3. Right-click → Properties → Details tab
4. Select "Hardware IDs" from the dropdown
5. Look for a line like: PCI\VEN_10EE&DEV_7038&SUBSYS_00000000&REV_00

From this example:
  - VEN_10EE  = Vendor ID (0x10EE)
  - DEV_7038  = Device ID (0x7038)
  - SUBSYS_00000000 = Subsystem (first 4 digits = vendor, last 4 = ID)
  - REV_00    = Revision (0x00)

--------------------------------------------------------------------------------
STEP 2: Edit AllowedDevices.h
--------------------------------------------------------------------------------

Open: main_pc\AllowedDevices.h

Find the g_AllowedDevices array and add your device:

inline const std::vector<AllowedDevice> g_AllowedDevices = {
    // ... existing devices ...

    // YOUR NEW DEVICE HERE:
    {
        0x10EE,                    // vendorId - YOUR VID
        0x7038,                    // deviceId - YOUR DID
        0xFFFF,                    // subsysVendorId - 0xFFFF means "any"
        0xFFFF,                    // subsysId - 0xFFFF means "any"
        0xFF,                      // revisionMin - 0xFF means "any"
        0xFF,                      // revisionMax - 0xFF means "any"
        L"My DMA Board",           // friendlyName - shown in UI
        L"Custom FPGA board v2.0"  // notes - additional info
    },

};

--------------------------------------------------------------------------------
STEP 3: Field Explanations
--------------------------------------------------------------------------------

vendorId (required):
  - PCI Vendor ID (16-bit hex)
  - Common values:
    * 0x10EE = Xilinx
    * 0x1172 = Altera/Intel FPGA
    * 0x1234 = Custom/Generic

deviceId (required):
  - PCI Device ID (16-bit hex)
  - Specific to your FPGA firmware

subsysVendorId (optional matching):
  - Subsystem Vendor ID
  - Use 0xFFFF to match ANY subsystem vendor
  - Use specific value to match ONLY that subsystem

subsysId (optional matching):
  - Subsystem ID
  - Use 0xFFFF to match ANY subsystem ID
  - Use specific value for exact matching

revisionMin/revisionMax (optional matching):
  - Hardware revision range
  - Use 0xFF for both to match ANY revision
  - Example: revisionMin=0x00, revisionMax=0x0F matches rev 0-15

friendlyName:
  - User-friendly name shown in the dropdown
  - Use wide string (L"...")

notes:
  - Additional information shown in the output box
  - Describe the board model, firmware version, etc.

--------------------------------------------------------------------------------
STEP 4: Examples
--------------------------------------------------------------------------------

Example 1: Match ANY Xilinx 7038 board
{
    0x10EE,     // Xilinx
    0x7038,     // DMA Engine
    0xFFFF,     // Any subsystem vendor
    0xFFFF,     // Any subsystem ID
    0xFF,       // Any revision
    0xFF,
    L"Xilinx DMA Board",
    L"Generic Xilinx FPGA DMA device"
},

Example 2: Match SPECIFIC board variant
{
    0x10EE,     // Xilinx
    0x7038,     // DMA Engine
    0x0001,     // ONLY subsystem vendor 0x0001
    0x0002,     // ONLY subsystem ID 0x0002
    0x00,       // Revision 0x00-0x0F only
    0x0F,
    L"Xilinx DMA v1.0 Special",
    L"Custom board with specific subsystem IDs"
},

Example 3: Match revision range
{
    0x1172,     // Altera
    0x0004,
    0xFFFF,
    0xFFFF,
    0x10,       // Revision 0x10 and above
    0xFF,
    L"Altera DMA (New)",
    L"Altera board with firmware rev 1.0+"
},

--------------------------------------------------------------------------------
STEP 5: Rebuild and Test
--------------------------------------------------------------------------------

1. Save AllowedDevices.h
2. Rebuild the mainPC project
3. Run the application
4. If your device is detected:
   - It will appear in the dropdown
   - The "生成" button will be enabled
   - Device info will show in the output box
5. If your device is NOT detected:
   - Check Device Manager - is the device visible?
   - Check VID/DID match exactly
   - Check if subsystem/revision are too restrictive

--------------------------------------------------------------------------------
TROUBLESHOOTING
--------------------------------------------------------------------------------

Device not showing up:
  → Check Device Manager - is it there?
  → Verify VID/DID are correct (case-sensitive hex)
  → Try using 0xFFFF for subsystem fields
  → Try using 0xFF for revision fields

Button stays disabled:
  → No allowed devices were found
  → Check the output box for error message
  → Verify at least one device matches the allowed list

Wrong device name shown:
  → The friendlyName in AllowedDevices.h is used
  → Update the friendlyName field for your device

================================================================================
