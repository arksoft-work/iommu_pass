#include "VtdInfoProvider.h"
#include "resource.h"
#include <cstdio>
#include <cstdarg>
#include <cstring>

static const wchar_t* VTD_SERVICE_NAME = L"IntelVtdCheck";

//-----------------------------------------------------------------------------
// Helper: format append to std::string
//-----------------------------------------------------------------------------
static void AppendFormat(std::string& out, const char* fmt, ...) {
    char buf[512];
    va_list args;
    va_start(args, fmt);
    vsnprintf(buf, sizeof(buf), fmt, args);
    va_end(args);
    out.append(buf);
}

//-----------------------------------------------------------------------------
// Constructor / Destructor
//-----------------------------------------------------------------------------

VtdInfoProvider::VtdInfoProvider() {
    memset(&m_drhd, 0, sizeof(m_drhd));
    memset(&m_snapshot, 0, sizeof(m_snapshot));
}

VtdInfoProvider::~VtdInfoProvider() {
    UnloadDriver();
}

//-----------------------------------------------------------------------------
// Extract Driver from Embedded Resource
//-----------------------------------------------------------------------------

bool VtdInfoProvider::ExtractDriver() {
    HRSRC hRes = FindResourceW(nullptr, MAKEINTRESOURCEW(IDR_VTD_DRIVER), RT_RCDATA);
    if (!hRes) return false;

    HGLOBAL hGlobal = LoadResource(nullptr, hRes);
    if (!hGlobal) return false;

    LPVOID pData = LockResource(hGlobal);
    DWORD dataSize = SizeofResource(nullptr, hRes);
    if (!pData || dataSize == 0) return false;

    // Write to temp directory
    wchar_t tempDir[MAX_PATH] = {};
    GetTempPathW(MAX_PATH, tempDir);
    wcscpy_s(m_driverTempPath, tempDir);
    wcscat_s(m_driverTempPath, L"IntelVtdCheck.sys");

    HANDLE hFile = CreateFileW(m_driverTempPath, GENERIC_WRITE, 0, nullptr,
                               CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (hFile == INVALID_HANDLE_VALUE) return false;

    DWORD written = 0;
    BOOL ok = WriteFile(hFile, pData, dataSize, &written, nullptr);
    CloseHandle(hFile);

    if (!ok || written != dataSize) {
        DeleteFileW(m_driverTempPath);
        m_driverTempPath[0] = L'\0';
        return false;
    }

    return true;
}

void VtdInfoProvider::CleanupDriverFile() {
    if (m_driverTempPath[0] != L'\0') {
        DeleteFileW(m_driverTempPath);
        m_driverTempPath[0] = L'\0';
    }
}

//-----------------------------------------------------------------------------
// Driver Loading via Service Control Manager
//-----------------------------------------------------------------------------

bool VtdInfoProvider::LoadDriver() {
    // Extract driver from embedded resource to temp dir
    if (!ExtractDriver()) {
        return false;
    }

    // Open Service Control Manager
    m_scm = OpenSCManagerW(nullptr, nullptr, SC_MANAGER_ALL_ACCESS);
    if (!m_scm) {
        CleanupDriverFile();
        return false;
    }

    // Try to open existing service first (may remain from previous run)
    m_service = OpenServiceW(m_scm, VTD_SERVICE_NAME, SERVICE_ALL_ACCESS);
    if (!m_service) {
        // Create new service pointing to temp driver
        m_service = CreateServiceW(
            m_scm,
            VTD_SERVICE_NAME,
            VTD_SERVICE_NAME,
            SERVICE_ALL_ACCESS,
            SERVICE_KERNEL_DRIVER,
            SERVICE_DEMAND_START,
            SERVICE_ERROR_NORMAL,
            m_driverTempPath,
            nullptr, nullptr, nullptr, nullptr, nullptr
        );
        if (!m_service) {
            CloseServiceHandle(m_scm);
            m_scm = nullptr;
            CleanupDriverFile();
            return false;
        }
    }

    // Start the driver
    if (!StartServiceW(m_service, 0, nullptr)) {
        DWORD err = GetLastError();
        if (err != ERROR_SERVICE_ALREADY_RUNNING) {
            DeleteService(m_service);
            CloseServiceHandle(m_service);
            CloseServiceHandle(m_scm);
            m_service = nullptr;
            m_scm = nullptr;
            CleanupDriverFile();
            return false;
        }
    }

    m_driverLoaded = true;
    return true;
}

void VtdInfoProvider::UnloadDriver() {
    if (m_service) {
        if (m_driverLoaded) {
            SERVICE_STATUS status = {};
            ControlService(m_service, SERVICE_CONTROL_STOP, &status);
            m_driverLoaded = false;
        }
        DeleteService(m_service);
        CloseServiceHandle(m_service);
        m_service = nullptr;
    }
    if (m_scm) {
        CloseServiceHandle(m_scm);
        m_scm = nullptr;
    }
    CleanupDriverFile();
}

//-----------------------------------------------------------------------------
// DMAR ACPI Table Retrieval
//-----------------------------------------------------------------------------

bool VtdInfoProvider::GetDmarTable(PUCHAR* ppData, PDWORD pSize) {
    const DWORD ACPI_SIG = 'ACPI';
    const DWORD DMAR_SIG = 'RAMD';

    DWORD size = GetSystemFirmwareTable(ACPI_SIG, DMAR_SIG, NULL, 0);
    if (size == 0) {
        return false;
    }

    DWORD allocSize = size + 256;
    PUCHAR buffer = (PUCHAR)malloc(allocSize);
    if (!buffer) {
        return false;
    }

    DWORD actualSize = GetSystemFirmwareTable(ACPI_SIG, DMAR_SIG, buffer, allocSize);
    if (actualSize == 0) {
        free(buffer);
        return false;
    }

    if (actualSize > allocSize) {
        free(buffer);
        buffer = (PUCHAR)malloc(actualSize);
        if (!buffer) return false;
        DWORD retrySize = GetSystemFirmwareTable(ACPI_SIG, DMAR_SIG, buffer, actualSize);
        if (retrySize == 0 || retrySize > actualSize) {
            free(buffer);
            return false;
        }
        actualSize = retrySize;
    }

    *ppData = buffer;
    *pSize = actualSize;
    return true;
}

//-----------------------------------------------------------------------------
// DMAR Table Parsing — extract DRHDs, select INCLUDE_PCI_ALL
//-----------------------------------------------------------------------------

bool VtdInfoProvider::ParseDmarTable(const PUCHAR dmarData, DWORD dmarSize) {
    if (dmarSize < sizeof(DMAR_HEADER)) {
        return false;
    }

    const PDMAR_HEADER dmarHeader = (PDMAR_HEADER)dmarData;

    if (memcmp(dmarHeader->Header.Signature, "DMAR", 4) != 0) {
        return false;
    }

    if (dmarHeader->Header.Length < sizeof(DMAR_HEADER) ||
        dmarHeader->Header.Length > dmarSize) {
        return false;
    }

    // Store Host Address Width (HAW = field + 1 per ACPI spec)
    m_haw = dmarHeader->HostAddressWidth;

    DWORD tableLength = dmarHeader->Header.Length;
    DWORD offset = sizeof(DMAR_HEADER);

    std::vector<DRHD_INFO> drhdList;
    UINT32 drhdIndex = 0;

    while (offset + 4 <= tableLength) {
        const PUCHAR structPtr = dmarData + offset;
        UINT16 type = *(PUINT16)(structPtr);
        UINT16 length = *(PUINT16)(structPtr + 2);

        if (length < 4 || offset + length > tableLength) {
            break;
        }

        if (type == DMAR_TYPE_DRHD) {
            if (length < sizeof(DMAR_DRHD)) {
                offset += length;
                continue;
            }

            const PDMAR_DRHD drhd = (PDMAR_DRHD)structPtr;
            DRHD_INFO info = {};
            info.Index = drhdIndex++;
            info.Segment = drhd->Segment;
            info.RegisterBase = drhd->RegisterBase;
            info.Flags = drhd->Flags;
            info.IncludesPciAll = (drhd->Flags & DRHD_FLAG_INCLUDE_PCI_ALL) != 0;
            drhdList.push_back(info);
        }

        offset += length;
    }

    if (drhdList.empty()) {
        return false;
    }

    // Prefer the DRHD with INCLUDE_PCI_ALL (catch-all for most devices)
    m_drhd = drhdList[0];
    for (const auto& d : drhdList) {
        if (d.IncludesPciAll) {
            m_drhd = d;
            break;
        }
    }

    return true;
}

//-----------------------------------------------------------------------------
// Read VT-d Registers via Kernel Driver IOCTL
//-----------------------------------------------------------------------------

bool VtdInfoProvider::ReadRegisters(UINT64 registerBase) {
    HANDLE hDevice = CreateFileW(
        VTD_WIN32_NAME,
        GENERIC_READ | GENERIC_WRITE,
        0, NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL
    );

    if (hDevice == INVALID_HANDLE_VALUE) {
        return false;
    }

    VTD_READ_REQUEST request = {};
    request.RegisterBase = registerBase;

    VTD_REGISTER_SNAPSHOT snapshot = {};
    DWORD bytesReturned = 0;

    BOOL success = DeviceIoControl(
        hDevice,
        IOCTL_VTD_READ_SNAPSHOT,
        &request, sizeof(request),
        &snapshot, sizeof(snapshot),
        &bytesReturned, NULL
    );

    CloseHandle(hDevice);

    if (!success || snapshot.Status != 0) {
        return false;
    }

    m_snapshot = snapshot;
    return true;
}

//-----------------------------------------------------------------------------
// Main Collection Entry Point
//-----------------------------------------------------------------------------

bool VtdInfoProvider::Collect() {
    m_collected = false;

    // Step 1: Load kernel driver
    if (!LoadDriver()) {
        return false;
    }

    // Step 2: Get DMAR ACPI table
    PUCHAR dmarData = nullptr;
    DWORD dmarSize = 0;
    if (!GetDmarTable(&dmarData, &dmarSize)) {
        UnloadDriver();
        return false;
    }

    // Step 3: Parse DMAR table, select DRHD
    bool parsed = ParseDmarTable(dmarData, dmarSize);
    free(dmarData);
    if (!parsed) {
        UnloadDriver();
        return false;
    }

    // Step 4: Read VT-d registers
    if (!ReadRegisters(m_drhd.RegisterBase)) {
        UnloadDriver();
        return false;
    }

    m_collected = true;

    // Step 5: Done with driver, clean up
    UnloadDriver();
    return true;
}

//-----------------------------------------------------------------------------
// JSON Generation
//-----------------------------------------------------------------------------

std::string VtdInfoProvider::BuildVtdJson() const {
    // Decode CAP fields
    UINT32 sagaw = VTD_CAP_SAGAW(m_snapshot.Capability);
    UINT32 mgaw = VTD_CAP_MGAW(m_snapshot.Capability) + 1;
    UINT32 sllps = VTD_CAP_SLLPS(m_snapshot.Capability);
    UINT32 nd = VTD_CAP_ND(m_snapshot.Capability);
    const UINT32 ndDomains[] = {16, 64, 256, 1024, 4096, 16384, 65536, 0};

    // Decode ECAP fields
    UINT32 iro = VTD_ECAP_IRO(m_snapshot.ExtCapability);

    std::string json;
    json.reserve(1536);

    json.append("{\n");

    // DMAR section
    json.append("  \"dmar\": {\n");
    AppendFormat(json, "    \"hostAddressWidth\": %u\n", m_haw);
    json.append("  },\n");

    // DRHD section
    json.append("  \"drhd\": {\n");
    AppendFormat(json, "    \"segment\": %u,\n", m_drhd.Segment);
    AppendFormat(json, "    \"registerBase\": \"0x%016llX\",\n", (unsigned long long)m_drhd.RegisterBase);
    AppendFormat(json, "    \"includesPciAll\": %s\n", m_drhd.IncludesPciAll ? "true" : "false");
    json.append("  },\n");

    // Raw registers section
    json.append("  \"registers\": {\n");
    AppendFormat(json, "    \"version\": \"0x%08X\",\n", m_snapshot.Version);
    AppendFormat(json, "    \"capability\": \"0x%016llX\",\n", (unsigned long long)m_snapshot.Capability);
    AppendFormat(json, "    \"extCapability\": \"0x%016llX\",\n", (unsigned long long)m_snapshot.ExtCapability);
    AppendFormat(json, "    \"globalStatus\": \"0x%08X\",\n", m_snapshot.GlobalStatus);
    AppendFormat(json, "    \"rootTableAddr\": \"0x%016llX\",\n", (unsigned long long)m_snapshot.RootTableAddr);
    AppendFormat(json, "    \"faultStatus\": \"0x%08X\",\n", m_snapshot.FaultStatus);
    AppendFormat(json, "    \"iqAddr\": \"0x%016llX\",\n", (unsigned long long)m_snapshot.InvalidationQueueAddr);
    AppendFormat(json, "    \"iqHead\": \"0x%016llX\",\n", (unsigned long long)m_snapshot.InvalidationQueueHead);
    AppendFormat(json, "    \"iqTail\": \"0x%016llX\"\n", (unsigned long long)m_snapshot.InvalidationQueueTail);
    json.append("  },\n");

    // Decoded capabilities section
    json.append("  \"capabilities\": {\n");
    AppendFormat(json, "    \"sagaw\": %u,\n", sagaw);
    AppendFormat(json, "    \"sagaw_39bit\": %s,\n", (sagaw & 0x02) ? "true" : "false");
    AppendFormat(json, "    \"sagaw_48bit\": %s,\n", (sagaw & 0x04) ? "true" : "false");
    AppendFormat(json, "    \"sagaw_57bit\": %s,\n", (sagaw & 0x08) ? "true" : "false");
    AppendFormat(json, "    \"mgaw\": %u,\n", mgaw);
    AppendFormat(json, "    \"sllps\": %u,\n", sllps);
    AppendFormat(json, "    \"sllps_2mb\": %s,\n", (sllps & 0x1) ? "true" : "false");
    AppendFormat(json, "    \"sllps_1gb\": %s,\n", (sllps & 0x2) ? "true" : "false");
    AppendFormat(json, "    \"nd\": %u,\n", nd);
    AppendFormat(json, "    \"maxDomains\": %u,\n", ndDomains[nd & 0x7]);
    AppendFormat(json, "    \"rwbf\": %s,\n", VTD_CAP_RWBF(m_snapshot.Capability) ? "true" : "false");
    AppendFormat(json, "    \"cm\": %s,\n", VTD_CAP_CM(m_snapshot.Capability) ? "true" : "false");
    AppendFormat(json, "    \"pageWalkCoherency\": %s,\n", VTD_ECAP_C(m_snapshot.ExtCapability) ? "true" : "false");
    AppendFormat(json, "    \"queuedInvalidation\": %s,\n", VTD_ECAP_QI(m_snapshot.ExtCapability) ? "true" : "false");
    AppendFormat(json, "    \"deviceTlb\": %s,\n", VTD_ECAP_DT(m_snapshot.ExtCapability) ? "true" : "false");
    AppendFormat(json, "    \"passThrough\": %s,\n", VTD_ECAP_PT(m_snapshot.ExtCapability) ? "true" : "false");
    AppendFormat(json, "    \"iotlbRegOffset\": %u\n", iro * 16);
    json.append("  }\n");

    json.append("}");

    return json;
}

std::string VtdInfoProvider::GetJson() const {
    if (!m_collected) {
        return "";
    }
    return BuildVtdJson();
}
