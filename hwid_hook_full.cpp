// Force Windows Vista+ API availability
#define _WIN32_WINNT 0x0600
#define WINVER 0x0600

#include <windows.h>
#include <stdio.h>

// ============================================================
// Manual Definitions for Older SDKs
// If your compiler doesn't have these, we define them here.
// ============================================================
#ifndef IOCTL_STORAGE_QUERY_PROPERTY
#define IOCTL_STORAGE_QUERY_PROPERTY 0x002D1400
#endif

typedef enum _STORAGE_PROPERTY_ID {
    StorageDeviceProperty = 0
} STORAGE_PROPERTY_ID, *PSTORAGE_PROPERTY_ID;

typedef enum _STORAGE_QUERY_TYPE {
    PropertyStandardQuery = 0
} STORAGE_QUERY_TYPE, *PSTORAGE_QUERY_TYPE;

typedef struct _STORAGE_PROPERTY_QUERY {
    STORAGE_PROPERTY_ID PropertyId;
    STORAGE_QUERY_TYPE QueryType;
    UCHAR AdditionalParameters[1];
} STORAGE_PROPERTY_QUERY, *PSTORAGE_PROPERTY_QUERY;

typedef struct _STORAGE_DEVICE_DESCRIPTOR {
    ULONG Version;
    ULONG Size;
    UCHAR DeviceType;
    UCHAR DeviceTypeModifier;
    BOOLEAN RemovableMedia;
    BOOLEAN CommandQueueing;
    ULONG VendorIdOffset;
    ULONG ProductIdOffset;
    ULONG ProductRevisionOffset;
    ULONG SerialNumberOffset;
    ULONG BusType;
    ULONG RawPropertiesLength;
    UCHAR RawDeviceProperties[1];
} STORAGE_DEVICE_DESCRIPTOR, *PSTORAGE_DEVICE_DESCRIPTOR;

// Minimal definition for MAC Address hooking if IPHLPAPI is missing
typedef struct _MY_IP_ADAPTER_ADDRESSES {
    ULONG Length;
    DWORD IfIndex;
    struct _MY_IP_ADAPTER_ADDRESSES *Next;
    CHAR AdapterName[256];
    BYTE PhysicalAddress[8];
    ULONG PhysicalAddressLength;
} MY_IP_ADAPTER_ADDRESSES, *PMY_IP_ADAPTER_ADDRESSES;

// ============================================================
// Shared Memory Struct (Matches irfan_hwid.bin)
// ============================================================
#define SHARED_MEM_SIZE 32768

typedef struct _HWID_SHARED_MEM {
    DWORD   Magic;
    DWORD   Version;
    WCHAR   SMBIOS_UUID[64];
    WCHAR   Baseboard_Serial[64];
    WCHAR   Baseboard_Manufacturer[64];
    WCHAR   Baseboard_Product[64];
    WCHAR   System_Serial[64];
    WCHAR   BIOS_Vendor[64];
    WCHAR   BIOS_Version[64];
    WCHAR   CPU_ID[32];
    WCHAR   CPU_Name[128];
    WCHAR   Disk_Serial[64];
    WCHAR   Disk_Model[128];
    WCHAR   System_Manufacturer[64];
    WCHAR   System_Product[128];
    DWORD   Volume_Serial;
    WCHAR   MAC_Address[32];
    WCHAR   Machine_Guid[64];
    WCHAR   Host_Name_1[128];
    WCHAR   Host_Name_2[128];
    BYTE    Remaining[SHARED_MEM_SIZE - 0xAC0];
} HWID_SHARED_MEM, *PHWID_SHARED_MEM;

static HWID_SHARED_MEM g_cachedHwid = { 0 };
static BOOL g_hwidCached = FALSE;
static CRITICAL_SECTION g_cs;

// Real API Pointers
typedef BOOL (WINAPI *GetVolInfoW_t)(LPCWSTR, LPWSTR, DWORD, LPDWORD, LPDWORD, LPDWORD, LPWSTR, DWORD);
static GetVolInfoW_t RealGetVolInfoW = NULL;

typedef BOOL (WINAPI *GetCompNameExW_t)(COMPUTER_NAME_FORMAT, LPWSTR, LPDWORD);
static GetCompNameExW_t RealGetCompNameExW = NULL;

typedef BOOL (WINAPI *DeviceIoControl_t)(HANDLE, DWORD, LPVOID, DWORD, LPVOID, DWORD, LPDWORD, LPOVERLAPPED);
static DeviceIoControl_t RealDeviceIoControl = NULL;

typedef LONG (WINAPI *RegQueryValueExW_t)(HKEY, LPCWSTR, LPDWORD, LPDWORD, LPBYTE, LPDWORD);
static RegQueryValueExW_t RealRegQueryValueExW = NULL;

// We use a generic pointer for GetAdaptersAddresses to avoid SDK dependency issues
typedef ULONG (WINAPI *GetAdaptersAddr_t)(ULONG, ULONG, PVOID, PVOID, PULONG);
static GetAdaptersAddr_t RealGetAdaptersAddr = NULL;

// ============================================================
// Shared Memory Reader
// ============================================================
static void ReadHwidSharedMemory() {
    HANDLE hMap = OpenFileMappingW(FILE_MAP_READ, FALSE, L"Local\\IRFAN_HWID");
    if (!hMap) return;

    LPVOID pView = MapViewOfFile(hMap, FILE_MAP_READ, 0, 0, SHARED_MEM_SIZE);
    if (pView && *(DWORD*)pView == 0x55465852) {
        EnterCriticalSection(&g_cs);
        memcpy(&g_cachedHwid, pView, SHARED_MEM_SIZE);
        g_hwidCached = TRUE;
        LeaveCriticalSection(&g_cs);
        OutputDebugStringA("[HWID] Data Loaded.");
    }
    if (pView) UnmapViewOfFile(pView);
    if (hMap) CloseHandle(hMap);
}

// ============================================================
// Hooked Functions
// ============================================================

BOOL WINAPI HookedGetVolInfoW(LPCWSTR root, LPWSTR nameBuf, DWORD nameSize,
                              LPDWORD serial, LPDWORD maxComp, LPDWORD flags,
                              LPWSTR fsName, DWORD fsSize) {
    // Call REAL API first
    BOOL res = RealGetVolInfoW(root, nameBuf, nameSize, serial, maxComp, flags, fsName, fsSize);

    // Then Spoof
    if (g_hwidCached && serial) {
        *serial = g_cachedHwid.Volume_Serial;
    }
    return res;
}

BOOL WINAPI HookedGetCompNameExW(COMPUTER_NAME_FORMAT fmt, LPWSTR buf, LPDWORD size) {
    if (g_hwidCached && buf && size) {
        const WCHAR* spoof = g_cachedHwid.Host_Name_1;
        if (fmt == ComputerNameDnsHostname || fmt == ComputerNameDnsDomain)
            spoof = g_cachedHwid.Host_Name_2;

        DWORD len = lstrlenW(spoof);
        if (*size < len + 1) {
            *size = len + 1;
            SetLastError(ERROR_MORE_DATA);
            return FALSE;
        }
        lstrcpyW(buf, spoof);
        *size = len;
        return TRUE;
    }
    return RealGetCompNameExW(fmt, buf, size);
}

BOOL WINAPI HookedDeviceIoControl(HANDLE hDevice, DWORD dwCode, LPVOID inBuf, DWORD inSize,
                                  LPVOID outBuf, DWORD outSize, LPDWORD bytesRet, LPOVERLAPPED overlapped) {
    BOOL res = RealDeviceIoControl(hDevice, dwCode, inBuf, inSize, outBuf, outSize, bytesRet, overlapped);

    // Spoof Disk Serial
    if (g_hwidCached && dwCode == IOCTL_STORAGE_QUERY_PROPERTY && outBuf && bytesRet) {
        PSTORAGE_DEVICE_DESCRIPTOR desc = (PSTORAGE_DEVICE_DESCRIPTOR)outBuf;
        // Check if it's a valid descriptor and has a serial offset
        if (desc->Version >= sizeof(STORAGE_DEVICE_DESCRIPTOR) && desc->SerialNumberOffset != 0) {
            char ansiSerial[128] = {0};
            WideCharToMultiByte(CP_ACP, 0, g_cachedHwid.Disk_Serial, -1, ansiSerial, sizeof(ansiSerial), NULL, NULL);

            // Ensure we don't write out of bounds
            if (desc->SerialNumberOffset + strlen(ansiSerial) < outSize) {
                char* dest = (char*)outBuf + desc->SerialNumberOffset;
                strcpy(dest, ansiSerial);
            }
        }
    }
    return res;
}

LONG WINAPI HookedRegQueryValueExW(HKEY hKey, LPCWSTR valName, LPDWORD reserved, LPDWORD type, LPBYTE data, LPDWORD dataSize) {
    LONG res = RealRegQueryValueExW(hKey, valName, reserved, type, data, dataSize);

    if (g_hwidCached && valName && lstrcmpW(valName, L"MachineGuid") == 0) {
        DWORD len = lstrlenW(g_cachedHwid.Machine_Guid) * sizeof(WCHAR);
        if (data && *dataSize >= len + sizeof(WCHAR)) {
            memcpy(data, g_cachedHwid.Machine_Guid, len + sizeof(WCHAR));
            *dataSize = len;
            if (type) *type = REG_SZ;
            return ERROR_SUCCESS;
        }
    }
    return res;
}

// Generic MAC Hook using PVOID to avoid SDK struct issues
ULONG WINAPI HookedGetAdaptersAddr(ULONG family, ULONG flags, PVOID reserved, PVOID buf, PULONG outLen) {
    ULONG res = RealGetAdaptersAddr(family, flags, reserved, buf, outLen);

    if (g_hwidCached && buf && res == 0) {
        // We treat 'buf' as a linked list of adapters.
        // The first field of IP_ADAPTER_ADDRESSES is 'Length' (ULONG).
        PMY_IP_ADAPTER_ADDRESSES pCurr = (PMY_IP_ADAPTER_ADDRESSES)buf;

        while (pCurr) {
            // Safety check: ensure Length is reasonable
            if (pCurr->Length >= sizeof(MY_IP_ADAPTER_ADDRESSES)) {
                const WCHAR* macStr = g_cachedHwid.MAC_Address;
                // Parse "00:1A:2B..." into bytes
                for (int i = 0; i < 6 && macStr[i*3]; i++) {
                    WCHAR hex[3] = { macStr[i*3], macStr[i*3+1], 0 };
                    pCurr->PhysicalAddress[i] = (BYTE)wcstol(hex, NULL, 16);
                }
                pCurr->PhysicalAddressLength = 6;

                // Move to next adapter (Next pointer is at offset 8 in standard struct,
                // but in our minimal struct it's at offset 8 too)
                pCurr = pCurr->Next;
            } else {
                break;
            }
        }
    }
    return res;
}

// ============================================================
// IAT Helper
// ============================================================
void* GetIATSlot(HMODULE mod, const char* dll, const char* func) {
    PIMAGE_DOS_HEADER dos = (PIMAGE_DOS_HEADER)mod;
    if (dos->e_magic != IMAGE_DOS_SIGNATURE) return NULL;

    PIMAGE_NT_HEADERS nt = (PIMAGE_NT_HEADERS)((BYTE*)mod + dos->e_lfanew);
    if (nt->Signature != IMAGE_NT_SIGNATURE) return NULL;

    DWORD impRVA = nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_IMPORT].VirtualAddress;
    if (!impRVA) return NULL;

    PIMAGE_IMPORT_DESCRIPTOR imp = (PIMAGE_IMPORT_DESCRIPTOR)((BYTE*)mod + impRVA);
    for (; imp->Name; imp++) {
        if (_stricmp((const char*)((BYTE*)mod + imp->Name), dll) == 0) {
            PIMAGE_THUNK_DATA thunk = (PIMAGE_THUNK_DATA)((BYTE*)mod + imp->FirstThunk);
            PIMAGE_THUNK_DATA orig = (PIMAGE_THUNK_DATA)((BYTE*)mod + imp->OriginalFirstThunk);
            for (int i = 0; orig[i].u1.AddressOfData; i++) {
                if (!(orig[i].u1.Ordinal & IMAGE_ORDINAL_FLAG)) {
                    PIMAGE_IMPORT_BY_NAME name = (PIMAGE_IMPORT_BY_NAME)((BYTE*)mod + orig[i].u1.AddressOfData);
                    if (_stricmp((char*)name->Name, func) == 0) return &thunk[i];
                }
            }
        }
    }
    return NULL;
}

void InstallHook(HMODULE hMod, const char* dll, const char* func, void* hookFn, void** realFn) {
    void* slot = GetIATSlot(hMod, dll, func);
    if (slot) {
        *realFn = *(void**)slot;
        DWORD oldProt;
        VirtualProtect(slot, sizeof(void*), PAGE_READWRITE, &oldProt);
        *(void**)slot = hookFn;
        VirtualProtect(slot, sizeof(void*), oldProt, &oldProt);
    }
}

extern "C" __declspec(dllexport) BOOL WINAPI DllMain(HINSTANCE hInst, DWORD reason, LPVOID reserved) {
    if (reason == DLL_PROCESS_ATTACH) {
        DisableThreadLibraryCalls(hInst);
        InitializeCriticalSection(&g_cs);
        ReadHwidSharedMemory();

        HMODULE hKernel = GetModuleHandleA("kernel32.dll");
        HMODULE hAdvapi = GetModuleHandleA("advapi32.dll");
        HMODULE hIpHelp = GetModuleHandleA("iphlpapi.dll");
        HMODULE hMain = GetModuleHandle(NULL);

        if (hKernel) {
            RealGetVolInfoW = (GetVolInfoW_t)GetProcAddress(hKernel, "GetVolumeInformationW");
            InstallHook(hMain, "kernel32.dll", "GetVolumeInformationW", HookedGetVolInfoW, (void**)&RealGetVolInfoW);

            RealGetCompNameExW = (GetCompNameExW_t)GetProcAddress(hKernel, "GetComputerNameExW");
            InstallHook(hMain, "kernel32.dll", "GetComputerNameExW", HookedGetCompNameExW, (void**)&RealGetCompNameExW);

            RealDeviceIoControl = (DeviceIoControl_t)GetProcAddress(hKernel, "DeviceIoControl");
            InstallHook(hMain, "kernel32.dll", "DeviceIoControl", HookedDeviceIoControl, (void**)&RealDeviceIoControl);
        }
        if (hAdvapi) {
            RealRegQueryValueExW = (RegQueryValueExW_t)GetProcAddress(hAdvapi, "RegQueryValueExW");
            InstallHook(hMain, "advapi32.dll", "RegQueryValueExW", HookedRegQueryValueExW, (void**)&RealRegQueryValueExW);
        }
        if (hIpHelp) {
            RealGetAdaptersAddr = (GetAdaptersAddr_t)GetProcAddress(hIpHelp, "GetAdaptersAddresses");
            InstallHook(hMain, "iphlpapi.dll", "GetAdaptersAddresses", HookedGetAdaptersAddr, (void**)&RealGetAdaptersAddr);
        }
    }
    if (reason == DLL_PROCESS_DETACH) DeleteCriticalSection(&g_cs);
    return TRUE;
}
