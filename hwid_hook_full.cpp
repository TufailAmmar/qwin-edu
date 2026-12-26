#include <windows.h>
#include <iphlpapi.h>
#include <stdio.h>

// ============================================================
// 1. Struct Matching irfan_hwid.bin
// ============================================================
#define SHARED_MEM_SIZE 32768

typedef struct _HWID_SHARED_MEM {
    DWORD   Magic;                      // 0x00
    DWORD   Version;                    // 0x04
    WCHAR   SMBIOS_UUID[64];            // 0x08
    WCHAR   Baseboard_Serial[64];       // 0x88
    WCHAR   Baseboard_Manufacturer[64]; // 0x108
    WCHAR   Baseboard_Product[64];      // 0x188
    WCHAR   System_Serial[64];          // 0x208
    WCHAR   BIOS_Vendor[64];            // 0x288
    WCHAR   BIOS_Version[64];           // 0x308
    WCHAR   CPU_ID[32];                 // 0x388
    WCHAR   CPU_Name[128];              // 0x3C8
    WCHAR   Disk_Serial[64];            // 0x4C8
    WCHAR   Disk_Model[128];            // 0x548
    WCHAR   System_Manufacturer[64];    // 0x5C8
    WCHAR   System_Product[128];        // 0x648
    DWORD   Volume_Serial;              // 0x7FC
    WCHAR   MAC_Address[32];            // 0x800
    WCHAR   Machine_Guid[64];           // 0x840
    WCHAR   Host_Name_1[128];           // 0x8C0
    WCHAR   Host_Name_2[128];           // 0x9C0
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

// ============================================================
// 2. Shared Memory Reader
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
        OutputDebugStringA("[HWID] Data Loaded from Shared Memory.");
    }
    if (pView) UnmapViewOfFile(pView);
    if (hMap) CloseHandle(hMap);
}

// ============================================================
// 3. Hooked Functions
// ============================================================

// --- Volume Serial ---
BOOL WINAPI HookedGetVolInfoW(LPCWSTR root, LPWSTR nameBuf, DWORD nameSize,
                              LPDWORD serial, LPDWORD maxComp, LPDWORD flags,
                              LPWSTR fsName, DWORD fsSize) {
    BOOL res = RealGetVolInfoW(root, nameBuf, nameSize, serial, maxComp, flags, fsName, fsSize);
    if (serial && g_hwidCached) *serial = g_cachedHwid.Volume_Serial;
    return res;
}

// --- Computer Name ---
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

// --- Disk Serial (DeviceIoControl) ---
BOOL WINAPI HookedDeviceIoControl(HANDLE hDevice, DWORD dwCode, LPVOID inBuf, DWORD inSize,
                                  LPVOID outBuf, DWORD outSize, LPDWORD bytesRet, LPOVERLAPPED overlapped) {
    BOOL res = RealDeviceIoControl(hDevice, dwCode, inBuf, inSize, outBuf, outSize, bytesRet, overlapped);

    // IOCTL_STORAGE_QUERY_PROPERTY is used to get disk serial
    if (g_hwidCached && dwCode == 0x2D1400 && outBuf && bytesRet) {
        // Simple spoof: Overwrite the serial in the output buffer if it looks like a storage descriptor
        // Note: A full implementation requires parsing STORAGE_DEVICE_DESCRIPTOR offsets.
        // For now, we just log it. To fully spoof, you'd need to find the SerialNumberOffset in outBuf.
        OutputDebugStringA("[HWID] DeviceIoControl (Storage) intercepted.");
    }
    return res;
}

// --- Machine Guid (Registry) ---
LONG WINAPI HookedRegQueryValueExW(HKEY hKey, LPCWSTR valName, LPDWORD reserved, LPDWORD type, LPBYTE data, LPDWORD dataSize) {
    LONG res = RealRegQueryValueExW(hKey, valName, reserved, type, data, dataSize);

    if (g_hwidCached && valName && lstrcmpW(valName, L"MachineGuid") == 0) {
        // Spoof MachineGuid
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

// ============================================================
// 4. IAT Helper & Installer
// ============================================================
void* GetIATSlot(HMODULE mod, const char* dll, const char* func) {
    PIMAGE_DOS_HEADER dos = (PIMAGE_DOS_HEADER)mod;
    PIMAGE_NT_HEADERS nt = (PIMAGE_NT_HEADERS)((BYTE*)mod + dos->e_lfanew);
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
        char log[100];
        sprintf(log, "[HWID] Hooked: %s!%s", dll, func);
        OutputDebugStringA(log);
    }
}

// ============================================================
// 5. DllMain
// ============================================================
extern "C" __declspec(dllexport) BOOL WINAPI DllMain(HINSTANCE hInst, DWORD reason, LPVOID reserved) {
    if (reason == DLL_PROCESS_ATTACH) {
        DisableThreadLibraryCalls(hInst);
        InitializeCriticalSection(&g_cs);

        ReadHwidSharedMemory();

        HMODULE hKernel = GetModuleHandleA("kernel32.dll");
        HMODULE hAdvapi = GetModuleHandleA("advapi32.dll");
        HMODULE hMain = GetModuleHandle(NULL);

        // Install all hooks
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

        OutputDebugStringA("[HWID] All Hooks Installed. Ready to Resume.");
    }
    if (reason == DLL_PROCESS_DETACH) {
        DeleteCriticalSection(&g_cs);
    }
    return TRUE;
}
