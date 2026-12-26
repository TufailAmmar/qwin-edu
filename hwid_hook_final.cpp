// Force Vista+ APIs
#undef _WIN32_WINNT
#define _WIN32_WINNT 0x0600
#undef WINVER
#define WINVER 0x0600

#include <windows.h>
#include <iphlpapi.h>
#include <stdio.h>

// ============================================================
// Forwarders for version.dll Hijacking
// ============================================================
#pragma comment(linker, "/EXPORT:GetFileVersionInfoA=C:\\Windows\\System32\\version.GetFileVersionInfoA")
#pragma comment(linker, "/EXPORT:GetFileVersionInfoByHandle=C:\\Windows\\System32\\version.GetFileVersionInfoByHandle")
#pragma comment(linker, "/EXPORT:GetFileVersionInfoExA=C:\\Windows\\System32\\version.GetFileVersionInfoExA")
#pragma comment(linker, "/EXPORT:GetFileVersionInfoExW=C:\\Windows\\System32\\version.GetFileVersionInfoExW")
#pragma comment(linker, "/EXPORT:GetFileVersionInfoSizeA=C:\\Windows\\System32\\version.GetFileVersionInfoSizeA")
#pragma comment(linker, "/EXPORT:GetFileVersionInfoSizeExA=C:\\Windows\\System32\\version.GetFileVersionInfoSizeExA")
#pragma comment(linker, "/EXPORT:GetFileVersionInfoSizeExW=C:\\Windows\\System32\\version.GetFileVersionInfoSizeExW")
#pragma comment(linker, "/EXPORT:GetFileVersionInfoSizeW=C:\\Windows\\System32\\version.GetFileVersionInfoSizeW")
#pragma comment(linker, "/EXPORT:GetFileVersionInfoW=C:\\Windows\\System32\\version.GetFileVersionInfoW")
#pragma comment(linker, "/EXPORT:VerFindFileA=C:\\Windows\\System32\\version.VerFindFileA")
#pragma comment(linker, "/EXPORT:VerFindFileW=C:\\Windows\\System32\\version.VerFindFileW")
#pragma comment(linker, "/EXPORT:VerInstallFileA=C:\\Windows\\System32\\version.VerInstallFileA")
#pragma comment(linker, "/EXPORT:VerInstallFileW=C:\\Windows\\System32\\version.VerInstallFileW")
#pragma comment(linker, "/EXPORT:VerLanguageNameA=C:\\Windows\\System32\\version.VerLanguageNameA")
#pragma comment(linker, "/EXPORT:VerLanguageNameW=C:\\Windows\\System32\\version.VerLanguageNameW")
#pragma comment(linker, "/EXPORT:VerQueryValueA=C:\\Windows\\System32\\version.VerQueryValueA")
#pragma comment(linker, "/EXPORT:VerQueryValueW=C:\\Windows\\System32\\version.VerQueryValueW")

// ============================================================
// Manual Internal Definitions
// ============================================================
typedef struct _UNICODE_STRING {
    USHORT Length;
    USHORT MaximumLength;
    PWSTR  Buffer;
} UNICODE_STRING, *PUNICODE_STRING;

typedef struct _PEB_LDR_DATA {
    BYTE Reserved1[8];
    PVOID Reserved2[3];
    LIST_ENTRY InLoadOrderModuleList;
} PEB_LDR_DATA, *PPEB_LDR_DATA;

typedef struct _LDR_DATA_TABLE_ENTRY {
    LIST_ENTRY InLoadOrderLinks;
    LIST_ENTRY InMemoryOrderLinks;
    LIST_ENTRY InInitializationOrderLinks;
    PVOID DllBase;
    PVOID EntryPoint;
    ULONG SizeOfImage;
    UNICODE_STRING FullDllName;
    UNICODE_STRING BaseDllName;
} LDR_DATA_TABLE_ENTRY, *PLDR_DATA_TABLE_ENTRY;

typedef struct _PEB {
    BYTE Reserved1[2];
    BYTE BeingDebugged;
    BYTE Reserved2[1];
    PVOID Reserved3[2];
    PPEB_LDR_DATA Ldr;
} PEB, *PPEB;

// ============================================================
// Shared Memory Struct (Corrected Offsets)
// ============================================================
#define SHARED_MEM_SIZE 32768

typedef struct _HWID_SHARED_MEM {
    DWORD   Magic;                      // 0x0000
    DWORD   Version;                    // 0x0004
    WCHAR   SMBIOS_UUID[64];            // 0x0008
    WCHAR   Baseboard_Serial[64];       // 0x0088
    WCHAR   Baseboard_Manufacturer[64]; // 0x0108
    WCHAR   Baseboard_Product[64];      // 0x0188
    WCHAR   System_Serial[64];          // 0x0208
    WCHAR   BIOS_Vendor[64];            // 0x0288
    WCHAR   BIOS_Version[64];           // 0x0308
    WCHAR   CPU_ID[32];                 // 0x0388
    WCHAR   CPU_Name[128];              // 0x03C8
    WCHAR   Disk_Serial[64];            // 0x04C8
    WCHAR   Disk_Model[128];            // 0x0548
    WCHAR   System_Manufacturer[64];    // 0x0648
    WCHAR   System_Product[128];        // 0x06C8

    BYTE    Padding[21060];             // Padding to reach 0x5A0C

    DWORD   Volume_Serial;              // 0x5A0C (23052)
    BYTE    MAC_Raw[6];                 // 0x5A10 (23056)
    BYTE    MAC_Padding[2];             // 0x5A16
    WCHAR   Machine_Guid[64];           // 0x5A18 (23064)

    BYTE    Host_Padding[512];          // Padding to reach Host Names

    WCHAR   Host_Name_1[128];           // 0x5C18 (23576)
    WCHAR   Host_Name_2[128];           // 0x5C98 (23704)

    BYTE    Remaining[SHARED_MEM_SIZE - 0x5D98];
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

typedef ULONG (WINAPI *GetAdaptersAddr_t)(ULONG, ULONG, PVOID, PVOID, PULONG);
static GetAdaptersAddr_t RealGetAdaptersAddr = NULL;

typedef HRESULT (WINAPI *CoCreateInstance_t)(REFCLSID, LPUNKNOWN, DWORD, REFIID, LPVOID*);
static CoCreateInstance_t RealCoCreateInstance = NULL;

// ============================================================
// Logging Helper
// ============================================================
void LogToFile(const char* msg) {
    HANDLE hLog = CreateFileA("C:\\Users\\Public\\hook_log.txt", GENERIC_WRITE, FILE_SHARE_READ, NULL, OPEN_ALWAYS, 0, NULL);
    if (hLog != INVALID_HANDLE_VALUE) {
        SetFilePointer(hLog, 0, NULL, FILE_END);
        WriteFile(hLog, msg, strlen(msg), NULL, NULL);
        const char* nl = "\r\n";
        WriteFile(hLog, nl, 2, NULL, NULL);
        CloseHandle(hLog);
    }
    OutputDebugStringA(msg);
}

// ============================================================
// Shared Memory Reader
// ============================================================
static void ReadHwidSharedMemory() {
    HANDLE hMap = OpenFileMappingW(FILE_MAP_READ, FALSE, L"Local\\IRFAN_HWID");
    if (!hMap) {
        LogToFile("[HWID] Shared Memory NOT Found.");
        return;
    }

    LPVOID pView = MapViewOfFile(hMap, FILE_MAP_READ, 0, 0, SHARED_MEM_SIZE);
    if (pView && *(DWORD*)pView == 0x55465852) {
        EnterCriticalSection(&g_cs);
        memcpy(&g_cachedHwid, pView, SHARED_MEM_SIZE);
        g_hwidCached = TRUE;
        LeaveCriticalSection(&g_cs);

        char buf[100];
        sprintf(buf, "[HWID] Data Loaded. Serial: 0x%08X", g_cachedHwid.Volume_Serial);
        LogToFile(buf);
    } else {
        LogToFile("[HWID] Invalid Magic Number.");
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
    BOOL res = RealGetVolInfoW(root, nameBuf, nameSize, serial, maxComp, flags, fsName, fsSize);
    if (g_hwidCached && serial) {
        *serial = g_cachedHwid.Volume_Serial;
        LogToFile("[HOOK] VolumeSerial Spoofed.");
    }
    return res;
}

BOOL WINAPI HookedGetCompNameExW(COMPUTER_NAME_FORMAT fmt, LPWSTR buf, LPDWORD size) {
    if (g_hwidCached && buf && size) {
        const WCHAR* spoof = g_cachedHwid.Host_Name_1;
        if (fmt == ComputerNameDnsHostname || fmt == ComputerNameDnsDomain)
            spoof = g_cachedHwid.Host_Name_2;
        DWORD len = lstrlenW(spoof);
        if (*size < len + 1) { *size = len + 1; SetLastError(ERROR_MORE_DATA); return FALSE; }
        lstrcpyW(buf, spoof);
        *size = len;
        LogToFile("[HOOK] ComputerName Spoofed.");
        return TRUE;
    }
    return RealGetCompNameExW(fmt, buf, size);
}

BOOL WINAPI HookedDeviceIoControl(HANDLE hDevice, DWORD dwCode, LPVOID inBuf, DWORD inSize,
                                  LPVOID outBuf, DWORD outSize, LPDWORD bytesRet, LPOVERLAPPED overlapped) {
    BOOL res = RealDeviceIoControl(hDevice, dwCode, inBuf, inSize, outBuf, outSize, bytesRet, overlapped);

    if (g_hwidCached && outBuf && bytesRet && *bytesRet > 0) {
        // Log EVERY DeviceIoControl code to see what Pandora is using
        char log[100];
        sprintf(log, "[HOOK] DeviceIoControl Code: 0x%08X", dwCode);
        LogToFile(log);

        // Spoof Storage Query (0x2D1400)
        if (dwCode == 0x2D1400 && *bytesRet >= 48) {
            ULONG serialOffset = *(ULONG*)((BYTE*)outBuf + 24);
            if (serialOffset != 0 && serialOffset < *bytesRet) {
                char ansiSerial[128] = {0};
                WideCharToMultiByte(CP_ACP, 0, g_cachedHwid.Disk_Serial, -1, ansiSerial, sizeof(ansiSerial), NULL, NULL);
                char* dest = (char*)outBuf + serialOffset;
                if (serialOffset + strlen(ansiSerial) < *bytesRet) {
                    strcpy(dest, ansiSerial);
                    LogToFile("[HOOK] DiskSerial (StorageQuery) Spoofed.");
                }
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
            LogToFile("[HOOK] MachineGuid Spoofed.");
            return ERROR_SUCCESS;
        }
    }
    return res;
}

ULONG WINAPI HookedGetAdaptersAddr(ULONG family, ULONG flags, PVOID reserved, PVOID buf, PULONG outLen) {
    ULONG res = RealGetAdaptersAddr(family, flags, reserved, buf, outLen);
    if (g_hwidCached && buf && res == 0) {
        BYTE* p = (BYTE*)buf;
        while (p != NULL) {
            ULONG* pLen = (ULONG*)(p + 44);
            BYTE* pAddr = (BYTE*)(p + 48);
            if (*pLen > 0 && *pLen <= 8) {
                memcpy(pAddr, g_cachedHwid.MAC_Raw, 6);
                *pLen = 6;
                LogToFile("[HOOK] MAC Address Spoofed (Raw).");
            }
            PVOID* pNext = (PVOID*)(p + 4);
            p = (BYTE*)*pNext;
        }
    }
    return res;
}

// WMI Hook
const CLSID CLSID_WbemLocator = { 0x4590f811, 0x1d3a, 0x11d0, {0x89, 0x1f, 0x00, 0xaa, 0x00, 0x4b, 0x2e, 0x24} };

HRESULT WINAPI HookedCoCreateInstance(REFCLSID rclsid, LPUNKNOWN pUnkOuter, DWORD dwClsContext, REFIID riid, LPVOID* ppv) {
    HRESULT res = RealCoCreateInstance(rclsid, pUnkOuter, dwClsContext, riid, ppv);
    if (IsEqualGUID(rclsid, CLSID_WbemLocator)) {
        LogToFile("[HOOK] WMI (WbemLocator) Intercepted.");
    }
    return res;
}

// ============================================================
// Aggressive IAT Hooking Engine
// ============================================================
void* GetIATSlot(HMODULE mod, const char* dll, const char* func) {
    if (!mod) return NULL;
    __try {
        PIMAGE_DOS_HEADER dos = (PIMAGE_DOS_HEADER)mod;
        if (dos->e_magic != IMAGE_DOS_SIGNATURE) return NULL;
        PIMAGE_NT_HEADERS nt = (PIMAGE_NT_HEADERS)((BYTE*)mod + dos->e_lfanew);
        if (nt->Signature != IMAGE_NT_SIGNATURE) return NULL;
        DWORD impRVA = nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_IMPORT].VirtualAddress;
        if (!impRVA) return NULL;
        PIMAGE_IMPORT_DESCRIPTOR imp = (PIMAGE_IMPORT_DESCRIPTOR)((BYTE*)mod + impRVA);
        for (; imp->Name; imp++) {
            __try {
                const char* modName = (const char*)((BYTE*)mod + imp->Name);
                if (_stricmp(modName, dll) == 0) {
                    PIMAGE_THUNK_DATA thunk = (PIMAGE_THUNK_DATA)((BYTE*)mod + imp->FirstThunk);
                    PIMAGE_THUNK_DATA orig = (PIMAGE_THUNK_DATA)((BYTE*)mod + imp->OriginalFirstThunk);
                    if (!thunk || !orig) continue;
                    for (int i = 0; orig[i].u1.AddressOfData; i++) {
                        if (!(orig[i].u1.Ordinal & IMAGE_ORDINAL_FLAG)) {
                            PIMAGE_IMPORT_BY_NAME name = (PIMAGE_IMPORT_BY_NAME)((BYTE*)mod + orig[i].u1.AddressOfData);
                            if (_stricmp((char*)name->Name, func) == 0) return &thunk[i];
                        }
                    }
                }
            } __except(EXCEPTION_EXECUTE_HANDLER) { continue; }
        }
    } __except(EXCEPTION_EXECUTE_HANDLER) { return NULL; }
    return NULL;
}

void InstallHookOnModule(HMODULE hMod, const char* dll, const char* func, void* hookFn, void** realFn) {
    void* slot = GetIATSlot(hMod, dll, func);
    if (slot) {
        if (*realFn == NULL) *realFn = *(void**)slot;
        DWORD oldProt;
        if (VirtualProtect(slot, sizeof(void*), PAGE_READWRITE, &oldProt)) {
            *(void**)slot = hookFn;
            VirtualProtect(slot, sizeof(void*), oldProt, &oldProt);
            FlushInstructionCache(GetCurrentProcess(), slot, sizeof(void*));
        }
    }
}

void InstallHooksEverywhere(const char* dll, const char* func, void* hookFn, void** realFn) {
    InstallHookOnModule(GetModuleHandle(NULL), dll, func, hookFn, realFn);
    PPEB peb = (PPEB)__readfsdword(0x30);
    if (!peb || !peb->Ldr) return;
    PLIST_ENTRY head = &peb->Ldr->InLoadOrderModuleList;
    PLIST_ENTRY curr = head->Flink;
    while (curr != head) {
        PLDR_DATA_TABLE_ENTRY entry = (PLDR_DATA_TABLE_ENTRY)curr;
        HMODULE hMod = (HMODULE)entry->DllBase;
        if (hMod != GetModuleHandleA("version.dll")) {
            InstallHookOnModule(hMod, dll, func, hookFn, realFn);
        }
        curr = curr->Flink;
    }
}

// ============================================================
// DllMain
// ============================================================
extern "C" __declspec(dllexport) BOOL WINAPI DllMain(HINSTANCE hInst, DWORD reason, LPVOID reserved) {
    if (reason == DLL_PROCESS_ATTACH) {
        DisableThreadLibraryCalls(hInst);
        InitializeCriticalSection(&g_cs);

        LogToFile("[DLL] === DllMain Entered ===");
        ReadHwidSharedMemory();

        InstallHooksEverywhere("kernel32.dll", "GetVolumeInformationW", HookedGetVolInfoW, (void**)&RealGetVolInfoW);
        InstallHooksEverywhere("kernel32.dll", "GetComputerNameExW", HookedGetCompNameExW, (void**)&RealGetCompNameExW);
        InstallHooksEverywhere("kernel32.dll", "DeviceIoControl", HookedDeviceIoControl, (void**)&RealDeviceIoControl);
        InstallHooksEverywhere("advapi32.dll", "RegQueryValueExW", HookedRegQueryValueExW, (void**)&RealRegQueryValueExW);
        InstallHooksEverywhere("iphlpapi.dll", "GetAdaptersAddresses", HookedGetAdaptersAddr, (void**)&RealGetAdaptersAddr);
        InstallHooksEverywhere("ole32.dll", "CoCreateInstance", HookedCoCreateInstance, (void**)&RealCoCreateInstance);

        LogToFile("[DLL] === Aggressive Hooks Installed ===");
    }
    if (reason == DLL_PROCESS_DETACH) {
        DeleteCriticalSection(&g_cs);
    }
    return TRUE;
}
