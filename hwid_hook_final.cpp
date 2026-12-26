// Add these FORWARDERS to the top of hwid_hook_final.cpp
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

// ... rest of your code ...
// Force Vista+ APIs
//
#undef _WIN32_WINNT
#define _WIN32_WINNT 0x0600
#undef WINVER
#define WINVER 0x0600

#include <windows.h>
#include <stdio.h>

// We include iphlpapi but we will treat the buffer as raw bytes to avoid SDK errors
#include <iphlpapi.h>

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

static void ReadHwidSharedMemory() {
    HANDLE hMap = OpenFileMappingW(FILE_MAP_READ, FALSE, L"Local\\IRFAN_HWID");
    if (!hMap) return;
    LPVOID pView = MapViewOfFile(hMap, FILE_MAP_READ, 0, 0, SHARED_MEM_SIZE);
    if (pView && *(DWORD*)pView == 0x55465852) {
        EnterCriticalSection(&g_cs);
        memcpy(&g_cachedHwid, pView, SHARED_MEM_SIZE);
        g_hwidCached = TRUE;
        LeaveCriticalSection(&g_cs);
    }
    if (pView) UnmapViewOfFile(pView);
    if (hMap) CloseHandle(hMap);
}

BOOL WINAPI HookedGetVolInfoW(LPCWSTR root, LPWSTR nameBuf, DWORD nameSize,
                              LPDWORD serial, LPDWORD maxComp, LPDWORD flags,
                              LPWSTR fsName, DWORD fsSize) {
    BOOL res = RealGetVolInfoW(root, nameBuf, nameSize, serial, maxComp, flags, fsName, fsSize);
    if (g_hwidCached && serial) *serial = g_cachedHwid.Volume_Serial;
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
        return TRUE;
    }
    return RealGetCompNameExW(fmt, buf, size);
}

BOOL WINAPI HookedDeviceIoControl(HANDLE hDevice, DWORD dwCode, LPVOID inBuf, DWORD inSize,
                                  LPVOID outBuf, DWORD outSize, LPDWORD bytesRet, LPOVERLAPPED overlapped) {
    BOOL res = RealDeviceIoControl(hDevice, dwCode, inBuf, inSize, outBuf, outSize, bytesRet, overlapped);

    if (g_hwidCached && dwCode == 0x2D1400 && outBuf && bytesRet && *bytesRet >= 48) { // 48 is min size of STORAGE_DEVICE_DESCRIPTOR
        // Manual offset calculation to avoid needing the full struct definition from SDK
        // SerialNumberOffset is at byte 24 in STORAGE_DEVICE_DESCRIPTOR
        ULONG serialOffset = *(ULONG*)((BYTE*)outBuf + 24);
        if (serialOffset != 0 && serialOffset < *bytesRet) {
            char ansiSerial[128] = {0};
            WideCharToMultiByte(CP_ACP, 0, g_cachedHwid.Disk_Serial, -1, ansiSerial, sizeof(ansiSerial), NULL, NULL);
            char* dest = (char*)outBuf + serialOffset;
            // Ensure we don't overflow
            if (serialOffset + strlen(ansiSerial) < *bytesRet) {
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

// MAC Hook: We use PVOID and manual offset access to avoid IP_ADAPTER_ADDRESSES SDK issues
ULONG WINAPI HookedGetAdaptersAddr(ULONG family, ULONG flags, PVOID reserved, PVOID buf, PULONG outLen) {
    ULONG res = RealGetAdaptersAddr(family, flags, reserved, buf, outLen);

    if (g_hwidCached && buf && res == 0) {
        // In IP_ADAPTER_ADDRESSES, PhysicalAddress is at offset 48 (x86) or 56 (x64).
        // PhysicalAddressLength is at offset 44 (x86) or 52 (x64).
        // Since we are x86 only:
        // Offset 44: PhysicalAddressLength (ULONG)
        // Offset 48: PhysicalAddress (UCHAR[8])

        BYTE* p = (BYTE*)buf;
        // We iterate through the linked list. The 'Next' pointer is at offset 4 in x86.
        while (p != NULL) {
            ULONG* pLen = (ULONG*)(p + 44);
            BYTE* pAddr = (BYTE*)(p + 48);

            // Safety check: if length is 0 or huge, break
            if (*pLen > 0 && *pLen <= 8) {
                const WCHAR* macStr = g_cachedHwid.MAC_Address;
                for (int i = 0; i < 6 && macStr[i*3]; i++) {
                    WCHAR hex[3] = { macStr[i*3], macStr[i*3+1], 0 };
                    pAddr[i] = (BYTE)wcstol(hex, NULL, 16);
                }
                *pLen = 6;
            }

            // Get Next pointer (offset 4 in x86 IP_ADAPTER_ADDRESSES)
            PVOID* pNext = (PVOID*)(p + 4);
            p = (BYTE*)*pNext;
        }
    }
    return res;
}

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



// Add this typedef
typedef FARPROC (WINAPI *GetProcAddress_t)(HMODULE, LPCSTR);
static GetProcAddress_t RealGetProcAddress = NULL;

// Add this Hooked Function
FARPROC WINAPI HookedGetProcAddress(HMODULE hModule, LPCSTR lpProcName) {
    FARPROC proc = RealGetProcAddress(hModule, lpProcName);

    // If Pandora asks for these functions, give it our hooked versions instead
    if (g_hwidCached) {
        if (hModule == GetModuleHandleA("kernel32.dll")) {
            if (strcmp(lpProcName, "GetVolumeInformationW") == 0) return (FARPROC)HookedGetVolInfoW;
            if (strcmp(lpProcName, "GetComputerNameExW") == 0) return (FARPROC)HookedGetCompNameExW;
            if (strcmp(lpProcName, "DeviceIoControl") == 0) return (FARPROC)HookedDeviceIoControl;
        }
        if (hModule == GetModuleHandleA("advapi32.dll")) {
            if (strcmp(lpProcName, "RegQueryValueExW") == 0) return (FARPROC)HookedRegQueryValueExW;
        }
    }
    return proc;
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

            RealGetProcAddress = (GetProcAddress_t)GetProcAddress(hKernel, "GetProcAddress");
            InstallHook(hMain, "kernel32.dll", "GetProcAddress", HookedGetProcAddress, (void**)&RealGetProcAddress);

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
