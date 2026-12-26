#include <windows.h>
#include <iphlpapi.h>
#include <stdio.h>
#include <stdlib.h>

void PrintSeparator() {
    printf("------------------------------------------------------------\n");
}

void CheckVolumeSerial() {
    DWORD serial = 0;
    GetVolumeInformationW(L"C:\\", NULL, 0, &serial, NULL, NULL, NULL, 0);
    printf("[VOL] Volume Serial (C:): 0x%08X\n", serial);
}

void CheckComputerName() {
    WCHAR name[256] = {0};
    DWORD size = 256;
    if (GetComputerNameExW(ComputerNamePhysicalDnsHostname, name, &size)) {
        wprintf(L"[NAME] Host Name: %s\n", name);
    }
}

void CheckMachineGuid() {
    HKEY hKey;
    if (RegOpenKeyExW(HKEY_LOCAL_MACHINE, L"SOFTWARE\\Microsoft\\Cryptography", 0, KEY_READ, &hKey) == ERROR_SUCCESS) {
        WCHAR guid[256] = {0};
        DWORD size = sizeof(guid);
        if (RegQueryValueExW(hKey, L"MachineGuid", NULL, NULL, (LPBYTE)guid, &size) == ERROR_SUCCESS) {
            wprintf(L"[GUID] Machine Guid: %s\n", guid);
        }
        RegCloseKey(hKey);
    }
}

void CheckDiskSerial() {
    HANDLE hDevice = CreateFileW(L"\\\\.\\PhysicalDrive0", GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE, NULL, OPEN_EXISTING, 0, NULL);
    if (hDevice != INVALID_HANDLE_VALUE) {
        STORAGE_PROPERTY_QUERY query = {0};
        query.PropertyId = StorageDeviceProperty;
        query.QueryType = PropertyStandardQuery;

        BYTE buffer[1024] = {0};
        DWORD bytesReturned = 0;

        if (DeviceIoControl(hDevice, IOCTL_STORAGE_QUERY_PROPERTY, &query, sizeof(query), buffer, sizeof(buffer), &bytesReturned, NULL)) {
            PSTORAGE_DEVICE_DESCRIPTOR descriptor = (PSTORAGE_DEVICE_DESCRIPTOR)buffer;
            if (descriptor->SerialNumberOffset != 0) {
                char* serial = (char*)(buffer + descriptor->SerialNumberOffset);
                printf("[DISK] Disk Serial: %s\n", serial);
            } else {
                printf("[DISK] Disk Serial: (Not found in descriptor)\n");
            }
        }
        CloseHandle(hDevice);
    }
}

void CheckMACAddress() {
    ULONG outBufLen = 0;
    // First call to get size
    GetAdaptersAddresses(AF_UNSPEC, 0, NULL, NULL, &outBufLen);

    if (outBufLen > 0) {
        PIP_ADAPTER_ADDRESSES pAddresses = (IP_ADAPTER_ADDRESSES*)malloc(outBufLen);
        if (pAddresses) {
            if (GetAdaptersAddresses(AF_UNSPEC, 0, NULL, pAddresses, &outBufLen) == NO_ERROR) {
                PIP_ADAPTER_ADDRESSES pCurr = pAddresses;
                while (pCurr) {
                    if (pCurr->PhysicalAddressLength > 0) {
                        printf("[MAC] Adapter: %ls | MAC: ", pCurr->FriendlyName);
                        for (UINT i = 0; i < pCurr->PhysicalAddressLength; i++) {
                            printf("%02X", pCurr->PhysicalAddress[i]);
                            if (i < pCurr->PhysicalAddressLength - 1) printf("-");
                        }
                        printf("\n");
                        break; // Just show first one for simplicity
                    }
                    pCurr = pCurr->Next;
                }
            }
            free(pAddresses);
        }
    }
}

int main() {
    printf("=== HWID Spoofer Test Application ===\n");
    printf("Waiting for hooks to activate...\n\n");

    while (true) {
        PrintSeparator();
        CheckVolumeSerial();
        CheckComputerName();
        CheckMachineGuid();
        CheckDiskSerial();
        CheckMACAddress();
        PrintSeparator();

        Sleep(2000); // Update every 2 seconds
        system("cls"); // Clear screen for clean look
    }
    return 0;
}
