#include <windows.h>
#include <stdio.h>

int main() {
    printf("=== HWID Test Application (x86) ===\n");
    printf("Waiting for injection...\n");
    
    while (true) {
        DWORD serial = 0;
        // Call the API we are going to hook
        GetVolumeInformationW(L"C:\\", NULL, 0, &serial, NULL, NULL, NULL, 0);
        
        // Print the result
        printf("\r[CHECK] Current Volume Serial: 0x%08X      ", serial);
        
        Sleep(1000); // Check every second
    }
    return 0;
}
