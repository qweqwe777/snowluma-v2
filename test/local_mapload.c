/* 本进程内手动映射复现器：把 DLL 按 ImageBase 映射到自己进程并调用入口，
 * 目的不是生产使用，而是把「映射后 CRT 初始化崩溃」变成可以看到崩溃地址的本地问题。
 * 用法：local_mapload.exe <dll路径>
 */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <stdio.h>
#include <stdint.h>
#include <string.h>

static size_t rva2off(unsigned char* buf, IMAGE_NT_HEADERS64* nt, uint32_t rva) {
    IMAGE_SECTION_HEADER* sec = IMAGE_FIRST_SECTION(nt);
    for (int i = 0; i < nt->FileHeader.NumberOfSections; i++) {
        uint32_t vs = sec[i].Misc.VirtualSize, va = sec[i].VirtualAddress;
        uint32_t span = vs ? vs : sec[i].SizeOfRawData;
        if (rva >= va && rva < va + span) return sec[i].PointerToRawData + (rva - va);
    }
    return (size_t)-1;
}

int main(int argc, char** argv) {
    if (argc < 2) { printf("usage: local_mapload <dll>\n"); return 2; }
    FILE* f = fopen(argv[1], "rb");
    if (!f) { printf("open fail\n"); return 2; }
    fseek(f, 0, SEEK_END); long fsz = ftell(f); fseek(f, 0, SEEK_SET);
    unsigned char* buf = (unsigned char*)malloc((size_t)fsz);
    if (fread(buf, 1, (size_t)fsz, f) != (size_t)fsz) { printf("read fail\n"); return 2; }
    fclose(f);

    IMAGE_DOS_HEADER* dos = (IMAGE_DOS_HEADER*)buf;
    IMAGE_NT_HEADERS64* nt = (IMAGE_NT_HEADERS64*)(buf + dos->e_lfanew);
    uint64_t pref = nt->OptionalHeader.ImageBase;
    uint32_t sizeImg = nt->OptionalHeader.SizeOfImage;
    uint32_t entry = nt->OptionalHeader.AddressOfEntryPoint;
    IMAGE_SECTION_HEADER* sec = IMAGE_FIRST_SECTION(nt);
    printf("pref=%p sizeImg=0x%x entry=0x%x\n", (void*)(uintptr_t)pref, sizeImg, entry);

    void* base = VirtualAlloc((LPVOID)(uintptr_t)pref, sizeImg, MEM_RESERVE | MEM_COMMIT, PAGE_EXECUTE_READWRITE);
    if (!base) { printf("VirtualAlloc fail gle=%lu\n", GetLastError()); return 2; }
    printf("base=%p delta=0x%llx\n", base, (unsigned long long)((uint64_t)(uintptr_t)base - pref));

    unsigned char* img = (unsigned char*)calloc(1, sizeImg);
    memcpy(img, buf, nt->OptionalHeader.SizeOfHeaders);
    for (int i = 0; i < nt->FileHeader.NumberOfSections; i++) {
        uint32_t n = sec[i].SizeOfRawData;
        if (!n) continue;
        memcpy(img + sec[i].VirtualAddress, buf + sec[i].PointerToRawData,
               n < sec[i].Misc.VirtualSize ? n : sec[i].Misc.VirtualSize);
    }
    IMAGE_DATA_DIRECTORY* id = &nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_IMPORT];
    IMAGE_IMPORT_DESCRIPTOR* imp = (IMAGE_IMPORT_DESCRIPTOR*)(img + id->VirtualAddress);
    for (; imp->Name; imp++) {
        const char* dllName = (char*)(img + imp->Name);
        HMODULE hm = LoadLibraryA(dllName);
        printf("import %s hm=%p\n", dllName, (void*)hm);
        uint64_t* thunk = (uint64_t*)(img + (imp->OriginalFirstThunk ? imp->OriginalFirstThunk : imp->FirstThunk));
        uint64_t* iat = (uint64_t*)(img + imp->FirstThunk);
        for (int i = 0; thunk[i]; i++) {
            uint64_t fn;
            if (thunk[i] & 0x8000000000000000ULL) {
                fn = (uint64_t)(uintptr_t)GetProcAddress(hm, (char*)(intptr_t)(thunk[i] & 0xFFFF));
            } else {
                IMAGE_IMPORT_BY_NAME* ibn = (IMAGE_IMPORT_BY_NAME*)(img + thunk[i]);
                fn = (uint64_t)(uintptr_t)GetProcAddress(hm, ibn->Name);
            }
            if (!fn) { printf("  !! unresolved %s\n", dllName); return 2; }
            iat[i] = fn;
        }
    }
    memcpy((void*)(uintptr_t)pref, img, sizeImg);
    printf("image written, calling entry...\n"); fflush(stdout);

    typedef BOOL (WINAPI* EntryFn)(HINSTANCE, DWORD, LPVOID);
    EntryFn fn = (EntryFn)(uintptr_t)(pref + entry);
    BOOL r = fn((HINSTANCE)(uintptr_t)pref, 1, NULL);
    printf("entry returned %d\n", r);
    return 0;
}
