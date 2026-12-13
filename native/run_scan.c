#include <windows.h>
#include <stdio.h>
typedef int (__cdecl *FN)(unsigned long);
int main(int argc, char** argv) {
    unsigned long pid = strtoul(argv[1], NULL, 0);
    HMODULE h = LoadLibraryA("D://SnowLuma-v2//native//find_official_base.dll");
    if (!h) { printf("no dll\n"); return 1; }
    FN fn = (FN)GetProcAddress(h, "sl2_write_official_base");
    if (!fn) { printf("no export\n"); return 1; }
    int r = fn(pid);
    printf("pid=%lu result=%d\n", pid, r);
    return r == 0;
}
