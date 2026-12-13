/* host_app.c —— 注入测试宿主：常驻 + 可被 DLL 写标记 */
#include <stdio.h>
#include <windows.h>

int main(void) {
    setvbuf(stdout, NULL, _IONBF, 0);
    printf("host ready pid=%lu\n", GetCurrentProcessId());
    for (int i = 0; i < 40; i++) Sleep(500);   /* 常驻 20 秒供注入 */
    printf("host exit\n");
    return 0;
}
