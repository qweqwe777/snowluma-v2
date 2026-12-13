@echo off
REM SnowLuma v2.4.3 一键构建（纯 mingw，无 MSVC）
setlocal
set PATH=D:\toolchains\w64devkit\w64devkit\bin;%PATH%
set NAPI=D:\toolchains\nodehdr\node_modules\node-api-headers\include
set NODLIB=D:\toolchains\nodehdr\node.lib

echo [1/2] 注入器 .node ...
gcc -shared -O2 -I %NAPI% -o snowluma-v2-win32-x64.node native\injector.c %NODLIB% -lrstrtmgr -static-libgcc -Wl,--enable-auto-import || goto :err

echo [2/2] hook DLL ...
gcc -shared -O2 -I native\hook_dll -o native\hook_dll\qq_hook_v2.dll native\hook_dll\qq_hook_v2.c -static-libgcc || goto :err

echo.
echo BUILD OK
exit /b 0
:err
echo BUILD FAILED
exit /b 1
