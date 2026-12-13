@echo off
REM SnowLuma v2.4.4 build (mingw only, no MSVC)
REM deps: w64devkit / MinHook / Node-API headers + node.lib (adjust paths for your machine)
setlocal
set PATH=D:\toolchains\w64devkit\w64devkit\bin;%PATH%
set NAPI=D:\toolchains\nodehdr\node_modules\node-api-headers\include
set NODLIB=D:\toolchains\nodehdr\node.lib
set MH=D:\toolchains\minhook\minhook-master

echo [1/2] injector .node ...
gcc -shared -O2 -I %NAPI% -o snowluma-v2-win32-x64.node native\injector.c %NODLIB% -lrstrtmgr -static-libgcc -Wl,--enable-auto-import || goto :err

echo [2/2] hook DLL (PIPE_PREFIX=mojo, needs MinHook) ...
gcc -shared -O2 -I native\hook_dll -I %MH%\include -DPIPE_PREFIX=mojo -o native\hook_dll\qq_hook_v2.dll native\hook_dll\qq_hook_v2.c %MH%\build\libMinHook.a -static-libgcc || goto :err

echo.
echo BUILD OK
exit /b 0
:err
echo BUILD FAILED
exit /b 1
