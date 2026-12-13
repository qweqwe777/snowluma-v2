' 静默启动 SnowLuma（由 explorer 代为拉起，避免被沙箱进程树回收）
' ★ 必须设 CurrentDirectory：config\runtime.json 是相对 cwd 读的，
'   cwd 不对会读不到 hookAutoLoad=true 而退化成 autoLoad=false（只发现不注入）
Set ws = CreateObject("WScript.Shell")
ws.CurrentDirectory = "D:\SnowLuma\app"
ws.Run """D:\SnowLuma\launch.cmd""", 0, False
