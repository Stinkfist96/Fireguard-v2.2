Set WshShell = CreateObject("WScript.Shell")
WshShell.CurrentDirectory = "C:\Users\Asus\.gemini\antigravity\scratch\WireGuardSplitTunnel"
WshShell.Run """C:\Users\Asus\AppData\Local\Programs\Python\Python313\pythonw.exe"" ""C:\Users\Asus\.gemini\antigravity\scratch\WireGuardSplitTunnel\main.py"" --minimized", 0, False
