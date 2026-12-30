# =====================================================================
# SchoolNetMonitor — LabAgent Giám sát Máy trạm Phòng thi (100% Chỉ Đọc)
# Chạy trên các máy con Windows 10/11 ở bất kỳ Phòng Lab / VLAN nào
# =====================================================================
param(
    [string]$ServerUrl   = "https://localhost:7150",
    [string]$ApiKey      = "snm-campus-lab-2026",
    [string]$LabRoom     = "Phòng Lab B201",
    [string]$SeatCode    = $env:COMPUTERNAME,
    [int]$VlanId         = 20,
    [int]$IntervalSec    = 5
)

add-type @"
using System.Net;
using System.Security.Cryptography.X509Certificates;
public class TrustAllCertsPolicy : ICertificatePolicy {
    public bool CheckValidationResult(ServicePoint srvPoint, X509Certificate certificate, WebRequest request, int certificateProblem) { return true; }
}
"@ -ErrorAction SilentlyContinue
[System.Net.ServicePointManager]::CertificatePolicy = New-Object TrustAllCertsPolicy
[System.Net.ServicePointManager]::SecurityProtocol = [System.Net.SecurityProtocolType]::Tls12

Write-Host "[SchoolNetMonitor LabAgent] Đang bảo vệ máy $SeatCode ($LabRoom - VLAN $VlanId) -> $ServerUrl ..." -ForegroundColor Cyan

while ($true) {
    try {
        $usbDrives = [System.IO.DriveInfo]::GetDrives() | Where-Object { $_.DriveType -eq 'Removable' }
        $usbCount = @($usbDrives).Count
        $usbSummary = ($usbDrives | ForEach-Object {
            if ($_.IsReady) { "$($_.Name) ($($_.VolumeLabel) $([math]::Round($_.TotalSize/1GB,1))GB)" } else { "$($_.Name)" }
        }) -join ", "

        $rndis = [System.Net.NetworkInformation.NetworkInterface]::GetAllNetworkInterfaces() |
            Where-Object { $_.OperationalStatus -eq 'Up' -and ($_.Description -match 'RNDIS|Remote NDIS|USB Ethernet') }
        $hasRndis = (@($rndis).Count -gt 0)

        $reg = Get-ItemProperty -Path "HKCU:\Software\Microsoft\Windows\CurrentVersion\Internet Settings" -ErrorAction SilentlyContinue
        $proxyEnabled = ($reg.ProxyEnable -eq 1)
        $proxyServer  = [string]$reg.ProxyServer

        $activeNic = [System.Net.NetworkInformation.NetworkInterface]::GetAllNetworkInterfaces() |
            Where-Object { $_.OperationalStatus -eq 'Up' -and $_.NetworkInterfaceType -ne 'Loopback' } | Select-Object -First 1
        $ip = "127.0.0.1"
        $mac = "-"
        if ($activeNic) {
            $macBytes = $activeNic.GetPhysicalAddress().GetAddressBytes()
            if ($macBytes.Length -eq 6) { $mac = ($macBytes | ForEach-Object { $_.ToString("X2") }) -join "-" }
            $uni = $activeNic.GetIPProperties().UnicastAddresses | Where-Object { $_.Address.AddressFamily -eq 'InterNetwork' } | Select-Object -First 1
            if ($uni) { $ip = $uni.Address.ToString() }
        }

        $payload = @{
            labRoom            = $LabRoom
            seatCode           = $SeatCode
            vlanId             = $VlanId
            hostname           = $env:COMPUTERNAME
            ipAddress          = $ip
            macAddress         = $mac
            osUser             = $env:USERNAME
            systemProxyEnabled = $proxyEnabled
            systemProxyServer  = $proxyServer
            removableUsbCount  = $usbCount
            usbSummary         = $usbSummary
            usbRndisDetected   = $hasRndis
            forbiddenProcesses = @()
        } | ConvertTo-Json -Compress

        $headers = @{ "X-Agent-Key" = $ApiKey }
        Invoke-RestMethod -Uri "$ServerUrl/api/agent/heartbeat" -Method Post -Headers $headers -Body ([System.Text.Encoding]::UTF8.GetBytes($payload)) -ContentType "application/json; charset=utf-8" -TimeoutSec 4 | Out-Null
    }
    catch {
        Write-Warning "Chưa gửi được heartbeat về SOC: $($_.Exception.Message)"
    }

    Start-Sleep -Seconds $IntervalSec
}
