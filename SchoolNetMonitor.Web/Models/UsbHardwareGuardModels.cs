namespace SchoolNetMonitor.Web.Models;

public class UsbDetectedDevice
{
    public string DeviceKey { get; set; } = string.Empty;
    public string InstanceId { get; set; } = string.Empty;
    public string Name { get; set; } = string.Empty;
    public string ClassName { get; set; } = string.Empty;
    public string CategoryCode { get; set; } = "USB_OTHER";
    public string CategoryLabel { get; set; } = "Ngoại vi USB khác";
    public string VendorName { get; set; } = "Không rõ";
    public string VidPid { get; set; } = "-";
    public string SerialNumber { get; set; } = "-";
    public string DriveInfoText { get; set; } = string.Empty;
    public bool IsRemovableStorage { get; set; }
    public bool IsUsbNetworkAdapter { get; set; }
    public bool IsInternalHubOrController { get; set; }
    public string DetectedAtVn { get; set; } = string.Empty;
}

public class UsbTrustedDeviceItem
{
    public string DeviceKey { get; set; } = string.Empty;
    public string VidPid { get; set; } = "-";
    public string SerialNumber { get; set; } = "-";
    public string Name { get; set; } = string.Empty;
    public string CategoryCode { get; set; } = "USB_OTHER";
    public string CategoryLabel { get; set; } = string.Empty;
    public string VendorName { get; set; } = string.Empty;
    public string ApprovedAtVn { get; set; } = string.Empty;
}

public class UsbBannedDeviceItem
{
    public string DeviceKey { get; set; } = string.Empty;
    public string VidPid { get; set; } = "-";
    public string Name { get; set; } = string.Empty;
    public string Reason { get; set; } = string.Empty;
    public string BannedAtVn { get; set; } = string.Empty;
}

public class UsbFindingItem
{
    public string AlertCode { get; set; } = "ROGUE_USB"; // ROGUE_USB, EXAM_USB_VIOLATION, USB_TETHERING_BYPASS, BANNED_USB
    public string Severity { get; set; } = "Warning";    // Warning, Critical
    public string DeviceKey { get; set; } = string.Empty;
    public string InstanceId { get; set; } = string.Empty;
    public string Name { get; set; } = string.Empty;
    public string CategoryCode { get; set; } = string.Empty;
    public string CategoryLabel { get; set; } = string.Empty;
    public string VendorName { get; set; } = string.Empty;
    public string VidPid { get; set; } = "-";
    public string SerialNumber { get; set; } = "-";
    public string DriveInfoText { get; set; } = string.Empty;
    public string Reason { get; set; } = string.Empty;
}

public class UsbGuardCheckResult
{
    public string CheckedAtVn { get; set; } = "-";
    public long ScanDurationMs { get; set; }
    public string Status { get; set; } = "OK"; // OK, Warning, Critical
    public bool ExamStrictActive { get; set; }
    public int ConnectedCount { get; set; }
    public int BaselineCount { get; set; }
    public int RogueCount { get; set; }
    public int RemovableStorageCount { get; set; }
    public int UsbNetworkCount { get; set; }
    public string Summary { get; set; } = "Chưa thực hiện quét thiết bị USB & phần cứng.";
    public List<UsbDetectedDevice> CurrentDevices { get; set; } = new();
    public List<UsbFindingItem> Findings { get; set; } = new();
}

public class UsbGuardEventItem
{
    public string Id { get; set; } = Guid.NewGuid().ToString("N")[..8];
    public string TimestampVn { get; set; } = string.Empty;
    public string EventType { get; set; } = "Cắm mới";
    public string Severity { get; set; } = "Info";
    public string DeviceName { get; set; } = string.Empty;
    public string VidPid { get; set; } = "-";
    public string Details { get; set; } = string.Empty;
    public bool TelegramSent { get; set; }
}

public class UsbHardwareGuardSettings
{
    public bool Enabled { get; set; } = true;
    public int PollIntervalSeconds { get; set; } = 20;
    public bool HideSystemHubsAndInternal { get; set; } = true;
    public bool StrictExamUsbAlertMode { get; set; }
    public bool LinkWithProxyExamMode { get; set; } = true;
    public bool NotifyTelegram { get; set; } = true;
    public bool SyncAlertsToIncidents { get; set; } = true;
    public int AlertCooldownMinutes { get; set; } = 5;
    public List<UsbTrustedDeviceItem> TrustedDevices { get; set; } = new();
    public List<UsbBannedDeviceItem> BannedDevices { get; set; } = new();
}

public class UsbHardwareGuardState
{
    public DateTime? LastCheckedAtUtc { get; set; }
    public string LastCheckedAtVn { get; set; } = "Chưa quét";
    public long TotalScansCount { get; set; }
    public UsbGuardCheckResult LastResult { get; set; } = new();
    public List<UsbGuardEventItem> Events { get; set; } = new();
}
