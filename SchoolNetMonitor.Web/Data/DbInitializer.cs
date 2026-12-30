using Microsoft.EntityFrameworkCore;
using SchoolNetMonitor.Web.Models;
using SchoolNetMonitor.Web.Services;

namespace SchoolNetMonitor.Web.Data;

public static class DbInitializer
{
    private static readonly string[] LegacyDemoNodeNames =
    {
        "Core Gateway / Proxy (Localhost Demo)",
        "Cổng Đào tạo LMS (Port 5001)",
        "Proxy Phòng Lab (Port 5002)",
        "Switch Ảo Phòng Lab A1 (Port 5003)",
        "Máy trạm Lab A1-01 (Port 5004)",
        "Máy trạm Lab A1-02 (Port 5005)",
        "Switch Tầng 2 - Phòng Lab A1",
        "Access Point - Giảng đường B"
    };

    public static void Initialize(AppDbContext db, RealNetworkInspectorService inspector)
    {
        db.Database.EnsureCreated();

        // Bật chế độ WAL + timeout để 8 HostedService đọc/ghi SQLite song song không bị khóa SQLITE_BUSY
        db.Database.ExecuteSqlRaw("PRAGMA journal_mode=WAL; PRAGMA synchronous=NORMAL; PRAGMA busy_timeout=15000;");

        EnsureColumnExists(db, "IncidentAlerts", "OccurrenceCount", "INTEGER NOT NULL DEFAULT 1");
        EnsureColumnExists(db, "IncidentAlerts", "LastSeenAt", "TEXT NOT NULL DEFAULT ''");
        db.Database.ExecuteSqlRaw("""UPDATE "IncidentAlerts" SET "LastSeenAt" = "CreatedAt" WHERE "LastSeenAt" = '' OR "LastSeenAt" IS NULL;""");

        EnsureColumnExists(db, "NetworkNodes", "BuildingLocation", "TEXT NOT NULL DEFAULT ''");
        EnsureColumnExists(db, "NetworkNodes", "VlanId", "INTEGER NULL");
        EnsureColumnExists(db, "NetworkNodes", "SnmpEnabled", "INTEGER NOT NULL DEFAULT 0");
        EnsureColumnExists(db, "NetworkNodes", "SnmpPort", "INTEGER NOT NULL DEFAULT 161");
        EnsureColumnExists(db, "NetworkNodes", "SnmpCommunity", "TEXT NOT NULL DEFAULT 'public'");

        db.Database.ExecuteSqlRaw("""
            CREATE TABLE IF NOT EXISTS "AnomalyEvaluationLogs" (
                "Id" INTEGER NOT NULL CONSTRAINT "PK_AnomalyEvaluationLogs" PRIMARY KEY AUTOINCREMENT,
                "CheckedAt" TEXT NOT NULL,
                "NodeName" TEXT NOT NULL,
                "LatencyMs" REAL NOT NULL,
                "StaticThresholdAlert" INTEGER NOT NULL,
                "MlSpikeAlert" INTEGER NOT NULL,
                "MlPValue" REAL NOT NULL,
                "MlScore" REAL NOT NULL,
                "DetectionMethod" TEXT NOT NULL,
                "RawOfflineCount" INTEGER NOT NULL,
                "SuppressedNoiseCount" INTEGER NOT NULL
            );
            CREATE INDEX IF NOT EXISTS "IX_AnomalyEvaluationLogs_CheckedAt"
                ON "AnomalyEvaluationLogs" ("CheckedAt");
            CREATE INDEX IF NOT EXISTS "IX_IncidentAlerts_IsResolved_CreatedAt"
                ON "IncidentAlerts" ("IsResolved", "CreatedAt");
            """);

        db.Database.ExecuteSqlRaw("""
            CREATE TABLE IF NOT EXISTS "DailySlaSummaries" (
                "Id" INTEGER NOT NULL CONSTRAINT "PK_DailySlaSummaries" PRIMARY KEY AUTOINCREMENT,
                "DateVn" TEXT NOT NULL,
                "NodeId" INTEGER NOT NULL,
                "NodeName" TEXT NOT NULL,
                "ZoneName" TEXT NOT NULL,
                "TotalChecks" INTEGER NOT NULL,
                "SuccessfulChecks" INTEGER NOT NULL,
                "FailedChecks" INTEGER NOT NULL,
                "LatencySumMs" REAL NOT NULL,
                "LatencySamples" INTEGER NOT NULL,
                "MaxLatencyMs" REAL NOT NULL,
                "NewIncidentsCount" INTEGER NOT NULL
            );
            CREATE UNIQUE INDEX IF NOT EXISTS "IX_DailySlaSummaries_DateVn_NodeId"
                ON "DailySlaSummaries" ("DateVn", "NodeId");
            """);

        db.Database.ExecuteSqlRaw("""
            CREATE TABLE IF NOT EXISTS "IspQualityRecords" (
                "Id" INTEGER NOT NULL CONSTRAINT "PK_IspQualityRecords" PRIMARY KEY AUTOINCREMENT,
                "MeasuredAtUtc" TEXT NOT NULL,
                "MeasuredAtVn" TEXT NOT NULL,
                "HourOfDayVn" INTEGER NOT NULL,
                "TriggerSource" TEXT NOT NULL,
                "TargetHost" TEXT NOT NULL,
                "AvgLatencyMs" REAL NOT NULL,
                "MinLatencyMs" REAL NOT NULL,
                "MaxLatencyMs" REAL NOT NULL,
                "JitterMs" REAL NOT NULL,
                "PacketLossPct" REAL NOT NULL,
                "GoogleDnsMs" REAL NULL,
                "CloudflareDnsMs" REAL NULL,
                "IspLocalDnsMs" REAL NULL,
                "IspLocalDnsServer" TEXT NOT NULL,
                "DownloadMbps" REAL NULL,
                "DownloadBytes" INTEGER NOT NULL,
                "SpeedTestSource" TEXT NOT NULL,
                "QualityGrade" TEXT NOT NULL,
                "Notes" TEXT NOT NULL
            );
            CREATE INDEX IF NOT EXISTS "IX_IspQualityRecords_MeasuredAtUtc"
                ON "IspQualityRecords" ("MeasuredAtUtc");
            """);

        db.Database.ExecuteSqlRaw("""
            CREATE TABLE IF NOT EXISTS "SyslogEvents" (
                "Id" INTEGER NOT NULL CONSTRAINT "PK_SyslogEvents" PRIMARY KEY AUTOINCREMENT,
                "ReceivedAtUtc" TEXT NOT NULL,
                "ReceivedAtVn" TEXT NOT NULL,
                "SourceIp" TEXT NOT NULL,
                "SourcePort" INTEGER NOT NULL,
                "Hostname" TEXT NOT NULL,
                "AppName" TEXT NOT NULL,
                "FacilityCode" INTEGER NOT NULL,
                "FacilityName" TEXT NOT NULL,
                "SeverityCode" INTEGER NOT NULL,
                "SeverityName" TEXT NOT NULL,
                "Format" TEXT NOT NULL,
                "Message" TEXT NOT NULL,
                "RawPayload" TEXT NOT NULL,
                "IdsRuleId" TEXT NOT NULL,
                "IdsAlertTitle" TEXT NOT NULL,
                "IdsSeverity" TEXT NOT NULL
            );
            CREATE INDEX IF NOT EXISTS "IX_SyslogEvents_ReceivedAtUtc" ON "SyslogEvents" ("ReceivedAtUtc");
            CREATE INDEX IF NOT EXISTS "IX_SyslogEvents_SeverityCode" ON "SyslogEvents" ("SeverityCode");
            CREATE INDEX IF NOT EXISTS "IX_SyslogEvents_SourceIp" ON "SyslogEvents" ("SourceIp");
            """);

        db.Database.ExecuteSqlRaw("""
            CREATE TABLE IF NOT EXISTS "DomainAuditRecords" (
                "Id" INTEGER NOT NULL CONSTRAINT "PK_DomainAuditRecords" PRIMARY KEY AUTOINCREMENT,
                "Domain" TEXT NOT NULL,
                "AuditedAtUtc" TEXT NOT NULL,
                "AuditedAtVn" TEXT NOT NULL,
                "OverallScore" INTEGER NOT NULL,
                "Grade" TEXT NOT NULL,
                "SpfStatus" TEXT NOT NULL,
                "DmarcStatus" TEXT NOT NULL,
                "DkimStatus" TEXT NOT NULL,
                "CaaStatus" TEXT NOT NULL,
                "DnsConsistencyStatus" TEXT NOT NULL,
                "NxDomainHijackDetected" INTEGER NOT NULL,
                "ReportJson" TEXT NOT NULL
            );
            CREATE INDEX IF NOT EXISTS "IX_DomainAuditRecords_AuditedAtUtc" ON "DomainAuditRecords" ("AuditedAtUtc");
            CREATE INDEX IF NOT EXISTS "IX_DomainAuditRecords_Domain" ON "DomainAuditRecords" ("Domain");
            """);

        EnsureRealZones(db);
        RemoveLegacyDemoNodes(db);
        SeedRealDetectedNodes(db, inspector);
        BackfillDailySlaIfEmpty(db);
    }

    public static void EnsureColumnExists(AppDbContext db, string tableName, string columnName, string columnDefSql)
    {
        var conn = db.Database.GetDbConnection();
        var wasOpen = conn.State == System.Data.ConnectionState.Open;
        if (!wasOpen) conn.Open();
        try
        {
            using var cmd = conn.CreateCommand();
            cmd.CommandText = $"PRAGMA table_info(\"{tableName}\");";
            using var reader = cmd.ExecuteReader();
            while (reader.Read())
            {
                var existingCol = reader.GetString(1);
                if (string.Equals(existingCol, columnName, StringComparison.OrdinalIgnoreCase))
                {
                    return;
                }
            }
            reader.Close();

            using var alterCmd = conn.CreateCommand();
            alterCmd.CommandText = $"ALTER TABLE \"{tableName}\" ADD COLUMN \"{columnName}\" {columnDefSql};";
            alterCmd.ExecuteNonQuery();
        }
        finally
        {
            if (!wasOpen) conn.Close();
        }
    }

    private static void BackfillDailySlaIfEmpty(AppDbContext db)
    {
        if (db.DailySlaSummaries.Any())
        {
            return;
        }

        var metrics = db.MetricRecords
            .Include(m => m.Node)
            .ThenInclude(n => n!.Zone)
            .ToList();

        if (metrics.Count == 0)
        {
            return;
        }

        var alerts = db.IncidentAlerts.ToList();
        var alertCounts = alerts
            .GroupBy(a => (DateVn: VietnamTimeHelper.Format(a.CreatedAt, "yyyy-MM-dd"), a.NodeId))
            .ToDictionary(g => g.Key, g => g.Count());

        var grouped = metrics
            .Where(m => m.Node != null)
            .GroupBy(m => (DateVn: VietnamTimeHelper.Format(m.CheckedAt, "yyyy-MM-dd"), m.NodeId));

        foreach (var grp in grouped)
        {
            var firstNode = grp.First().Node!;
            var okMetrics = grp.Where(m => m.IsReachable).ToList();
            db.DailySlaSummaries.Add(new DailySlaSummary
            {
                DateVn = grp.Key.DateVn,
                NodeId = grp.Key.NodeId,
                NodeName = firstNode.Name,
                ZoneName = firstNode.Zone?.Name ?? "Chưa phân vùng",
                TotalChecks = grp.Count(),
                SuccessfulChecks = okMetrics.Count,
                FailedChecks = grp.Count() - okMetrics.Count,
                LatencySumMs = Math.Round(okMetrics.Sum(m => m.LatencyMs), 2),
                LatencySamples = okMetrics.Count,
                MaxLatencyMs = okMetrics.Count > 0 ? Math.Round(okMetrics.Max(m => m.LatencyMs), 2) : 0,
                NewIncidentsCount = alertCounts.GetValueOrDefault(grp.Key)
            });
        }

        db.SaveChanges();
    }

    private static void EnsureRealZones(AppDbContext db)
    {
        var specs = new[]
        {
            ("CORE", "Gateway & Router Mạng", "LAN/Gateway", "Router trung tâm và thiết bị định tuyến kết nối mạng hiện tại."),
            ("SRV", "Dịch vụ Web & Máy chủ", "HTTP/TCP", "Các website nội bộ, cổng đào tạo và dịch vụ máy chủ cần theo dõi."),
            ("LAB", "Thiết bị Mạng nội bộ (LAN)", "Local Subnet", "Các máy tính, switch, access point và thiết bị trong cùng mạng LAN."),
            ("WIFI", "Internet & DNS Công cộng", "WAN/Internet", "Các máy chủ DNS và đích kiểm tra kết nối ra Internet.")
        };

        foreach (var (code, name, cidr, desc) in specs)
        {
            var existing = db.NetworkZones.FirstOrDefault(z => z.Code == code);
            if (existing == null)
            {
                db.NetworkZones.Add(new NetworkZone
                {
                    Code = code,
                    Name = name,
                    SubnetCidr = cidr,
                    Description = desc
                });
            }
            else if (existing.Description.Contains("Squid/Nginx", StringComparison.OrdinalIgnoreCase)
                     || existing.SubnetCidr.StartsWith("10.10.", StringComparison.Ordinal))
            {
                existing.Name = name;
                existing.SubnetCidr = cidr;
                existing.Description = desc;
            }
        }

        db.SaveChanges();
    }

    private static void RemoveLegacyDemoNodes(AppDbContext db)
    {
        var demoNodes = db.NetworkNodes
            .Where(n => LegacyDemoNodeNames.Contains(n.Name)
                        || (n.HostAddress == "127.0.0.1" && n.Port >= 5001 && n.Port <= 5005))
            .ToList();

        if (demoNodes.Count == 0)
        {
            return;
        }

        var demoIds = demoNodes.Select(n => n.Id).ToHashSet();

        // Gỡ liên kết nút cha ở các node thật (nếu trước đây từng trỏ về node demo).
        var dependentRealNodes = db.NetworkNodes
            .Where(n => !demoIds.Contains(n.Id) && n.ParentNodeId.HasValue && demoIds.Contains(n.ParentNodeId.Value))
            .ToList();

        foreach (var realNode in dependentRealNodes)
        {
            realNode.ParentNodeId = null;
        }

        // Đặt ParentNodeId = null cho chính nhóm demo trước khi xóa để tránh lỗi Restrict self-FK.
        foreach (var demo in demoNodes)
        {
            demo.ParentNodeId = null;
        }
        db.SaveChanges();

        db.NetworkNodes.RemoveRange(demoNodes);
        db.SaveChanges();
    }

    private static void SeedRealDetectedNodes(AppDbContext db, RealNetworkInspectorService inspector)
    {
        var profile = inspector.GetActiveNetworkProfile();
        var coreZone = db.NetworkZones.First(z => z.Code == "CORE");
        var srvZone = db.NetworkZones.First(z => z.Code == "SRV");
        var extZone = db.NetworkZones.First(z => z.Code == "WIFI");

        if (!string.IsNullOrWhiteSpace(profile.SubnetMask) && !string.IsNullOrWhiteSpace(profile.LocalIpAddress))
        {
            coreZone.SubnetCidr = $"{profile.LocalIpAddress} ({profile.InterfaceName})";
        }

        NetworkNode? gatewayNode = null;
        if (!string.IsNullOrWhiteSpace(profile.GatewayIp))
        {
            gatewayNode = db.NetworkNodes.FirstOrDefault(n => n.HostAddress == profile.GatewayIp && n.Port == null);
            if (gatewayNode == null)
            {
                gatewayNode = new NetworkNode
                {
                    Name = $"Router / Gateway ({profile.InterfaceName})",
                    HostAddress = profile.GatewayIp,
                    Type = NodeType.Gateway,
                    ZoneId = coreZone.Id,
                    BuildingLocation = "Tòa A - Phòng Core Mạng",
                    VlanId = 1
                };
                db.NetworkNodes.Add(gatewayNode);
                db.SaveChanges();
            }
        }

        if (!db.NetworkNodes.Any(n => n.HostAddress == "127.0.0.1" && n.Port == null))
        {
            db.NetworkNodes.Add(new NetworkNode
            {
                Name = "Máy chủ Giám sát (Localhost)",
                HostAddress = "127.0.0.1",
                Type = NodeType.Server,
                ZoneId = srvZone.Id,
                BuildingLocation = "Tòa A - Phòng Trực SOC",
                VlanId = 10,
                SnmpEnabled = true,
                SnmpPort = 1161,
                SnmpCommunity = "public"
            });
        }

        var localDns = profile.DnsServers.FirstOrDefault(d =>
            d != profile.GatewayIp && d != "8.8.8.8" && d != "1.1.1.1");
        if (!string.IsNullOrWhiteSpace(localDns)
            && !db.NetworkNodes.Any(n => n.HostAddress == localDns && n.Port == null))
        {
            db.NetworkNodes.Add(new NetworkNode
            {
                Name = "DNS Server Mạng đang dùng",
                HostAddress = localDns,
                Type = NodeType.Proxy,
                ZoneId = coreZone.Id,
                ParentNodeId = gatewayNode?.Id
            });
        }

        // Gắn các node Internet công cộng làm nút con của Router Gateway thật để phát hiện Root Cause khi mất mạng nội bộ.
        var googleDns = db.NetworkNodes.FirstOrDefault(n => n.HostAddress == "8.8.8.8" && n.Port == null);
        if (googleDns == null)
        {
            db.NetworkNodes.Add(new NetworkNode
            {
                Name = "Kết nối Internet (Google DNS)",
                HostAddress = "8.8.8.8",
                Type = NodeType.Proxy,
                ZoneId = extZone.Id,
                ParentNodeId = gatewayNode?.Id
            });
        }
        else if (googleDns.ParentNodeId == null && gatewayNode != null)
        {
            googleDns.ParentNodeId = gatewayNode.Id;
        }

        var cfDns = db.NetworkNodes.FirstOrDefault(n => n.HostAddress == "1.1.1.1" && n.Port == null);
        if (cfDns == null)
        {
            db.NetworkNodes.Add(new NetworkNode
            {
                Name = "Kết nối Internet (Cloudflare DNS)",
                HostAddress = "1.1.1.1",
                Type = NodeType.Proxy,
                ZoneId = extZone.Id,
                ParentNodeId = gatewayNode?.Id
            });
        }
        else if (cfDns.ParentNodeId == null && gatewayNode != null)
        {
            cfDns.ParentNodeId = gatewayNode.Id;
        }

        db.SaveChanges();
    }
}
