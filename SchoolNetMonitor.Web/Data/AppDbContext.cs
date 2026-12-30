using Microsoft.EntityFrameworkCore;
using SchoolNetMonitor.Web.Models;

namespace SchoolNetMonitor.Web.Data;

public class AppDbContext : DbContext
{
    public AppDbContext(DbContextOptions<AppDbContext> options) : base(options)
    {
    }

    public DbSet<NetworkZone> NetworkZones => Set<NetworkZone>();
    public DbSet<NetworkNode> NetworkNodes => Set<NetworkNode>();
    public DbSet<MetricRecord> MetricRecords => Set<MetricRecord>();
    public DbSet<IncidentAlert> IncidentAlerts => Set<IncidentAlert>();
    public DbSet<AnomalyEvaluationLog> AnomalyEvaluationLogs => Set<AnomalyEvaluationLog>();
    public DbSet<DailySlaSummary> DailySlaSummaries => Set<DailySlaSummary>();
    public DbSet<IspQualityRecord> IspQualityRecords => Set<IspQualityRecord>();
    public DbSet<SyslogEvent> SyslogEvents => Set<SyslogEvent>();
    public DbSet<DomainAuditRecord> DomainAuditRecords => Set<DomainAuditRecord>();

    protected override void OnModelCreating(ModelBuilder modelBuilder)
    {
        base.OnModelCreating(modelBuilder);

        modelBuilder.Entity<NetworkZone>(entity =>
        {
            entity.HasIndex(z => z.Code).IsUnique();
        });

        modelBuilder.Entity<NetworkNode>(entity =>
        {
            entity.HasOne(n => n.Zone)
                .WithMany(z => z.Nodes)
                .HasForeignKey(n => n.ZoneId)
                .OnDelete(DeleteBehavior.Cascade);

            entity.HasOne(n => n.ParentNode)
                .WithMany(p => p.ChildNodes)
                .HasForeignKey(n => n.ParentNodeId)
                .OnDelete(DeleteBehavior.Restrict);
        });

        modelBuilder.Entity<MetricRecord>(entity =>
        {
            entity.HasOne(m => m.Node)
                .WithMany(n => n.Metrics)
                .HasForeignKey(m => m.NodeId)
                .OnDelete(DeleteBehavior.Cascade);

            entity.HasIndex(m => new { m.NodeId, m.CheckedAt });
        });

        modelBuilder.Entity<IncidentAlert>(entity =>
        {
            entity.HasOne(a => a.Node)
                .WithMany(n => n.Alerts)
                .HasForeignKey(a => a.NodeId)
                .OnDelete(DeleteBehavior.Cascade);

            entity.HasIndex(a => new { a.IsResolved, a.CreatedAt });
        });

        modelBuilder.Entity<AnomalyEvaluationLog>(entity =>
        {
            entity.HasIndex(e => e.CheckedAt);
        });

        modelBuilder.Entity<DailySlaSummary>(entity =>
        {
            entity.HasIndex(s => new { s.DateVn, s.NodeId }).IsUnique();
        });

        modelBuilder.Entity<IspQualityRecord>(entity =>
        {
            entity.HasIndex(r => r.MeasuredAtUtc);
        });

        modelBuilder.Entity<SyslogEvent>(entity =>
        {
            entity.HasIndex(e => e.ReceivedAtUtc);
            entity.HasIndex(e => e.SeverityCode);
            entity.HasIndex(e => e.SourceIp);
        });

        modelBuilder.Entity<DomainAuditRecord>(entity =>
        {
            entity.HasIndex(r => r.AuditedAtUtc);
            entity.HasIndex(r => r.Domain);
        });
    }
}
