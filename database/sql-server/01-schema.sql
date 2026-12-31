/* ============================================================================
   Cybersecurity SIEM & Incident Management Database — Professional Grade
   Microsoft SQL Server (T-SQL)  |  Run in the target database (see 00-*.sql)

   BASIC database principles implemented
     - 1NF/2NF/3NF (BCNF where achievable): every fact stored once,
       many-to-many resolved with junction tables, no repeating groups.
     - Entity integrity: narrow ever-increasing IDENTITY clustered keys
       (random GUIDs are NEVER clustered keys — page splits/fragmentation;
       GUIDs appear only as non-clustered public identifiers).
     - Referential integrity: named FKs with intentional ON DELETE actions.
     - Domain integrity: narrowest correct types, NOT NULL, CHECK, UNIQUE,
       filtered unique indexes for "unique among live rows" rules.
     - ACID: multi-step operations in stored procedures with
       SET XACT_ABORT ON + TRY/CATCH + explicit transactions.

   ADVANCED SQL Server principles/features implemented
     - Schemas (siem / rls), sequences, rowversion optimistic concurrency.
     - System-versioned TEMPORAL table for Assets (automatic row history,
       FOR SYSTEM_TIME point-in-time queries).
     - Partitioned SecurityEvents + AuditLog (monthly RANGE RIGHT),
       partition-aligned clustered indexes, PAGE compression.
     - Filtered indexes (open queue only), covering INCLUDE indexes,
       nonclustered COLUMNSTORE for analytics on the event store,
       persisted computed columns (RiskBand, JSON_VALUE extraction).
     - JSON with ISJSON check + indexed computed extraction.
     - Triggers enforcing incident/alert STATE MACHINES, SLA deadlines,
       append-only timeline/audit/evidence, hash-chained audit (SHA2_256).
     - ROW-LEVEL SECURITY (security policy + inline predicate TVF,
       SESSION_CONTEXT), least-privilege database roles, DENY on audit,
       dynamic data masking on the IdP subject column.
     - Transactional outbox, idempotent ingestion, SCD-2 IP history,
       rule versioning, retention policies, migration bookkeeping.
     - Stored procedures as the transactional API surface.

   DOMAIN basis: NIST SP 800-61 Rev.3 incident lifecycle, NIST SP 800-92 log
   management, OWASP Logging Cheat Sheet (when/where/who/what; never log
   secrets), MITRE ATT&CK mapping. See ../RESEARCH-AND-DESIGN.md.
   All timestamps are UTC (datetime2, SYSUTCDATETIME). Display in local time
   in the application layer only.
   ============================================================================ */
SET NOCOUNT ON;
SET QUOTED_IDENTIFIER ON;
SET ANSI_NULLS ON;
SET XACT_ABORT ON;
GO

-- Safety guard: these scripts target SIEM_DB only. Running them in the
-- wrong database (e.g. master or a lab DB) must fail loudly, not half-install.
IF DB_NAME() <> N'SIEM_DB'
    THROW 50030, 'Wrong database: run 00-create-database.sql first, then run this script in SIEM_DB.', 1;
GO

IF SCHEMA_ID(N'siem') IS NULL EXEC (N'CREATE SCHEMA siem');
IF SCHEMA_ID(N'rls')  IS NULL EXEC (N'CREATE SCHEMA rls');
GO

/* Migration bookkeeping: schema changes are versioned, never ad-hoc. */
CREATE TABLE siem.SchemaMigrations
(
    Version     int          NOT NULL CONSTRAINT PK_SchemaMigrations PRIMARY KEY,
    Name        nvarchar(200) NOT NULL,
    AppliedAtUtc datetime2(3) NOT NULL CONSTRAINT DF_SchemaMigrations_Applied DEFAULT SYSUTCDATETIME(),
    ChecksumSha256 char(64)  NULL CONSTRAINT CK_SchemaMigrations_Checksum
        CHECK (ChecksumSha256 IS NULL OR (LEN(ChecksumSha256) = 64 AND ChecksumSha256 NOT LIKE '%[^0-9a-f]%'))
);
INSERT siem.SchemaMigrations (Version, Name) VALUES (1, N'professional_siem_schema_sqlserver');
GO

/* ============================================================================
   REFERENCE / LOOKUP DATA
   Configurable domains are tables; closed lifecycles are CHECK-constrained
   codes (documented trade-off in SCHEMA-ANALYSIS.md).
   ============================================================================ */
CREATE TABLE siem.SeverityLevels
(
    SeverityId  tinyint      NOT NULL CONSTRAINT PK_SeverityLevels PRIMARY KEY,
    Code        varchar(10)  NOT NULL CONSTRAINT UQ_SeverityLevels_Code UNIQUE,
    DisplayName nvarchar(30) NOT NULL,
    RankOrder   tinyint      NOT NULL CONSTRAINT UQ_SeverityLevels_Rank UNIQUE
);
INSERT siem.SeverityLevels (SeverityId, Code, DisplayName, RankOrder) VALUES
    (1,'info','Info',1),(2,'low','Low',2),(3,'medium','Medium',3),
    (4,'high','High',4),(5,'critical','Critical',5);
GO

CREATE TABLE siem.SlaPolicies
(
    PriorityCode       varchar(2) NOT NULL CONSTRAINT PK_SlaPolicies PRIMARY KEY
                       CONSTRAINT CK_SlaPolicies_Priority CHECK (PriorityCode IN ('p1','p2','p3','p4')),
    ResponseMinutes    int NOT NULL CONSTRAINT CK_SlaPolicies_Response CHECK (ResponseMinutes > 0),
    ContainmentMinutes int NOT NULL CONSTRAINT CK_SlaPolicies_Contain  CHECK (ContainmentMinutes > 0),
    ResolutionMinutes  int NOT NULL CONSTRAINT CK_SlaPolicies_Resolve  CHECK (ResolutionMinutes > 0),
    CONSTRAINT CK_SlaPolicies_Order CHECK (ResponseMinutes <= ContainmentMinutes
                                           AND ContainmentMinutes <= ResolutionMinutes)
);
GO

CREATE TABLE siem.RetentionPolicies
(
    DataClass   varchar(50)  NOT NULL CONSTRAINT PK_RetentionPolicies PRIMARY KEY,
    HotDays     int NOT NULL CONSTRAINT CK_Retention_Hot CHECK (HotDays > 0),
    ArchiveDays int NOT NULL,
    LegalBasis  nvarchar(300) NULL,
    UpdatedAtUtc datetime2(3) NOT NULL CONSTRAINT DF_Retention_Updated DEFAULT SYSUTCDATETIME(),
    CONSTRAINT CK_Retention_Archive CHECK (ArchiveDays >= HotDays)
);
GO

/* ============================================================================
   IDENTITY & ACCESS — RBAC many-to-many.
   Authentication belongs to an IdP (SSO/MFA). NO passwords are stored here.
   ============================================================================ */
CREATE TABLE siem.Departments
(
    DepartmentId bigint IDENTITY(1,1) NOT NULL CONSTRAINT PK_Departments PRIMARY KEY CLUSTERED,
    PublicId     uniqueidentifier NOT NULL CONSTRAINT DF_Departments_PublicId DEFAULT NEWSEQUENTIALID()
                 CONSTRAINT UQ_Departments_PublicId UNIQUE,
    Name         nvarchar(150) NOT NULL,
    Location     nvarchar(150) NULL,
    CreatedAtUtc datetime2(3) NOT NULL CONSTRAINT DF_Departments_Created DEFAULT SYSUTCDATETIME(),
    UpdatedAtUtc datetime2(3) NOT NULL CONSTRAINT DF_Departments_Updated DEFAULT SYSUTCDATETIME(),
    RowVer       rowversion NOT NULL
);
CREATE UNIQUE INDEX UQ_Departments_Name ON siem.Departments (Name);
GO

CREATE TABLE siem.Permissions
(
    PermissionId bigint IDENTITY(1,1) NOT NULL CONSTRAINT PK_Permissions PRIMARY KEY CLUSTERED,
    Code         varchar(60) NOT NULL CONSTRAINT UQ_Permissions_Code UNIQUE
                 CONSTRAINT CK_Permissions_Code CHECK (Code LIKE '[a-z]%:[a-z_]%'),
    Description  nvarchar(300) NOT NULL
);
GO

CREATE TABLE siem.Roles
(
    RoleId      bigint IDENTITY(1,1) NOT NULL CONSTRAINT PK_Roles PRIMARY KEY CLUSTERED,
    Name        nvarchar(80) NOT NULL,
    Description nvarchar(300) NOT NULL,
    IsSystem    bit NOT NULL CONSTRAINT DF_Roles_IsSystem DEFAULT 0,
    CreatedAtUtc datetime2(3) NOT NULL CONSTRAINT DF_Roles_Created DEFAULT SYSUTCDATETIME(),
    UpdatedAtUtc datetime2(3) NOT NULL CONSTRAINT DF_Roles_Updated DEFAULT SYSUTCDATETIME(),
    RowVer      rowversion NOT NULL
);
CREATE UNIQUE INDEX UQ_Roles_Name ON siem.Roles (Name);
GO

CREATE TABLE siem.RolePermissions
(
    RoleId       bigint NOT NULL CONSTRAINT FK_RolePermissions_Roles
                 REFERENCES siem.Roles (RoleId) ON DELETE CASCADE,
    PermissionId bigint NOT NULL CONSTRAINT FK_RolePermissions_Permissions
                 REFERENCES siem.Permissions (PermissionId) ON DELETE CASCADE,
    GrantedAtUtc datetime2(3) NOT NULL CONSTRAINT DF_RolePermissions_Granted DEFAULT SYSUTCDATETIME(),
    CONSTRAINT PK_RolePermissions PRIMARY KEY CLUSTERED (RoleId, PermissionId)
);
CREATE INDEX IX_RolePermissions_PermissionId ON siem.RolePermissions (PermissionId);
GO

CREATE TABLE siem.Users
(
    UserId      bigint IDENTITY(1,1) NOT NULL CONSTRAINT PK_Users PRIMARY KEY CLUSTERED,
    PublicId    uniqueidentifier NOT NULL CONSTRAINT DF_Users_PublicId DEFAULT NEWSEQUENTIALID()
                CONSTRAINT UQ_Users_PublicId UNIQUE,
    FullName    nvarchar(150) NOT NULL CONSTRAINT CK_Users_FullName CHECK (LEN(LTRIM(RTRIM(FullName))) >= 2),
    Email       nvarchar(254) NOT NULL
                CONSTRAINT CK_Users_Email CHECK (Email LIKE '%_@_%._%' AND Email NOT LIKE '% %'),
    -- SSO subject claim. Masked: support staff do not need the raw value.
    ExternalIdpSubject nvarchar(200) MASKED WITH (FUNCTION = 'partial(1,"XXXX",0)'),
    PrimaryDepartmentId bigint NULL CONSTRAINT FK_Users_Departments
                REFERENCES siem.Departments (DepartmentId) ON DELETE SET NULL,
    IsActive    bit NOT NULL CONSTRAINT DF_Users_IsActive DEFAULT 1,
    LastLoginAtUtc datetime2(3) NULL,
    CreatedAtUtc datetime2(3) NOT NULL CONSTRAINT DF_Users_Created DEFAULT SYSUTCDATETIME(),
    UpdatedAtUtc datetime2(3) NOT NULL CONSTRAINT DF_Users_Updated DEFAULT SYSUTCDATETIME(),
    DeletedAtUtc datetime2(3) NULL,   -- soft delete: history must survive
    RowVer      rowversion NOT NULL,
    CONSTRAINT CK_Users_DeletedInactive CHECK (DeletedAtUtc IS NULL OR IsActive = 0)
);
CREATE UNIQUE INDEX UQ_Users_Email ON siem.Users (Email);
CREATE UNIQUE INDEX UQ_Users_ExternalIdpSubject ON siem.Users (ExternalIdpSubject)
    WHERE ExternalIdpSubject IS NOT NULL;
CREATE INDEX IX_Users_PrimaryDepartmentId ON siem.Users (PrimaryDepartmentId)
    WHERE DeletedAtUtc IS NULL;
GO

CREATE TABLE siem.UserRoles
(
    UserId    bigint NOT NULL CONSTRAINT FK_UserRoles_Users
              REFERENCES siem.Users (UserId) ON DELETE CASCADE,
    RoleId    bigint NOT NULL CONSTRAINT FK_UserRoles_Roles
              REFERENCES siem.Roles (RoleId) ON DELETE NO ACTION,
    GrantedByUserId bigint NULL CONSTRAINT FK_UserRoles_GrantedBy
              REFERENCES siem.Users (UserId) ON DELETE NO ACTION,  -- SET NULL would create multiple cascade paths
    GrantedAtUtc datetime2(3) NOT NULL CONSTRAINT DF_UserRoles_Granted DEFAULT SYSUTCDATETIME(),
    ExpiresAtUtc datetime2(3) NULL,
    CONSTRAINT PK_UserRoles PRIMARY KEY CLUSTERED (UserId, RoleId),
    CONSTRAINT CK_UserRoles_Expiry CHECK (ExpiresAtUtc IS NULL OR ExpiresAtUtc > GrantedAtUtc)
);
CREATE INDEX IX_UserRoles_RoleId ON siem.UserRoles (RoleId);
GO

/* Departments a user may see under row-level security (beyond assignment). */
CREATE TABLE siem.UserDepartmentAccess
(
    UserId       bigint NOT NULL CONSTRAINT FK_UDA_Users
                 REFERENCES siem.Users (UserId) ON DELETE CASCADE,
    DepartmentId bigint NOT NULL CONSTRAINT FK_UDA_Departments
                 REFERENCES siem.Departments (DepartmentId) ON DELETE CASCADE,
    CONSTRAINT PK_UserDepartmentAccess PRIMARY KEY CLUSTERED (UserId, DepartmentId)
);
CREATE INDEX IX_UDA_DepartmentId ON siem.UserDepartmentAccess (DepartmentId);
GO

/* ============================================================================
   ASSETS — system-versioned TEMPORAL table.
   Every update/delete automatically preserves the previous row version in
   siem.AssetsHistory; query the past with FOR SYSTEM_TIME AS OF.
   ============================================================================ */
CREATE TABLE siem.Assets
(
    AssetId      bigint IDENTITY(1,1) NOT NULL CONSTRAINT PK_Assets PRIMARY KEY CLUSTERED,
    PublicId     uniqueidentifier NOT NULL CONSTRAINT DF_Assets_PublicId DEFAULT NEWSEQUENTIALID()
                 CONSTRAINT UQ_Assets_PublicId UNIQUE,
    Hostname     nvarchar(255) NOT NULL,
    AssetType    varchar(20) NOT NULL CONSTRAINT CK_Assets_Type CHECK (AssetType IN
                 ('server','workstation','network_device','cloud_resource','application','database','iot_device')),
    OperatingSystem nvarchar(120) NULL,
    DepartmentId bigint NULL CONSTRAINT FK_Assets_Departments
                 REFERENCES siem.Departments (DepartmentId) ON DELETE SET NULL,
    OwnerUserId  bigint NULL CONSTRAINT FK_Assets_Owner
                 REFERENCES siem.Users (UserId) ON DELETE SET NULL,
    SeverityId   tinyint NOT NULL CONSTRAINT DF_Assets_Severity DEFAULT 3
                 CONSTRAINT FK_Assets_Severity REFERENCES siem.SeverityLevels (SeverityId),
    IsInternetFacing bit NOT NULL CONSTRAINT DF_Assets_Internet DEFAULT 0,
    Status       varchar(20) NOT NULL CONSTRAINT DF_Assets_Status DEFAULT 'active'
                 CONSTRAINT CK_Assets_Status CHECK (Status IN ('active','maintenance','quarantined','decommissioned')),
    DataClassification varchar(20) NOT NULL CONSTRAINT DF_Assets_Class DEFAULT 'internal'
                 CONSTRAINT CK_Assets_Class CHECK (DataClassification IN ('public','internal','confidential','restricted')),
    AttributesJson nvarchar(max) NULL CONSTRAINT CK_Assets_AttributesJson
                 CHECK (AttributesJson IS NULL OR ISJSON(AttributesJson) = 1),
    CreatedAtUtc datetime2(3) NOT NULL CONSTRAINT DF_Assets_Created DEFAULT SYSUTCDATETIME(),
    UpdatedAtUtc datetime2(3) NOT NULL CONSTRAINT DF_Assets_Updated DEFAULT SYSUTCDATETIME(),
    DeletedAtUtc datetime2(3) NULL,
    RowVer       rowversion NOT NULL,
    ValidFromUtc datetime2(3) GENERATED ALWAYS AS ROW START NOT NULL,
    ValidToUtc   datetime2(3) GENERATED ALWAYS AS ROW END   NOT NULL,
    PERIOD FOR SYSTEM_TIME (ValidFromUtc, ValidToUtc)
)
WITH (SYSTEM_VERSIONING = ON (HISTORY_TABLE = siem.AssetsHistory,
                              HISTORY_RETENTION_PERIOD = 2 YEARS));
GO
/* Hostname unique among LIVE assets only; default CI collation makes this
   case-insensitive. A decommissioned name may be reused. */
CREATE UNIQUE INDEX UQ_Assets_Hostname_Live ON siem.Assets (Hostname) WHERE DeletedAtUtc IS NULL;
CREATE INDEX IX_Assets_DepartmentId ON siem.Assets (DepartmentId)
    INCLUDE (Hostname, Status, SeverityId) WHERE DeletedAtUtc IS NULL;
CREATE INDEX IX_Assets_OwnerUserId ON siem.Assets (OwnerUserId) WHERE DeletedAtUtc IS NULL;
CREATE INDEX IX_Assets_Criticality ON siem.Assets (SeverityId, IsInternetFacing)
    INCLUDE (Hostname, Status) WHERE DeletedAtUtc IS NULL;
GO

/* SCD Type-2 IP history. Overlap rules are trigger-enforced
   (trg_AssetIpHistory_NoOverlap): SQL Server has no exclusion constraints,
   so the invariant is implemented with an applock-serialised check. */
CREATE TABLE siem.AssetIpHistory
(
    AssetIpId   bigint IDENTITY(1,1) NOT NULL CONSTRAINT PK_AssetIpHistory PRIMARY KEY CLUSTERED,
    AssetId     bigint NOT NULL CONSTRAINT FK_AssetIpHistory_Assets
                REFERENCES siem.Assets (AssetId) ON DELETE CASCADE,
    IpAddress   varchar(45) NOT NULL,  -- IPv4 or IPv6 text; validated in ingestion
    IsPrimary   bit NOT NULL CONSTRAINT DF_AssetIpHistory_Primary DEFAULT 1,
    ValidFromUtc datetime2(3) NOT NULL CONSTRAINT DF_AssetIpHistory_From DEFAULT SYSUTCDATETIME(),
    ValidToUtc   datetime2(3) NULL,
    Source      varchar(20) NOT NULL CONSTRAINT DF_AssetIpHistory_Source DEFAULT 'manual'
                CONSTRAINT CK_AssetIpHistory_Source CHECK (Source IN ('manual','dhcp','cloud_api','scanner')),
    CONSTRAINT CK_AssetIpHistory_Period CHECK (ValidToUtc IS NULL OR ValidToUtc > ValidFromUtc)
);
CREATE INDEX IX_AssetIpHistory_AssetId ON siem.AssetIpHistory (AssetId, ValidFromUtc DESC)
    INCLUDE (IpAddress, IsPrimary, ValidToUtc);
CREATE INDEX IX_AssetIpHistory_IpAddress ON siem.AssetIpHistory (IpAddress, ValidFromUtc DESC);
GO

CREATE TABLE siem.AssetGroups
(
    AssetGroupId bigint IDENTITY(1,1) NOT NULL CONSTRAINT PK_AssetGroups PRIMARY KEY CLUSTERED,
    Name         nvarchar(150) NOT NULL CONSTRAINT UQ_AssetGroups_Name UNIQUE,
    Description  nvarchar(400) NULL
);
CREATE TABLE siem.AssetGroupMembers
(
    AssetGroupId bigint NOT NULL CONSTRAINT FK_AGM_Groups
                 REFERENCES siem.AssetGroups (AssetGroupId) ON DELETE CASCADE,
    AssetId      bigint NOT NULL CONSTRAINT FK_AGM_Assets
                 REFERENCES siem.Assets (AssetId) ON DELETE CASCADE,
    CONSTRAINT PK_AssetGroupMembers PRIMARY KEY CLUSTERED (AssetGroupId, AssetId)
);
CREATE INDEX IX_AGM_AssetId ON siem.AssetGroupMembers (AssetId);
GO

CREATE TABLE siem.Vulnerabilities
(
    VulnerabilityId bigint IDENTITY(1,1) NOT NULL CONSTRAINT PK_Vulnerabilities PRIMARY KEY CLUSTERED,
    CveId        varchar(30) NOT NULL CONSTRAINT UQ_Vulnerabilities_Cve UNIQUE
                 CONSTRAINT CK_Vulnerabilities_Cve CHECK (CveId LIKE 'CVE-[0-9][0-9][0-9][0-9]-[0-9][0-9][0-9][0-9]%'),
    Title        nvarchar(300) NOT NULL,
    CvssScore    decimal(3,1) NULL CONSTRAINT CK_Vulnerabilities_Cvss CHECK (CvssScore BETWEEN 0 AND 10),
    SeverityId   tinyint NOT NULL CONSTRAINT FK_Vulnerabilities_Severity
                 REFERENCES siem.SeverityLevels (SeverityId),
    PublishedDate date NULL,
    Description  nvarchar(max) NULL
);
CREATE TABLE siem.AssetVulnerabilities
(
    AssetId         bigint NOT NULL CONSTRAINT FK_AV_Assets
                    REFERENCES siem.Assets (AssetId) ON DELETE CASCADE,
    VulnerabilityId bigint NOT NULL CONSTRAINT FK_AV_Vulnerabilities
                    REFERENCES siem.Vulnerabilities (VulnerabilityId) ON DELETE CASCADE,
    DetectedAtUtc   datetime2(3) NOT NULL CONSTRAINT DF_AV_Detected DEFAULT SYSUTCDATETIME(),
    Status          varchar(20) NOT NULL CONSTRAINT DF_AV_Status DEFAULT 'open'
                    CONSTRAINT CK_AV_Status CHECK (Status IN ('open','patched','accepted_risk','false_positive')),
    PatchedAtUtc    datetime2(3) NULL,
    CONSTRAINT PK_AssetVulnerabilities PRIMARY KEY CLUSTERED (AssetId, VulnerabilityId),
    CONSTRAINT CK_AV_Patched CHECK (PatchedAtUtc IS NULL OR PatchedAtUtc >= DetectedAtUtc),
    CONSTRAINT CK_AV_PatchedStatus CHECK (Status <> 'patched' OR PatchedAtUtc IS NOT NULL)
);
CREATE INDEX IX_AV_VulnerabilityId ON siem.AssetVulnerabilities (VulnerabilityId);
CREATE INDEX IX_AV_Open ON siem.AssetVulnerabilities (AssetId) WHERE Status = 'open';
GO

/* ============================================================================
   LOG SOURCES & INGESTION (NIST SP 800-92 lifecycle + health + lineage)
   ============================================================================ */
CREATE TABLE siem.LogSources
(
    LogSourceId  bigint IDENTITY(1,1) NOT NULL CONSTRAINT PK_LogSources PRIMARY KEY CLUSTERED,
    PublicId     uniqueidentifier NOT NULL CONSTRAINT DF_LogSources_PublicId DEFAULT NEWSEQUENTIALID()
                 CONSTRAINT UQ_LogSources_PublicId UNIQUE,
    AssetId      bigint NULL CONSTRAINT FK_LogSources_Assets
                 REFERENCES siem.Assets (AssetId) ON DELETE SET NULL,
    SourceType   varchar(25) NOT NULL CONSTRAINT CK_LogSources_Type CHECK (SourceType IN
                 ('firewall','windows','linux','ids_ips','edr','cloud','application','proxy',
                  'email_gateway','identity_provider','dns','dhcp')),
    VendorProduct nvarchar(150) NULL,
    CollectionMethod varchar(15) NOT NULL CONSTRAINT CK_LogSources_Method
                 CHECK (CollectionMethod IN ('syslog','agent','api','file','snmp','webhook')),
    Status       varchar(15) NOT NULL CONSTRAINT DF_LogSources_Status DEFAULT 'healthy'
                 CONSTRAINT CK_LogSources_Status CHECK (Status IN ('healthy','delayed','down','disabled')),
    LastEventAtUtc datetime2(3) NULL,
    EventsPerSecond decimal(12,2) NOT NULL CONSTRAINT DF_LogSources_Eps DEFAULT 0
                 CONSTRAINT CK_LogSources_Eps CHECK (EventsPerSecond >= 0),
    RetentionDays int NOT NULL CONSTRAINT DF_LogSources_Retention DEFAULT 365
                 CONSTRAINT CK_LogSources_Retention CHECK (RetentionDays > 0),
    CreatedAtUtc datetime2(3) NOT NULL CONSTRAINT DF_LogSources_Created DEFAULT SYSUTCDATETIME(),
    UpdatedAtUtc datetime2(3) NOT NULL CONSTRAINT DF_LogSources_Updated DEFAULT SYSUTCDATETIME(),
    RowVer       rowversion NOT NULL
);
CREATE INDEX IX_LogSources_AssetId ON siem.LogSources (AssetId);
CREATE INDEX IX_LogSources_Unhealthy ON siem.LogSources (Status, LastEventAtUtc)
    WHERE Status <> 'healthy';
GO

CREATE TABLE siem.IngestionBatches
(
    BatchId       bigint IDENTITY(1,1) NOT NULL CONSTRAINT PK_IngestionBatches PRIMARY KEY CLUSTERED,
    LogSourceId   bigint NOT NULL CONSTRAINT FK_Batches_LogSources
                  REFERENCES siem.LogSources (LogSourceId) ON DELETE NO ACTION,
    IdempotencyKey nvarchar(200) NOT NULL,
    ReceivedAtUtc datetime2(3) NOT NULL CONSTRAINT DF_Batches_Received DEFAULT SYSUTCDATETIME(),
    EventCount    int NOT NULL CONSTRAINT DF_Batches_Events DEFAULT 0
                  CONSTRAINT CK_Batches_Events CHECK (EventCount >= 0),
    RejectedCount int NOT NULL CONSTRAINT DF_Batches_Rejected DEFAULT 0
                  CONSTRAINT CK_Batches_Rejected CHECK (RejectedCount >= 0),
    Status        varchar(15) NOT NULL CONSTRAINT DF_Batches_Status DEFAULT 'received'
                  CONSTRAINT CK_Batches_Status CHECK (Status IN ('received','processing','completed','failed')),
    CONSTRAINT UQ_IngestionBatches_Idempotency UNIQUE (LogSourceId, IdempotencyKey)
);
GO

/* ============================================================================
   SECURITY EVENTS — the high-volume table.
   Monthly RANGE RIGHT partitioning: retention/archival becomes partition
   SWITCH OUT + drop, never a giant DELETE. Clustered PK is partition-aligned
   (EventTime in the key). PAGE compression on the clustered index.
   Typed core columns for correlation + JSON for source-specific fields.
   OWASP when/where/who/what. Secrets must NEVER be ingested.
   ============================================================================ */
CREATE PARTITION FUNCTION pf_SiemMonthly (datetime2(3))
AS RANGE RIGHT FOR VALUES
    ('2026-11-01','2026-12-01','2027-01-01','2027-02-01','2027-03-01','2027-04-01');
CREATE PARTITION SCHEME ps_SiemMonthly AS PARTITION pf_SiemMonthly ALL TO ([PRIMARY]);
GO

CREATE TABLE siem.SecurityEvents
(
    EventId        bigint IDENTITY(1,1) NOT NULL,
    LogSourceId    bigint NOT NULL CONSTRAINT FK_Events_LogSources
                   REFERENCES siem.LogSources (LogSourceId) ON DELETE NO ACTION,
    BatchId        bigint NULL CONSTRAINT FK_Events_Batches
                   REFERENCES siem.IngestionBatches (BatchId) ON DELETE SET NULL,
    AssetId        bigint NULL CONSTRAINT FK_Events_Assets
                   REFERENCES siem.Assets (AssetId) ON DELETE SET NULL,
    ExternalEventId nvarchar(200) NULL,        -- source-side id, for dedupe
    EventTimeUtc   datetime2(3) NOT NULL,      -- when it happened
    ReceivedAtUtc  datetime2(3) NOT NULL CONSTRAINT DF_Events_Received DEFAULT SYSUTCDATETIME(),
    EventType      varchar(80) NOT NULL,
    Outcome        varchar(10) NULL CONSTRAINT CK_Events_Outcome
                   CHECK (Outcome IN ('success','failure','unknown')),
    SeverityId     tinyint NOT NULL CONSTRAINT FK_Events_Severity
                   REFERENCES siem.SeverityLevels (SeverityId),
    SourceIp       varchar(45) NULL,
    DestinationIp  varchar(45) NULL,
    SourcePort     int NULL CONSTRAINT CK_Events_SourcePort CHECK (SourcePort BETWEEN 0 AND 65535),
    DestinationPort int NULL CONSTRAINT CK_Events_DestPort CHECK (DestinationPort BETWEEN 0 AND 65535),
    Username       nvarchar(150) NULL,
    ProcessName    nvarchar(260) NULL,
    FileHashSha256 char(64) NULL CONSTRAINT CK_Events_FileHash
                   CHECK (FileHashSha256 IS NULL OR (LEN(FileHashSha256) = 64 AND FileHashSha256 NOT LIKE '%[^0-9a-f]%')),
    Message        nvarchar(4000) NOT NULL,
    NormalizedJson nvarchar(max) NULL CONSTRAINT CK_Events_NormalizedJson
                   CHECK (NormalizedJson IS NULL OR ISJSON(NormalizedJson) = 1),
    -- Indexed computed extraction: JSON stays queryable without a scan.
    NormalizedAction AS (CAST(JSON_VALUE(NormalizedJson, '$.action') AS nvarchar(100))) PERSISTED,
    RawLog         nvarchar(max) NULL,
    CONSTRAINT PK_SecurityEvents PRIMARY KEY CLUSTERED (EventTimeUtc, EventId)
        WITH (DATA_COMPRESSION = PAGE) ON ps_SiemMonthly (EventTimeUtc),
    CONSTRAINT CK_Events_ClockSkew CHECK (ReceivedAtUtc >= DATEADD(day, -7, EventTimeUtc))
) ON ps_SiemMonthly (EventTimeUtc);
GO
/* Idempotent ingestion key (partition-aligned unique index). */
CREATE UNIQUE INDEX UQ_Events_Idempotency
    ON siem.SecurityEvents (LogSourceId, ExternalEventId, EventTimeUtc)
    WHERE ExternalEventId IS NOT NULL
    ON ps_SiemMonthly (EventTimeUtc);
CREATE INDEX IX_Events_SourceIp ON siem.SecurityEvents (SourceIp, EventTimeUtc DESC)
    INCLUDE (EventType, SeverityId, Username) ON ps_SiemMonthly (EventTimeUtc);
CREATE INDEX IX_Events_DestinationIp ON siem.SecurityEvents (DestinationIp, EventTimeUtc DESC)
    ON ps_SiemMonthly (EventTimeUtc);
CREATE INDEX IX_Events_AssetId ON siem.SecurityEvents (AssetId, EventTimeUtc DESC)
    INCLUDE (EventType, SeverityId) ON ps_SiemMonthly (EventTimeUtc);
CREATE INDEX IX_Events_Username ON siem.SecurityEvents (Username, EventTimeUtc DESC)
    WHERE Username IS NOT NULL ON ps_SiemMonthly (EventTimeUtc);
CREATE INDEX IX_Events_Severe ON siem.SecurityEvents (SeverityId, EventTimeUtc DESC)
    INCLUDE (EventType, SourceIp) WHERE SeverityId >= 4 ON ps_SiemMonthly (EventTimeUtc);
CREATE INDEX IX_Events_EventType ON siem.SecurityEvents (EventType, EventTimeUtc DESC)
    ON ps_SiemMonthly (EventTimeUtc);
CREATE INDEX IX_Events_FileHash ON siem.SecurityEvents (FileHashSha256)
    WHERE FileHashSha256 IS NOT NULL ON ps_SiemMonthly (EventTimeUtc);
-- (No filter here: SQL Server forbids filtered indexes on computed columns.)
CREATE INDEX IX_Events_NormalizedAction ON siem.SecurityEvents (NormalizedAction, EventTimeUtc DESC)
    ON ps_SiemMonthly (EventTimeUtc);
/* Analytics over the event store without hurting ingestion:
   nonclustered columnstore (batch-mode aggregation, heavy compression). */
CREATE NONCLUSTERED COLUMNSTORE INDEX NCCI_SecurityEvents_Analytics
    ON siem.SecurityEvents (EventTimeUtc, EventType, SeverityId, SourceIp,
                            DestinationIp, AssetId, Username, Outcome)
    ON ps_SiemMonthly (EventTimeUtc);
GO

/* ============================================================================
   DETECTION ENGINEERING — versioned rules + MITRE ATT&CK mapping
   ============================================================================ */
CREATE TABLE siem.MitreTechniques
(
    TechniqueId varchar(10) NOT NULL CONSTRAINT PK_MitreTechniques PRIMARY KEY
                CONSTRAINT CK_Mitre_Id CHECK (TechniqueId LIKE 'T[0-9][0-9][0-9][0-9]' OR TechniqueId LIKE 'T[0-9][0-9][0-9][0-9].[0-9][0-9][0-9]'),
    Name        nvarchar(200) NOT NULL,
    Tactic      nvarchar(100) NOT NULL
);
GO

CREATE TABLE siem.DetectionRules
(
    RuleId       bigint IDENTITY(1,1) NOT NULL CONSTRAINT PK_DetectionRules PRIMARY KEY CLUSTERED,
    PublicId     uniqueidentifier NOT NULL CONSTRAINT DF_Rules_PublicId DEFAULT NEWSEQUENTIALID()
                 CONSTRAINT UQ_Rules_PublicId UNIQUE,
    Name         nvarchar(200) NOT NULL,
    Description  nvarchar(1000) NOT NULL,
    SeverityId   tinyint NOT NULL CONSTRAINT FK_Rules_Severity
                 REFERENCES siem.SeverityLevels (SeverityId),
    IsEnabled    bit NOT NULL CONSTRAINT DF_Rules_Enabled DEFAULT 1,
    CurrentVersion int NOT NULL CONSTRAINT DF_Rules_CurrentVersion DEFAULT 1
                 CONSTRAINT CK_Rules_CurrentVersion CHECK (CurrentVersion > 0),
    CreatedByUserId bigint NULL CONSTRAINT FK_Rules_CreatedBy
                 REFERENCES siem.Users (UserId) ON DELETE SET NULL,
    CreatedAtUtc datetime2(3) NOT NULL CONSTRAINT DF_Rules_Created DEFAULT SYSUTCDATETIME(),
    UpdatedAtUtc datetime2(3) NOT NULL CONSTRAINT DF_Rules_Updated DEFAULT SYSUTCDATETIME(),
    DeletedAtUtc datetime2(3) NULL,
    RowVer       rowversion NOT NULL
);
CREATE UNIQUE INDEX UQ_Rules_Name_Live ON siem.DetectionRules (Name) WHERE DeletedAtUtc IS NULL;
CREATE INDEX IX_Rules_Enabled ON siem.DetectionRules (SeverityId)
    INCLUDE (Name) WHERE IsEnabled = 1 AND DeletedAtUtc IS NULL;
GO

/* Rule logic is versioned: yesterday's alert stays explainable after an edit. */
CREATE TABLE siem.DetectionRuleVersions
(
    RuleId       bigint NOT NULL CONSTRAINT FK_RuleVersions_Rules
                 REFERENCES siem.DetectionRules (RuleId) ON DELETE CASCADE,
    RuleVersion  int NOT NULL CONSTRAINT CK_RuleVersions_Version CHECK (RuleVersion > 0),
    QueryLogic   nvarchar(max) NOT NULL,
    ThresholdJson nvarchar(max) NULL CONSTRAINT CK_RuleVersions_Threshold
                 CHECK (ThresholdJson IS NULL OR ISJSON(ThresholdJson) = 1),
    ChangeReason nvarchar(500) NOT NULL,
    CreatedByUserId bigint NULL CONSTRAINT FK_RuleVersions_CreatedBy
                 REFERENCES siem.Users (UserId) ON DELETE SET NULL,
    CreatedAtUtc datetime2(3) NOT NULL CONSTRAINT DF_RuleVersions_Created DEFAULT SYSUTCDATETIME(),
    CONSTRAINT PK_DetectionRuleVersions PRIMARY KEY CLUSTERED (RuleId, RuleVersion)
);
GO

CREATE TABLE siem.RuleTechniques
(
    RuleId      bigint NOT NULL CONSTRAINT FK_RuleTechniques_Rules
                REFERENCES siem.DetectionRules (RuleId) ON DELETE CASCADE,
    TechniqueId varchar(10) NOT NULL CONSTRAINT FK_RuleTechniques_Techniques
                REFERENCES siem.MitreTechniques (TechniqueId) ON DELETE NO ACTION,
    CONSTRAINT PK_RuleTechniques PRIMARY KEY CLUSTERED (RuleId, TechniqueId)
);
CREATE INDEX IX_RuleTechniques_TechniqueId ON siem.RuleTechniques (TechniqueId);
GO

/* Known-good suppressions MUST expire — no silent permanent blind spots. */
CREATE TABLE siem.AlertSuppressions
(
    SuppressionId bigint IDENTITY(1,1) NOT NULL CONSTRAINT PK_AlertSuppressions PRIMARY KEY CLUSTERED,
    RuleId        bigint NULL CONSTRAINT FK_Suppressions_Rules
                  REFERENCES siem.DetectionRules (RuleId) ON DELETE CASCADE,
    AssetId       bigint NULL CONSTRAINT FK_Suppressions_Assets
                  REFERENCES siem.Assets (AssetId) ON DELETE CASCADE,
    Reason        nvarchar(500) NOT NULL,
    CreatedByUserId bigint NOT NULL CONSTRAINT FK_Suppressions_CreatedBy
                  REFERENCES siem.Users (UserId) ON DELETE NO ACTION,
    CreatedAtUtc  datetime2(3) NOT NULL CONSTRAINT DF_Suppressions_Created DEFAULT SYSUTCDATETIME(),
    ExpiresAtUtc  datetime2(3) NOT NULL,
    CONSTRAINT CK_Suppressions_Expiry CHECK (ExpiresAtUtc > CreatedAtUtc),
    CONSTRAINT CK_Suppressions_Scope CHECK (RuleId IS NOT NULL OR AssetId IS NOT NULL)
);
GO

/* ============================================================================
   ALERTS — rule matches awaiting / undergoing triage.
   One LIVE alert per fingerprint (filtered unique index): repeats increment
   OccurrenceCount instead of flooding the queue.
   ============================================================================ */
CREATE TABLE siem.Alerts
(
    AlertId      bigint IDENTITY(1,1) NOT NULL CONSTRAINT PK_Alerts PRIMARY KEY CLUSTERED,
    PublicId     uniqueidentifier NOT NULL CONSTRAINT DF_Alerts_PublicId DEFAULT NEWSEQUENTIALID()
                 CONSTRAINT UQ_Alerts_PublicId UNIQUE,
    RuleId       bigint NULL,
    RuleVersion  int NULL,
    AssetId      bigint NULL CONSTRAINT FK_Alerts_Assets
                 REFERENCES siem.Assets (AssetId) ON DELETE SET NULL,
    DepartmentId bigint NULL CONSTRAINT FK_Alerts_Departments
                 REFERENCES siem.Departments (DepartmentId) ON DELETE NO ACTION,
    Title        nvarchar(300) NOT NULL,
    SeverityId   tinyint NOT NULL CONSTRAINT FK_Alerts_Severity
                 REFERENCES siem.SeverityLevels (SeverityId),
    RiskScore    tinyint NOT NULL CONSTRAINT CK_Alerts_RiskScore CHECK (RiskScore BETWEEN 0 AND 100),
    RiskBand     AS (CASE WHEN RiskScore >= 90 THEN 'critical'
                                      WHEN RiskScore >= 70 THEN 'high'
                                      WHEN RiskScore >= 40 THEN 'medium'
                                      ELSE 'low' END) PERSISTED,
    Status       varchar(25) NOT NULL CONSTRAINT DF_Alerts_Status DEFAULT 'new'
                 CONSTRAINT CK_Alerts_Status CHECK (Status IN
                 ('new','triaged','escalated','closed_true_positive','closed_false_positive','closed_benign')),
    AssignedToUserId bigint NULL CONSTRAINT FK_Alerts_AssignedTo
                 REFERENCES siem.Users (UserId) ON DELETE SET NULL,
    Fingerprint  varchar(200) NOT NULL,
    OccurrenceCount int NOT NULL CONSTRAINT DF_Alerts_Occurrences DEFAULT 1
                 CONSTRAINT CK_Alerts_Occurrences CHECK (OccurrenceCount > 0),
    FirstSeenAtUtc datetime2(3) NOT NULL CONSTRAINT DF_Alerts_FirstSeen DEFAULT SYSUTCDATETIME(),
    LastSeenAtUtc  datetime2(3) NOT NULL CONSTRAINT DF_Alerts_LastSeen  DEFAULT SYSUTCDATETIME(),
    ClosedAtUtc  datetime2(3) NULL,
    ClosedByUserId bigint NULL CONSTRAINT FK_Alerts_ClosedBy
                 REFERENCES siem.Users (UserId) ON DELETE NO ACTION,
    ClosureReason nvarchar(1000) NULL,
    CreatedAtUtc datetime2(3) NOT NULL CONSTRAINT DF_Alerts_Created DEFAULT SYSUTCDATETIME(),
    UpdatedAtUtc datetime2(3) NOT NULL CONSTRAINT DF_Alerts_Updated DEFAULT SYSUTCDATETIME(),
    RowVer       rowversion NOT NULL,
    CONSTRAINT FK_Alerts_RuleVersion FOREIGN KEY (RuleId, RuleVersion)
        REFERENCES siem.DetectionRuleVersions (RuleId, RuleVersion) ON DELETE SET NULL,
    CONSTRAINT CK_Alerts_RulePair CHECK (
        (RuleId IS NULL AND RuleVersion IS NULL)
        OR (RuleId IS NOT NULL AND RuleVersion IS NOT NULL)),
    CONSTRAINT CK_Alerts_SeenOrder CHECK (LastSeenAtUtc >= FirstSeenAtUtc),
    CONSTRAINT CK_Alerts_ClosedConsistency CHECK (
        (Status IN ('closed_true_positive','closed_false_positive','closed_benign') AND ClosedAtUtc IS NOT NULL)
        OR (Status IN ('new','triaged','escalated') AND ClosedAtUtc IS NULL)),
    CONSTRAINT CK_Alerts_ClosedAfterSeen CHECK (ClosedAtUtc IS NULL OR ClosedAtUtc >= FirstSeenAtUtc)
);
CREATE UNIQUE INDEX UQ_Alerts_LiveFingerprint ON siem.Alerts (Fingerprint)
    WHERE Status IN ('new','triaged','escalated');
CREATE INDEX IX_Alerts_Queue ON siem.Alerts (Status, RiskScore DESC, FirstSeenAtUtc)
    INCLUDE (Title, SeverityId, AssetId, AssignedToUserId, OccurrenceCount)
    WHERE Status IN ('new','triaged','escalated');
CREATE INDEX IX_Alerts_AssignedTo ON siem.Alerts (AssignedToUserId, Status)
    WHERE AssignedToUserId IS NOT NULL;
CREATE INDEX IX_Alerts_AssetId ON siem.Alerts (AssetId, FirstSeenAtUtc DESC);
CREATE INDEX IX_Alerts_RuleId ON siem.Alerts (RuleId, FirstSeenAtUtc DESC);
CREATE INDEX IX_Alerts_DepartmentId ON siem.Alerts (DepartmentId) WHERE DepartmentId IS NOT NULL;
GO

/* An alert groups many events; an event may feed several alerts.
   DELIBERATE EXCEPTION to FK-everywhere: there is NO foreign key into the
   partitioned SecurityEvents table, because an inbound FK makes partition
   SWITCH (the archival/retention mechanism) impossible in SQL Server.
   Referential integrity for (EventTimeUtc, EventId) is enforced instead by
   trg_AlertEvents_ValidateEvent / trg_IocSightings_ValidateEvent below.
   See SCHEMA-ANALYSIS.md, decision D-07. */
CREATE TABLE siem.AlertEvents
(
    AlertId      bigint NOT NULL CONSTRAINT FK_AlertEvents_Alerts
                 REFERENCES siem.Alerts (AlertId) ON DELETE CASCADE,
    EventTimeUtc datetime2(3) NOT NULL,
    EventId      bigint NOT NULL,
    CONSTRAINT PK_AlertEvents PRIMARY KEY CLUSTERED (AlertId, EventTimeUtc, EventId)
);
CREATE INDEX IX_AlertEvents_Event ON siem.AlertEvents (EventTimeUtc, EventId);
GO

/* ============================================================================
   INCIDENTS — NIST SP 800-61 lifecycle; state machine + SLA by trigger.
   ============================================================================ */
CREATE SEQUENCE siem.IncidentNumberSeq AS bigint START WITH 1 INCREMENT BY 1 CACHE 20;
GO

CREATE TABLE siem.Incidents
(
    IncidentId   bigint IDENTITY(1,1) NOT NULL CONSTRAINT PK_Incidents PRIMARY KEY CLUSTERED,
    PublicId     uniqueidentifier NOT NULL CONSTRAINT DF_Incidents_PublicId DEFAULT NEWSEQUENTIALID()
                 CONSTRAINT UQ_Incidents_PublicId UNIQUE,
    IncidentNumber varchar(20) NOT NULL CONSTRAINT UQ_Incidents_Number UNIQUE
                 CONSTRAINT DF_Incidents_Number DEFAULT
                 ('INC-' + CONVERT(char(4), YEAR(SYSUTCDATETIME())) + '-' +
                  RIGHT('00000' + CONVERT(varchar(10), NEXT VALUE FOR siem.IncidentNumberSeq), 5)),
    Title        nvarchar(300) NOT NULL CONSTRAINT CK_Incidents_Title CHECK (LEN(LTRIM(RTRIM(Title))) >= 5),
    Description  nvarchar(max) NULL,
    Category     varchar(30) NOT NULL CONSTRAINT CK_Incidents_Category CHECK (Category IN
                 ('malware','phishing','unauthorized_access','data_exfiltration','denial_of_service',
                  'insider_threat','vulnerability_exploitation','policy_violation','other')),
    PriorityCode varchar(2) NOT NULL CONSTRAINT FK_Incidents_Sla
                 REFERENCES siem.SlaPolicies (PriorityCode),
    SeverityId   tinyint NOT NULL CONSTRAINT FK_Incidents_Severity
                 REFERENCES siem.SeverityLevels (SeverityId),
    Status       varchar(15) NOT NULL CONSTRAINT DF_Incidents_Status DEFAULT 'open'
                 CONSTRAINT CK_Incidents_Status CHECK (Status IN
                 ('open','investigating','contained','eradicated','recovered','closed','reopened')),
    DepartmentId bigint NULL CONSTRAINT FK_Incidents_Departments
                 REFERENCES siem.Departments (DepartmentId) ON DELETE SET NULL,
    AssignedToUserId bigint NULL CONSTRAINT FK_Incidents_AssignedTo
                 REFERENCES siem.Users (UserId) ON DELETE SET NULL,
    ReportedByUserId bigint NULL CONSTRAINT FK_Incidents_ReportedBy
                 REFERENCES siem.Users (UserId) ON DELETE NO ACTION,
    DetectedAtUtc   datetime2(3) NOT NULL CONSTRAINT DF_Incidents_Detected DEFAULT SYSUTCDATETIME(),
    RespondedAtUtc  datetime2(3) NULL,
    ContainedAtUtc  datetime2(3) NULL,
    EradicatedAtUtc datetime2(3) NULL,
    RecoveredAtUtc  datetime2(3) NULL,
    ClosedAtUtc     datetime2(3) NULL,
    ResponseDueAtUtc    datetime2(3) NULL,  -- set by trigger from SlaPolicies
    ContainmentDueAtUtc datetime2(3) NULL,
    ResolutionDueAtUtc  datetime2(3) NULL,
    RootCause       nvarchar(max) NULL,
    LessonsLearned  nvarchar(max) NULL,
    CreatedAtUtc datetime2(3) NOT NULL CONSTRAINT DF_Incidents_Created DEFAULT SYSUTCDATETIME(),
    UpdatedAtUtc datetime2(3) NOT NULL CONSTRAINT DF_Incidents_Updated DEFAULT SYSUTCDATETIME(),
    RowVer       rowversion NOT NULL,
    CONSTRAINT CK_Incidents_Responded  CHECK (RespondedAtUtc  IS NULL OR RespondedAtUtc  >= DetectedAtUtc),
    CONSTRAINT CK_Incidents_Contained  CHECK (ContainedAtUtc  IS NULL OR ContainedAtUtc  >= DetectedAtUtc),
    CONSTRAINT CK_Incidents_Eradicated CHECK (EradicatedAtUtc IS NULL OR ContainedAtUtc  IS NULL OR EradicatedAtUtc >= ContainedAtUtc),
    CONSTRAINT CK_Incidents_Recovered  CHECK (RecoveredAtUtc  IS NULL OR EradicatedAtUtc IS NULL OR RecoveredAtUtc  >= EradicatedAtUtc),
    CONSTRAINT CK_Incidents_Closed     CHECK (ClosedAtUtc     IS NULL OR ClosedAtUtc     >= DetectedAtUtc),
    CONSTRAINT CK_Incidents_ClosedConsistency CHECK (
        (Status = 'closed' AND ClosedAtUtc IS NOT NULL) OR (Status <> 'closed' AND ClosedAtUtc IS NULL)),
    CONSTRAINT CK_Incidents_RootCause CHECK (Status <> 'closed' OR RootCause IS NOT NULL)
);
CREATE INDEX IX_Incidents_Open ON siem.Incidents (PriorityCode, DetectedAtUtc)
    INCLUDE (Title, Status, AssignedToUserId, ResolutionDueAtUtc) WHERE Status <> 'closed';
CREATE INDEX IX_Incidents_AssignedTo ON siem.Incidents (AssignedToUserId, Status)
    WHERE AssignedToUserId IS NOT NULL;
CREATE INDEX IX_Incidents_DepartmentId ON siem.Incidents (DepartmentId, Status);
CREATE INDEX IX_Incidents_SlaDue ON siem.Incidents (ResolutionDueAtUtc) WHERE Status <> 'closed';
GO

CREATE TABLE siem.IncidentAlerts
(
    IncidentId bigint NOT NULL CONSTRAINT FK_IncidentAlerts_Incidents
               REFERENCES siem.Incidents (IncidentId) ON DELETE CASCADE,
    AlertId    bigint NOT NULL CONSTRAINT UQ_IncidentAlerts_Alert UNIQUE
               CONSTRAINT FK_IncidentAlerts_Alerts
               REFERENCES siem.Alerts (AlertId) ON DELETE NO ACTION,
    LinkedAtUtc datetime2(3) NOT NULL CONSTRAINT DF_IncidentAlerts_Linked DEFAULT SYSUTCDATETIME(),
    LinkedByUserId bigint NULL CONSTRAINT FK_IncidentAlerts_LinkedBy
               REFERENCES siem.Users (UserId) ON DELETE SET NULL,
    CONSTRAINT PK_IncidentAlerts PRIMARY KEY CLUSTERED (IncidentId, AlertId)
);
GO

/* An incident can affect many assets — ransomware rarely stops at one host. */
CREATE TABLE siem.IncidentAssets
(
    IncidentId bigint NOT NULL CONSTRAINT FK_IncidentAssets_Incidents
               REFERENCES siem.Incidents (IncidentId) ON DELETE CASCADE,
    AssetId    bigint NOT NULL CONSTRAINT FK_IncidentAssets_Assets
               REFERENCES siem.Assets (AssetId) ON DELETE NO ACTION,
    Impact     varchar(15) NOT NULL CONSTRAINT DF_IncidentAssets_Impact DEFAULT 'affected'
               CONSTRAINT CK_IncidentAssets_Impact CHECK (Impact IN ('affected','compromised','contained','cleared')),
    CONSTRAINT PK_IncidentAssets PRIMARY KEY CLUSTERED (IncidentId, AssetId)
);
CREATE INDEX IX_IncidentAssets_AssetId ON siem.IncidentAssets (AssetId);
GO

/* Append-only investigation record (trigger + DENY enforced). */
CREATE TABLE siem.IncidentTimeline
(
    TimelineId  bigint IDENTITY(1,1) NOT NULL CONSTRAINT PK_IncidentTimeline PRIMARY KEY CLUSTERED,
    IncidentId  bigint NOT NULL CONSTRAINT FK_Timeline_Incidents
                REFERENCES siem.Incidents (IncidentId) ON DELETE CASCADE,
    ActorUserId bigint NULL CONSTRAINT FK_Timeline_Actor
                REFERENCES siem.Users (UserId) ON DELETE SET NULL,
    ActionType  varchar(20) NOT NULL CONSTRAINT CK_Timeline_Action CHECK (ActionType IN
                ('created','assigned','note','investigation','containment','eradication',
                 'recovery','escalation','status_change','closure','reopened')),
    Details     nvarchar(2000) NOT NULL,
    MetadataJson nvarchar(max) NULL CONSTRAINT CK_Timeline_Metadata
                CHECK (MetadataJson IS NULL OR ISJSON(MetadataJson) = 1),
    CreatedAtUtc datetime2(3) NOT NULL CONSTRAINT DF_Timeline_Created DEFAULT SYSUTCDATETIME()
);
CREATE INDEX IX_Timeline_IncidentId ON siem.IncidentTimeline (IncidentId, CreatedAtUtc)
    INCLUDE (ActionType, ActorUserId, Details);
GO

CREATE TABLE siem.IncidentComments
(
    CommentId    bigint IDENTITY(1,1) NOT NULL CONSTRAINT PK_IncidentComments PRIMARY KEY CLUSTERED,
    IncidentId   bigint NOT NULL CONSTRAINT FK_Comments_Incidents
                 REFERENCES siem.Incidents (IncidentId) ON DELETE CASCADE,
    AuthorUserId bigint NOT NULL CONSTRAINT FK_Comments_Author
                 REFERENCES siem.Users (UserId) ON DELETE NO ACTION,
    Body         nvarchar(max) NOT NULL CONSTRAINT CK_Comments_Body CHECK (LEN(LTRIM(RTRIM(Body))) > 0),
    IsInternal   bit NOT NULL CONSTRAINT DF_Comments_Internal DEFAULT 1,
    CreatedAtUtc datetime2(3) NOT NULL CONSTRAINT DF_Comments_Created DEFAULT SYSUTCDATETIME(),
    EditedAtUtc  datetime2(3) NULL
);
CREATE INDEX IX_Comments_IncidentId ON siem.IncidentComments (IncidentId, CreatedAtUtc);
GO

/* ============================================================================
   THREAT INTELLIGENCE & IOCs
   ============================================================================ */
CREATE TABLE siem.Iocs
(
    IocId        bigint IDENTITY(1,1) NOT NULL CONSTRAINT PK_Iocs PRIMARY KEY CLUSTERED,
    IocType      varchar(20) NOT NULL CONSTRAINT CK_Iocs_Type CHECK (IocType IN
                 ('ip_address','domain','url','file_hash','email_address','file_name','registry_key')),
    IocValue     nvarchar(800) NOT NULL,  -- keeps (IocType, IocValue) unique index within 1700-byte key limit
    ThreatType   nvarchar(150) NULL,
    Confidence   tinyint NOT NULL CONSTRAINT DF_Iocs_Confidence DEFAULT 50
                 CONSTRAINT CK_Iocs_Confidence CHECK (Confidence BETWEEN 0 AND 100),
    Source       nvarchar(200) NOT NULL,
    FirstSeenAtUtc datetime2(3) NOT NULL CONSTRAINT DF_Iocs_FirstSeen DEFAULT SYSUTCDATETIME(),
    LastSeenAtUtc  datetime2(3) NULL,
    ExpiresAtUtc   datetime2(3) NULL,
    IsActive     bit NOT NULL CONSTRAINT DF_Iocs_IsActive DEFAULT 1,
    CreatedAtUtc datetime2(3) NOT NULL CONSTRAINT DF_Iocs_Created DEFAULT SYSUTCDATETIME(),
    UpdatedAtUtc datetime2(3) NOT NULL CONSTRAINT DF_Iocs_Updated DEFAULT SYSUTCDATETIME(),
    RowVer       rowversion NOT NULL,
    CONSTRAINT CK_Iocs_SeenOrder CHECK (LastSeenAtUtc IS NULL OR LastSeenAtUtc >= FirstSeenAtUtc),
    CONSTRAINT CK_Iocs_HashFormat CHECK (IocType <> 'file_hash'
                 OR (LEN(IocValue) BETWEEN 32 AND 128 AND IocValue NOT LIKE '%[^0-9a-f]%'))
);
CREATE UNIQUE INDEX UQ_Iocs_TypeValue ON siem.Iocs (IocType, IocValue);
CREATE INDEX IX_Iocs_Active ON siem.Iocs (IocType, Confidence DESC)
    INCLUDE (IocValue, ThreatType) WHERE IsActive = 1;
GO

CREATE TABLE siem.IncidentIocs
(
    IncidentId bigint NOT NULL CONSTRAINT FK_IncidentIocs_Incidents
               REFERENCES siem.Incidents (IncidentId) ON DELETE CASCADE,
    IocId      bigint NOT NULL CONSTRAINT FK_IncidentIocs_Iocs
               REFERENCES siem.Iocs (IocId) ON DELETE NO ACTION,
    CONSTRAINT PK_IncidentIocs PRIMARY KEY CLUSTERED (IncidentId, IocId)
);
CREATE INDEX IX_IncidentIocs_IocId ON siem.IncidentIocs (IocId);
GO

CREATE TABLE siem.IocSightings
(
    SightingId   bigint IDENTITY(1,1) NOT NULL CONSTRAINT PK_IocSightings PRIMARY KEY CLUSTERED,
    IocId        bigint NOT NULL CONSTRAINT FK_Sightings_Iocs
                 REFERENCES siem.Iocs (IocId) ON DELETE CASCADE,
    AssetId      bigint NULL CONSTRAINT FK_Sightings_Assets
                 REFERENCES siem.Assets (AssetId) ON DELETE SET NULL,
    EventTimeUtc datetime2(3) NULL,
    EventId      bigint NULL,
    SeenAtUtc    datetime2(3) NOT NULL CONSTRAINT DF_Sightings_Seen DEFAULT SYSUTCDATETIME(),
    -- No FK into partitioned SecurityEvents (see AlertEvents note / D-07);
    -- trg_IocSightings_ValidateEvent enforces existence instead.
    CONSTRAINT CK_Sightings_EventPair CHECK (
        (EventId IS NULL AND EventTimeUtc IS NULL) OR (EventId IS NOT NULL AND EventTimeUtc IS NOT NULL))
);
CREATE INDEX IX_Sightings_IocId ON siem.IocSightings (IocId, SeenAtUtc DESC);
CREATE INDEX IX_Sightings_AssetId ON siem.IocSightings (AssetId);
GO

/* ============================================================================
   RESPONSE, EVIDENCE & CHAIN OF CUSTODY
   Evidence bytes live in object storage; DB keeps path + SHA-256 + custody.
   ============================================================================ */
CREATE TABLE siem.ResponseActions
(
    ActionId     bigint IDENTITY(1,1) NOT NULL CONSTRAINT PK_ResponseActions PRIMARY KEY CLUSTERED,
    IncidentId   bigint NOT NULL CONSTRAINT FK_Actions_Incidents
                 REFERENCES siem.Incidents (IncidentId) ON DELETE CASCADE,
    ActionType   varchar(25) NOT NULL CONSTRAINT CK_Actions_Type CHECK (ActionType IN
                 ('block_ip','isolate_host','disable_account','reset_password','quarantine_file',
                  'patch_system','restore_backup','notify_stakeholders','revoke_sessions','other')),
    Target       nvarchar(500) NOT NULL,
    Status       varchar(15) NOT NULL CONSTRAINT DF_Actions_Status DEFAULT 'planned'
                 CONSTRAINT CK_Actions_Status CHECK (Status IN ('planned','in_progress','completed','failed','rolled_back')),
    PerformedByUserId bigint NULL CONSTRAINT FK_Actions_PerformedBy
                 REFERENCES siem.Users (UserId) ON DELETE SET NULL,
    PerformedAtUtc datetime2(3) NULL,
    Result       nvarchar(2000) NULL,
    RollbackPlan nvarchar(1000) NULL,
    CreatedAtUtc datetime2(3) NOT NULL CONSTRAINT DF_Actions_Created DEFAULT SYSUTCDATETIME(),
    UpdatedAtUtc datetime2(3) NOT NULL CONSTRAINT DF_Actions_Updated DEFAULT SYSUTCDATETIME(),
    RowVer       rowversion NOT NULL,
    CONSTRAINT CK_Actions_Completed CHECK (Status <> 'completed'
                 OR (PerformedAtUtc IS NOT NULL AND PerformedByUserId IS NOT NULL))
);
CREATE INDEX IX_Actions_IncidentId ON siem.ResponseActions (IncidentId, Status);
GO

CREATE TABLE siem.Evidence
(
    EvidenceId   bigint IDENTITY(1,1) NOT NULL CONSTRAINT PK_Evidence PRIMARY KEY CLUSTERED,
    PublicId     uniqueidentifier NOT NULL CONSTRAINT DF_Evidence_PublicId DEFAULT NEWSEQUENTIALID()
                 CONSTRAINT UQ_Evidence_PublicId UNIQUE,
    IncidentId   bigint NOT NULL CONSTRAINT FK_Evidence_Incidents
                 REFERENCES siem.Incidents (IncidentId) ON DELETE NO ACTION,
    EvidenceType varchar(20) NOT NULL CONSTRAINT CK_Evidence_Type CHECK (EvidenceType IN
                 ('log_file','screenshot','memory_image','disk_image','packet_capture','email','report','other')),
    FileName     nvarchar(500) NOT NULL,
    StoragePath  nvarchar(850) NOT NULL CONSTRAINT UQ_Evidence_StoragePath UNIQUE,  -- 850*2=1700-byte index key limit
    Sha256Hash   char(64) NOT NULL CONSTRAINT CK_Evidence_Hash
                 CHECK (LEN(Sha256Hash) = 64 AND Sha256Hash NOT LIKE '%[^0-9a-f]%'),
    SizeBytes    bigint NOT NULL CONSTRAINT CK_Evidence_Size CHECK (SizeBytes >= 0),
    CollectedByUserId bigint NOT NULL CONSTRAINT FK_Evidence_CollectedBy
                 REFERENCES siem.Users (UserId) ON DELETE NO ACTION,
    CollectedAtUtc datetime2(3) NOT NULL CONSTRAINT DF_Evidence_Collected DEFAULT SYSUTCDATETIME(),
    IsLegalHold  bit NOT NULL CONSTRAINT DF_Evidence_LegalHold DEFAULT 0
);
CREATE INDEX IX_Evidence_IncidentId ON siem.Evidence (IncidentId);
CREATE INDEX IX_Evidence_Hash ON siem.Evidence (Sha256Hash);
GO

CREATE TABLE siem.EvidenceCustody
(
    CustodyId    bigint IDENTITY(1,1) NOT NULL CONSTRAINT PK_EvidenceCustody PRIMARY KEY CLUSTERED,
    EvidenceId   bigint NOT NULL CONSTRAINT FK_Custody_Evidence
                 REFERENCES siem.Evidence (EvidenceId) ON DELETE NO ACTION,
    FromUserId   bigint NULL CONSTRAINT FK_Custody_From
                 REFERENCES siem.Users (UserId) ON DELETE SET NULL,
    ToUserId     bigint NOT NULL CONSTRAINT FK_Custody_To
                 REFERENCES siem.Users (UserId) ON DELETE NO ACTION,
    Purpose      nvarchar(500) NOT NULL,
    TransferredAtUtc datetime2(3) NOT NULL CONSTRAINT DF_Custody_Transferred DEFAULT SYSUTCDATETIME(),
    CONSTRAINT CK_Custody_DifferentUsers CHECK (FromUserId IS NULL OR FromUserId <> ToUserId)
);
CREATE INDEX IX_Custody_EvidenceId ON siem.EvidenceCustody (EvidenceId, TransferredAtUtc);
GO

/* Transactional outbox: notifications commit atomically with the change. */
CREATE TABLE siem.NotificationOutbox
(
    OutboxId     bigint IDENTITY(1,1) NOT NULL CONSTRAINT PK_NotificationOutbox PRIMARY KEY CLUSTERED,
    Topic        varchar(100) NOT NULL,
    PayloadJson  nvarchar(max) NOT NULL CONSTRAINT CK_Outbox_Payload CHECK (ISJSON(PayloadJson) = 1),
    Status       varchar(10) NOT NULL CONSTRAINT DF_Outbox_Status DEFAULT 'pending'
                 CONSTRAINT CK_Outbox_Status CHECK (Status IN ('pending','sent','failed','dead')),
    Attempts     int NOT NULL CONSTRAINT DF_Outbox_Attempts DEFAULT 0
                 CONSTRAINT CK_Outbox_Attempts CHECK (Attempts >= 0),
    NextAttemptAtUtc datetime2(3) NOT NULL CONSTRAINT DF_Outbox_Next DEFAULT SYSUTCDATETIME(),
    CreatedAtUtc datetime2(3) NOT NULL CONSTRAINT DF_Outbox_Created DEFAULT SYSUTCDATETIME(),
    SentAtUtc    datetime2(3) NULL,
    LastError    nvarchar(2000) NULL,
    CONSTRAINT CK_Outbox_Sent CHECK (Status <> 'sent' OR SentAtUtc IS NOT NULL)
);
CREATE INDEX IX_Outbox_Pending ON siem.NotificationOutbox (NextAttemptAtUtc)
    INCLUDE (Topic, Attempts) WHERE Status IN ('pending','failed');
GO

/* ============================================================================
   AUDIT LOG — append-only, hash-chained, partitioned monthly.
   Each entry hashes its predecessor: silent tampering breaks the chain.
   For engine-level tamper evidence on SQL Server 2022+, see the append-only
   LEDGER table option in 05-advanced-optional.sql.
   ============================================================================ */
CREATE TABLE siem.AuditLog
(
    AuditId      bigint IDENTITY(1,1) NOT NULL,
    ActorUserId  bigint NULL CONSTRAINT FK_Audit_Actor
                 REFERENCES siem.Users (UserId) ON DELETE SET NULL,
    ActorIp      varchar(45) NULL,
    EntityType   varchar(50) NOT NULL,
    EntityId     bigint NOT NULL,
    Action       varchar(20) NOT NULL CONSTRAINT CK_Audit_Action CHECK (Action IN
                 ('create','update','delete','login','export','permission_change')),
    OldValueJson nvarchar(max) NULL CONSTRAINT CK_Audit_OldJson
                 CHECK (OldValueJson IS NULL OR ISJSON(OldValueJson) = 1),
    NewValueJson nvarchar(max) NULL CONSTRAINT CK_Audit_NewJson
                 CHECK (NewValueJson IS NULL OR ISJSON(NewValueJson) = 1),
    PrevHash     char(64) NULL,
    EntryHash    char(64) NULL,
    CreatedAtUtc datetime2(3) NOT NULL CONSTRAINT DF_Audit_Created DEFAULT SYSUTCDATETIME(),
    CONSTRAINT PK_AuditLog PRIMARY KEY CLUSTERED (CreatedAtUtc, AuditId)
        WITH (DATA_COMPRESSION = PAGE) ON ps_SiemMonthly (CreatedAtUtc)
) ON ps_SiemMonthly (CreatedAtUtc);
CREATE INDEX IX_Audit_Entity ON siem.AuditLog (EntityType, EntityId, CreatedAtUtc DESC)
    ON ps_SiemMonthly (CreatedAtUtc);
CREATE INDEX IX_Audit_Actor ON siem.AuditLog (ActorUserId, CreatedAtUtc DESC)
    ON ps_SiemMonthly (CreatedAtUtc);
GO


/* FK index completion: SQL Server does NOT index foreign keys automatically.
   Every FK column below gets a leading-column index so parent deletes/updates
   and child lookups never scan. (Verified by tests/static_audit.py.) */
CREATE INDEX IX_UserRoles_GrantedBy ON siem.UserRoles (GrantedByUserId) WHERE GrantedByUserId IS NOT NULL;
CREATE INDEX IX_Vulnerabilities_SeverityId ON siem.Vulnerabilities (SeverityId);
CREATE INDEX IX_Events_BatchId ON siem.SecurityEvents (BatchId)
    WHERE BatchId IS NOT NULL ON ps_SiemMonthly (EventTimeUtc);
CREATE INDEX IX_Rules_CreatedBy ON siem.DetectionRules (CreatedByUserId) WHERE CreatedByUserId IS NOT NULL;
CREATE INDEX IX_RuleVersions_CreatedBy ON siem.DetectionRuleVersions (CreatedByUserId) WHERE CreatedByUserId IS NOT NULL;
CREATE INDEX IX_Suppressions_RuleId ON siem.AlertSuppressions (RuleId, ExpiresAtUtc) WHERE RuleId IS NOT NULL;
CREATE INDEX IX_Suppressions_AssetId ON siem.AlertSuppressions (AssetId, ExpiresAtUtc) WHERE AssetId IS NOT NULL;
CREATE INDEX IX_Suppressions_CreatedBy ON siem.AlertSuppressions (CreatedByUserId);
CREATE INDEX IX_Alerts_SeverityId ON siem.Alerts (SeverityId, FirstSeenAtUtc DESC);
CREATE INDEX IX_Alerts_ClosedBy ON siem.Alerts (ClosedByUserId) WHERE ClosedByUserId IS NOT NULL;
CREATE INDEX IX_Incidents_SeverityId ON siem.Incidents (SeverityId, DetectedAtUtc DESC);
CREATE INDEX IX_Incidents_ReportedBy ON siem.Incidents (ReportedByUserId) WHERE ReportedByUserId IS NOT NULL;
CREATE INDEX IX_IncidentAlerts_LinkedBy ON siem.IncidentAlerts (LinkedByUserId) WHERE LinkedByUserId IS NOT NULL;
CREATE INDEX IX_Timeline_Actor ON siem.IncidentTimeline (ActorUserId, CreatedAtUtc DESC) WHERE ActorUserId IS NOT NULL;
CREATE INDEX IX_Comments_Author ON siem.IncidentComments (AuthorUserId, CreatedAtUtc DESC);
CREATE INDEX IX_Actions_PerformedBy ON siem.ResponseActions (PerformedByUserId) WHERE PerformedByUserId IS NOT NULL;
CREATE INDEX IX_Evidence_CollectedBy ON siem.Evidence (CollectedByUserId);
CREATE INDEX IX_Custody_From ON siem.EvidenceCustody (FromUserId) WHERE FromUserId IS NOT NULL;
CREATE INDEX IX_Custody_To ON siem.EvidenceCustody (ToUserId);
GO

/* ============================================================================
   TRIGGERS — invariants enforced in the database, not left to client code.
   Note: direct trigger recursion is OFF by default in SQL Server, so the
   self-updates below (UpdatedAtUtc, SLA fields) do not re-fire triggers.
   ============================================================================ */

/* UpdatedAtUtc maintenance (rowversion handles optimistic concurrency). */
CREATE TRIGGER siem.trg_Departments_UpdatedAt ON siem.Departments AFTER UPDATE AS
BEGIN SET NOCOUNT ON;
    IF TRIGGER_NESTLEVEL() > 1 RETURN;  -- self-update recursion guard
    UPDATE d SET UpdatedAtUtc = SYSUTCDATETIME()
    FROM siem.Departments d JOIN inserted i ON i.DepartmentId = d.DepartmentId;
END;
GO
CREATE TRIGGER siem.trg_Roles_UpdatedAt ON siem.Roles AFTER UPDATE AS
BEGIN SET NOCOUNT ON;
    IF TRIGGER_NESTLEVEL() > 1 RETURN;  -- self-update recursion guard
    UPDATE r SET UpdatedAtUtc = SYSUTCDATETIME()
    FROM siem.Roles r JOIN inserted i ON i.RoleId = r.RoleId;
END;
GO
CREATE TRIGGER siem.trg_Users_UpdatedAt ON siem.Users AFTER UPDATE AS
BEGIN SET NOCOUNT ON;
    IF TRIGGER_NESTLEVEL() > 1 RETURN;  -- self-update recursion guard
    UPDATE u SET UpdatedAtUtc = SYSUTCDATETIME()
    FROM siem.Users u JOIN inserted i ON i.UserId = u.UserId;
END;
GO
CREATE TRIGGER siem.trg_Assets_UpdatedAt ON siem.Assets AFTER UPDATE AS
BEGIN SET NOCOUNT ON;
    IF TRIGGER_NESTLEVEL() > 1 RETURN;  -- self-update recursion guard
    UPDATE a SET UpdatedAtUtc = SYSUTCDATETIME()
    FROM siem.Assets a JOIN inserted i ON i.AssetId = a.AssetId;
END;
GO
CREATE TRIGGER siem.trg_LogSources_UpdatedAt ON siem.LogSources AFTER UPDATE AS
BEGIN SET NOCOUNT ON;
    IF TRIGGER_NESTLEVEL() > 1 RETURN;  -- self-update recursion guard
    UPDATE l SET UpdatedAtUtc = SYSUTCDATETIME()
    FROM siem.LogSources l JOIN inserted i ON i.LogSourceId = l.LogSourceId;
END;
GO
CREATE TRIGGER siem.trg_DetectionRules_UpdatedAt ON siem.DetectionRules AFTER UPDATE AS
BEGIN SET NOCOUNT ON;
    IF TRIGGER_NESTLEVEL() > 1 RETURN;  -- self-update recursion guard
    UPDATE r SET UpdatedAtUtc = SYSUTCDATETIME()
    FROM siem.DetectionRules r JOIN inserted i ON i.RuleId = r.RuleId;
END;
GO
CREATE TRIGGER siem.trg_Alerts_UpdatedAt ON siem.Alerts AFTER UPDATE AS
BEGIN SET NOCOUNT ON;
    IF TRIGGER_NESTLEVEL() > 1 RETURN;  -- self-update recursion guard
    UPDATE a SET UpdatedAtUtc = SYSUTCDATETIME()
    FROM siem.Alerts a JOIN inserted i ON i.AlertId = a.AlertId;
END;
GO
CREATE TRIGGER siem.trg_Incidents_UpdatedAt ON siem.Incidents AFTER UPDATE AS
BEGIN SET NOCOUNT ON;
    IF TRIGGER_NESTLEVEL() > 1 RETURN;  -- self-update recursion guard
    UPDATE i2 SET UpdatedAtUtc = SYSUTCDATETIME()
    FROM siem.Incidents i2 JOIN inserted i ON i.IncidentId = i2.IncidentId;
END;
GO
CREATE TRIGGER siem.trg_Iocs_UpdatedAt ON siem.Iocs AFTER UPDATE AS
BEGIN SET NOCOUNT ON;
    IF TRIGGER_NESTLEVEL() > 1 RETURN;  -- self-update recursion guard
    UPDATE x SET UpdatedAtUtc = SYSUTCDATETIME()
    FROM siem.Iocs x JOIN inserted i ON i.IocId = x.IocId;
END;
GO
CREATE TRIGGER siem.trg_ResponseActions_UpdatedAt ON siem.ResponseActions AFTER UPDATE AS
BEGIN SET NOCOUNT ON;
    IF TRIGGER_NESTLEVEL() > 1 RETURN;  -- self-update recursion guard
    UPDATE a SET UpdatedAtUtc = SYSUTCDATETIME()
    FROM siem.ResponseActions a JOIN inserted i ON i.ActionId = a.ActionId;
END;
GO

/* SCD-2 overlap guard for asset IP history (applock-serialised per asset). */
CREATE TRIGGER siem.trg_AssetIpHistory_NoOverlap ON siem.AssetIpHistory
AFTER INSERT, UPDATE AS
BEGIN
    SET NOCOUNT ON;
    DECLARE @AssetId bigint;
    DECLARE c CURSOR LOCAL FAST_FORWARD FOR SELECT DISTINCT AssetId FROM inserted;
    OPEN c; FETCH NEXT FROM c INTO @AssetId;
    WHILE @@FETCH_STATUS = 0
    BEGIN
        DECLARE @Resource nvarchar(255) = N'siem.AssetIp.' + CONVERT(nvarchar(30), @AssetId);
        EXEC sys.sp_getapplock @Resource = @Resource, @LockMode = 'Exclusive',
                               @LockOwner = 'Transaction', @LockTimeout = 10000;
        IF EXISTS (
            SELECT 1
            FROM siem.AssetIpHistory a
            JOIN siem.AssetIpHistory b
              ON b.AssetId = a.AssetId AND b.AssetIpId > a.AssetIpId
             AND (b.IpAddress = a.IpAddress OR (a.IsPrimary = 1 AND b.IsPrimary = 1))
             AND a.ValidFromUtc < ISNULL(b.ValidToUtc, '9999-12-31')
             AND b.ValidFromUtc < ISNULL(a.ValidToUtc, '9999-12-31')
            WHERE a.AssetId = @AssetId)
            THROW 50010, 'Overlapping IP assignment for asset (SCD-2 integrity).', 1;
        FETCH NEXT FROM c INTO @AssetId;
    END
    CLOSE c; DEALLOCATE c;
END;
GO

/* Incident state machine. Illegal transitions are refused by the engine. */
CREATE TRIGGER siem.trg_Incidents_StateMachine ON siem.Incidents AFTER UPDATE AS
BEGIN
    SET NOCOUNT ON;
    IF TRIGGER_NESTLEVEL() > 1 RETURN;  -- self-update recursion guard
    IF EXISTS (
        SELECT 1 FROM inserted i JOIN deleted d ON d.IncidentId = i.IncidentId
        WHERE i.Status <> d.Status AND NOT (
            (d.Status = 'open'          AND i.Status IN ('investigating','contained','closed')) OR
            (d.Status = 'investigating' AND i.Status IN ('contained','closed')) OR
            (d.Status = 'contained'     AND i.Status IN ('eradicated','investigating')) OR
            (d.Status = 'eradicated'    AND i.Status IN ('recovered','contained')) OR
            (d.Status = 'recovered'     AND i.Status IN ('closed','investigating')) OR
            (d.Status = 'closed'        AND i.Status = 'reopened') OR
            (d.Status = 'reopened'      AND i.Status IN ('investigating','contained','closed'))))
        THROW 50011, 'Invalid incident status transition.', 1;

    /* Lifecycle timestamps follow the state machine automatically. */
    UPDATE i SET
        RespondedAtUtc  = CASE WHEN i.Status <> 'open' AND i.RespondedAtUtc IS NULL
                               THEN SYSUTCDATETIME() ELSE i.RespondedAtUtc END,
        ContainedAtUtc  = CASE WHEN i.Status = 'contained'  AND i.ContainedAtUtc  IS NULL
                               THEN SYSUTCDATETIME() ELSE i.ContainedAtUtc END,
        EradicatedAtUtc = CASE WHEN i.Status = 'eradicated' AND i.EradicatedAtUtc IS NULL
                               THEN SYSUTCDATETIME() ELSE i.EradicatedAtUtc END,
        RecoveredAtUtc  = CASE WHEN i.Status = 'recovered'  AND i.RecoveredAtUtc  IS NULL
                               THEN SYSUTCDATETIME() ELSE i.RecoveredAtUtc END,
        ClosedAtUtc     = CASE WHEN i.Status = 'closed'   THEN ISNULL(i.ClosedAtUtc, SYSUTCDATETIME())
                               WHEN i.Status = 'reopened' THEN NULL
                               ELSE i.ClosedAtUtc END
    FROM siem.Incidents i
    JOIN inserted n ON n.IncidentId = i.IncidentId
    JOIN deleted  o ON o.IncidentId = i.IncidentId
    WHERE n.Status <> o.Status;
END;
GO

/* SLA deadlines derived from SlaPolicies on insert / priority change. */
CREATE TRIGGER siem.trg_Incidents_Sla ON siem.Incidents AFTER INSERT, UPDATE AS
BEGIN
    SET NOCOUNT ON;
    IF TRIGGER_NESTLEVEL() > 1 RETURN;  -- self-update recursion guard
    UPDATE i SET
        ResponseDueAtUtc    = DATEADD(minute, s.ResponseMinutes,    i.DetectedAtUtc),
        ContainmentDueAtUtc = DATEADD(minute, s.ContainmentMinutes, i.DetectedAtUtc),
        ResolutionDueAtUtc  = DATEADD(minute, s.ResolutionMinutes,  i.DetectedAtUtc)
    FROM siem.Incidents i
    JOIN inserted n ON n.IncidentId = i.IncidentId
    JOIN siem.SlaPolicies s ON s.PriorityCode = i.PriorityCode
    LEFT JOIN deleted o ON o.IncidentId = i.IncidentId
    WHERE o.IncidentId IS NULL
       OR o.PriorityCode <> n.PriorityCode
       OR o.DetectedAtUtc <> n.DetectedAtUtc;
END;
GO

/* Timeline + outbox are written by the database, not client discipline.
   Actor comes from SESSION_CONTEXT (set by the application per session). */
CREATE TRIGGER siem.trg_Incidents_TimelineOutbox ON siem.Incidents AFTER INSERT, UPDATE AS
BEGIN
    SET NOCOUNT ON;
    DECLARE @Actor bigint = TRY_CAST(SESSION_CONTEXT(N'UserId') AS bigint);

    INSERT siem.IncidentTimeline (IncidentId, ActorUserId, ActionType, Details)
    SELECT i.IncidentId, @Actor, 'created', N'Incident created: ' + i.Title
    FROM inserted i LEFT JOIN deleted d ON d.IncidentId = i.IncidentId
    WHERE d.IncidentId IS NULL;

    INSERT siem.IncidentTimeline (IncidentId, ActorUserId, ActionType, Details, MetadataJson)
    SELECT i.IncidentId, @Actor,
           CASE i.Status WHEN 'closed' THEN 'closure' WHEN 'reopened' THEN 'reopened'
                         WHEN 'contained' THEN 'containment' WHEN 'eradicated' THEN 'eradication'
                         WHEN 'recovered' THEN 'recovery' ELSE 'status_change' END,
           N'Status: ' + d.Status + N' -> ' + i.Status,
           (SELECT d.Status AS [from], i.Status AS [to] FOR JSON PATH, WITHOUT_ARRAY_WRAPPER)
    FROM inserted i JOIN deleted d ON d.IncidentId = i.IncidentId
    WHERE i.Status <> d.Status;

    INSERT siem.IncidentTimeline (IncidentId, ActorUserId, ActionType, Details)
    SELECT i.IncidentId, @Actor, 'assigned',
           N'Assigned to user ' + ISNULL(CONVERT(nvarchar(30), i.AssignedToUserId), N'(unassigned)')
    FROM inserted i JOIN deleted d ON d.IncidentId = i.IncidentId
    WHERE i.Status = d.Status
      AND ISNULL(i.AssignedToUserId, -1) <> ISNULL(d.AssignedToUserId, -1);

    INSERT siem.NotificationOutbox (Topic, PayloadJson)
    SELECT 'incident.' + i.PriorityCode + '.created',
           (SELECT i.IncidentId AS incident_id, i.IncidentNumber AS incident_number,
                   i.Title AS title, i.PriorityCode AS priority
            FOR JSON PATH, WITHOUT_ARRAY_WRAPPER)
    FROM inserted i LEFT JOIN deleted d ON d.IncidentId = i.IncidentId
    WHERE d.IncidentId IS NULL AND i.PriorityCode IN ('p1','p2');

    INSERT siem.NotificationOutbox (Topic, PayloadJson)
    SELECT 'incident.closed',
           (SELECT i.IncidentId AS incident_id, i.IncidentNumber AS incident_number
            FOR JSON PATH, WITHOUT_ARRAY_WRAPPER)
    FROM inserted i JOIN deleted d ON d.IncidentId = i.IncidentId
    WHERE i.Status = 'closed' AND d.Status <> 'closed';
END;
GO

/* Alert state machine + closure bookkeeping. */
CREATE TRIGGER siem.trg_Alerts_StateMachine ON siem.Alerts AFTER UPDATE AS
BEGIN
    SET NOCOUNT ON;
    IF EXISTS (
        SELECT 1 FROM inserted i JOIN deleted d ON d.AlertId = i.AlertId
        WHERE i.Status <> d.Status AND NOT (
            (d.Status = 'new'        AND i.Status IN ('triaged','escalated','closed_true_positive','closed_false_positive','closed_benign')) OR
            (d.Status = 'triaged'    AND i.Status IN ('new','escalated','closed_true_positive','closed_false_positive','closed_benign')) OR
            (d.Status = 'escalated'  AND i.Status IN ('triaged','closed_true_positive','closed_false_positive','closed_benign')) OR
            (d.Status LIKE 'closed%' AND i.Status = 'triaged')))
        THROW 50012, 'Invalid alert status transition.', 1;

    DECLARE @Actor bigint = TRY_CAST(SESSION_CONTEXT(N'UserId') AS bigint);
    UPDATE a SET
        ClosedAtUtc    = CASE WHEN a.Status LIKE 'closed%' THEN ISNULL(a.ClosedAtUtc, SYSUTCDATETIME()) ELSE NULL END,
        ClosedByUserId = CASE WHEN a.Status LIKE 'closed%' THEN ISNULL(a.ClosedByUserId, @Actor) ELSE NULL END
    FROM siem.Alerts a
    JOIN inserted n ON n.AlertId = a.AlertId
    JOIN deleted  o ON o.AlertId = a.AlertId
    WHERE n.Status <> o.Status;
END;
GO

/* IOC canonicalisation: reliable deduplication needs one canonical form. */
CREATE TRIGGER siem.trg_Iocs_Normalise ON siem.Iocs AFTER INSERT, UPDATE AS
BEGIN
    SET NOCOUNT ON;
    UPDATE x SET IocValue = LOWER(LTRIM(RTRIM(x.IocValue)))
    FROM siem.Iocs x JOIN inserted i ON i.IocId = x.IocId
    WHERE x.IocType IN ('domain','file_hash','email_address')
      AND x.IocValue <> LOWER(LTRIM(RTRIM(x.IocValue)));
END;
GO

/* Append-only / immutable tables. */
CREATE TRIGGER siem.trg_AuditLog_Immutable ON siem.AuditLog AFTER UPDATE, DELETE AS
BEGIN SET NOCOUNT ON; THROW 50013, 'AuditLog is append-only.', 1; END;
GO
CREATE TRIGGER siem.trg_IncidentTimeline_Immutable ON siem.IncidentTimeline AFTER UPDATE, DELETE AS
BEGIN SET NOCOUNT ON; THROW 50014, 'IncidentTimeline is append-only.', 1; END;
GO
CREATE TRIGGER siem.trg_Evidence_Immutable ON siem.Evidence AFTER UPDATE, DELETE AS
BEGIN
    SET NOCOUNT ON;
    IF EXISTS (SELECT 1 FROM deleted) AND NOT EXISTS (SELECT 1 FROM inserted)
        THROW 50015, 'Evidence rows are immutable once collected.', 1;
    /* Legal hold may be placed/released; every other column is immutable. */
    IF EXISTS (
        SELECT 1 FROM inserted i JOIN deleted d ON d.EvidenceId = i.EvidenceId
        WHERE i.IncidentId <> d.IncidentId OR i.FileName <> d.FileName
           OR i.StoragePath <> d.StoragePath OR i.Sha256Hash <> d.Sha256Hash
           OR ISNULL(i.SizeBytes,-1) <> ISNULL(d.SizeBytes,-1)
           OR i.CollectedByUserId <> d.CollectedByUserId
           OR i.CollectedAtUtc <> d.CollectedAtUtc)
        THROW 50015, 'Evidence rows are immutable once collected (only IsLegalHold may change).', 1;
END;
GO

/* Referential integrity into the partitioned event store (see D-07). */
CREATE TRIGGER siem.trg_AlertEvents_ValidateEvent ON siem.AlertEvents AFTER INSERT, UPDATE AS
BEGIN
    SET NOCOUNT ON;
    IF EXISTS (SELECT 1 FROM inserted i
               WHERE NOT EXISTS (SELECT 1 FROM siem.SecurityEvents e
                                 WHERE e.EventTimeUtc = i.EventTimeUtc AND e.EventId = i.EventId))
        THROW 50016, 'AlertEvents references a non-existent security event.', 1;
END;
GO
CREATE TRIGGER siem.trg_IocSightings_ValidateEvent ON siem.IocSightings AFTER INSERT, UPDATE AS
BEGIN
    SET NOCOUNT ON;
    IF EXISTS (SELECT 1 FROM inserted i
               WHERE i.EventId IS NOT NULL
                 AND NOT EXISTS (SELECT 1 FROM siem.SecurityEvents e
                                 WHERE e.EventTimeUtc = i.EventTimeUtc AND e.EventId = i.EventId))
        THROW 50017, 'IocSightings references a non-existent security event.', 1;
END;
GO

/* ============================================================================
   HASH-CHAINED AUDIT
   usp_WriteAudit is the ONLY write path (direct INSERT is not granted to the
   application role; ownership chaining lets triggers call it). Appends are
   serialised with an applock so PrevHash is always the true predecessor.
   ============================================================================ */

/* Full-value audit hash: header + old/new JSON hashed in chunks, so no part
   of a large JSON value escapes the chain (HASHBYTES input is size-limited). */
CREATE FUNCTION siem.fn_AuditEntryHash
    (@PrevHash char(64), @ActorUserId bigint, @EntityType varchar(50),
     @EntityId bigint, @Action varchar(20),
     @OldValueJson nvarchar(max), @NewValueJson nvarchar(max),
     @CreatedAtUtc datetime2(3))
RETURNS char(64)
AS
BEGIN
    DECLARE @Header varchar(1000) =
        ISNULL(@PrevHash, 'GENESIS') + '|' + ISNULL(CONVERT(varchar(30), @ActorUserId), '') + '|' +
        @EntityType + '|' + CONVERT(varchar(30), @EntityId) + '|' + @Action + '|' +
        CONVERT(varchar(30), @CreatedAtUtc, 126);
    DECLARE @Hash binary(32) = HASHBYTES('SHA2_256', @Header);
    DECLARE @Pos int = 1, @Len int = ISNULL(LEN(@OldValueJson), 0);
    WHILE @Pos <= @Len
    BEGIN
        SET @Hash = HASHBYTES('SHA2_256',
            CONVERT(varbinary(32), @Hash) + CONVERT(varbinary(6000), SUBSTRING(@OldValueJson, @Pos, 3000)));
        SET @Pos += 3000;
    END
    SET @Pos = 1; SET @Len = ISNULL(LEN(@NewValueJson), 0);
    WHILE @Pos <= @Len
    BEGIN
        SET @Hash = HASHBYTES('SHA2_256',
            CONVERT(varbinary(32), @Hash) + CONVERT(varbinary(6000), SUBSTRING(@NewValueJson, @Pos, 3000)));
        SET @Pos += 3000;
    END
    RETURN CONVERT(char(64), @Hash, 2);
END;
GO

CREATE PROCEDURE siem.usp_WriteAudit
    @EntityType varchar(50),
    @EntityId   bigint,
    @Action     varchar(20),
    @OldValueJson nvarchar(max) = NULL,
    @NewValueJson nvarchar(max) = NULL
AS
BEGIN
    SET NOCOUNT ON;
    DECLARE @Actor bigint = TRY_CAST(SESSION_CONTEXT(N'UserId') AS bigint);
    DECLARE @Now datetime2(3) = SYSUTCDATETIME();
    EXEC sys.sp_getapplock @Resource = N'siem.AuditLog.Chain', @LockMode = 'Exclusive',
                           @LockOwner = 'Transaction', @LockTimeout = 10000;
    DECLARE @Prev char(64) = (SELECT TOP (1) EntryHash FROM siem.AuditLog ORDER BY AuditId DESC);
    DECLARE @Hash char(64) = siem.fn_AuditEntryHash(
        @Prev, @Actor, @EntityType, @EntityId, @Action, @OldValueJson, @NewValueJson, @Now);
    INSERT siem.AuditLog (ActorUserId, EntityType, EntityId, Action,
                          OldValueJson, NewValueJson, PrevHash, EntryHash, CreatedAtUtc)
    VALUES (@Actor, @EntityType, @EntityId, @Action,
            @OldValueJson, @NewValueJson, @Prev, @Hash, @Now);
END;
GO

CREATE PROCEDURE siem.usp_VerifyAuditChain
AS
BEGIN
    SET NOCOUNT ON;
    DECLARE @Checked bigint = 0, @Broken bigint = 0, @ExpectedPrev char(64) = NULL;
    DECLARE @AuditId bigint, @Actor bigint, @Entity varchar(50), @EntityId bigint,
            @Action varchar(20), @Old nvarchar(max), @New nvarchar(max),
            @Prev char(64), @Hash char(64), @Created datetime2(3);
    DECLARE c CURSOR LOCAL FAST_FORWARD FOR
        SELECT AuditId, ActorUserId, EntityType, EntityId, Action,
               OldValueJson, NewValueJson, PrevHash, EntryHash, CreatedAtUtc
        FROM siem.AuditLog ORDER BY AuditId;
    OPEN c;
    FETCH NEXT FROM c INTO @AuditId,@Actor,@Entity,@EntityId,@Action,@Old,@New,@Prev,@Hash,@Created;
    WHILE @@FETCH_STATUS = 0
    BEGIN
        SET @Checked += 1;
        IF ISNULL(@Prev,'') <> ISNULL(@ExpectedPrev,'')
           OR @Hash <> siem.fn_AuditEntryHash(@Prev, @Actor, @Entity, @EntityId,
                                              @Action, @Old, @New, @Created)
            SET @Broken += 1;
        SET @ExpectedPrev = @Hash;
        FETCH NEXT FROM c INTO @AuditId,@Actor,@Entity,@EntityId,@Action,@Old,@New,@Prev,@Hash,@Created;
    END
    CLOSE c; DEALLOCATE c;
    SELECT @Checked AS CheckedEntries, @Broken AS BrokenEntries;
END;
GO

/* Audit capture triggers (who / what / before / after, as JSON). */
CREATE TRIGGER siem.trg_Incidents_Audit ON siem.Incidents AFTER INSERT, UPDATE, DELETE AS
BEGIN
    SET NOCOUNT ON;
    DECLARE @Id bigint, @Old nvarchar(max), @New nvarchar(max), @Action varchar(20);
    DECLARE c CURSOR LOCAL FAST_FORWARD FOR
        SELECT ISNULL(i.IncidentId, d.IncidentId),
               CASE WHEN d.IncidentId IS NULL THEN 'create'
                    WHEN i.IncidentId IS NULL THEN 'delete' ELSE 'update' END,
               (SELECT d.Status AS status, d.PriorityCode AS priority, d.AssignedToUserId AS assigned_to
                FOR JSON PATH, WITHOUT_ARRAY_WRAPPER),
               (SELECT i.Status AS status, i.PriorityCode AS priority, i.AssignedToUserId AS assigned_to,
                       i.Title AS title
                FOR JSON PATH, WITHOUT_ARRAY_WRAPPER)
        FROM inserted i FULL OUTER JOIN deleted d ON d.IncidentId = i.IncidentId;
    OPEN c; FETCH NEXT FROM c INTO @Id, @Action, @Old, @New;
    WHILE @@FETCH_STATUS = 0
    BEGIN
        EXEC siem.usp_WriteAudit 'incident', @Id, @Action, @Old, @New;
        FETCH NEXT FROM c INTO @Id, @Action, @Old, @New;
    END
    CLOSE c; DEALLOCATE c;
END;
GO
CREATE TRIGGER siem.trg_Alerts_Audit ON siem.Alerts AFTER INSERT, UPDATE, DELETE AS
BEGIN
    SET NOCOUNT ON;
    DECLARE @Id bigint, @Old nvarchar(max), @New nvarchar(max), @Action varchar(20);
    DECLARE c CURSOR LOCAL FAST_FORWARD FOR
        SELECT ISNULL(i.AlertId, d.AlertId),
               CASE WHEN d.AlertId IS NULL THEN 'create'
                    WHEN i.AlertId IS NULL THEN 'delete' ELSE 'update' END,
               (SELECT d.Status AS status, d.RiskScore AS risk_score, d.AssignedToUserId AS assigned_to
                FOR JSON PATH, WITHOUT_ARRAY_WRAPPER),
               (SELECT i.Status AS status, i.RiskScore AS risk_score, i.AssignedToUserId AS assigned_to,
                       i.Title AS title
                FOR JSON PATH, WITHOUT_ARRAY_WRAPPER)
        FROM inserted i FULL OUTER JOIN deleted d ON d.AlertId = i.AlertId;
    OPEN c; FETCH NEXT FROM c INTO @Id, @Action, @Old, @New;
    WHILE @@FETCH_STATUS = 0
    BEGIN
        EXEC siem.usp_WriteAudit 'alert', @Id, @Action, @Old, @New;
        FETCH NEXT FROM c INTO @Id, @Action, @Old, @New;
    END
    CLOSE c; DEALLOCATE c;
END;
GO
CREATE TRIGGER siem.trg_Users_Audit ON siem.Users AFTER INSERT, UPDATE, DELETE AS
BEGIN
    SET NOCOUNT ON;
    DECLARE @Id bigint, @Old nvarchar(max), @New nvarchar(max), @Action varchar(20);
    DECLARE c CURSOR LOCAL FAST_FORWARD FOR
        SELECT ISNULL(i.UserId, d.UserId),
               CASE WHEN d.UserId IS NULL THEN 'create'
                    WHEN i.UserId IS NULL THEN 'delete' ELSE 'update' END,
               (SELECT d.Email AS email, d.IsActive AS is_active FOR JSON PATH, WITHOUT_ARRAY_WRAPPER),
               (SELECT i.Email AS email, i.IsActive AS is_active, i.FullName AS full_name
                FOR JSON PATH, WITHOUT_ARRAY_WRAPPER)
        FROM inserted i FULL OUTER JOIN deleted d ON d.UserId = i.UserId;
    OPEN c; FETCH NEXT FROM c INTO @Id, @Action, @Old, @New;
    WHILE @@FETCH_STATUS = 0
    BEGIN
        EXEC siem.usp_WriteAudit 'user', @Id, @Action, @Old, @New;
        FETCH NEXT FROM c INTO @Id, @Action, @Old, @New;
    END
    CLOSE c; DEALLOCATE c;
END;
GO
CREATE TRIGGER siem.trg_Assets_Audit ON siem.Assets AFTER INSERT, UPDATE, DELETE AS
BEGIN
    SET NOCOUNT ON;
    DECLARE @Id bigint, @Old nvarchar(max), @New nvarchar(max), @Action varchar(20);
    DECLARE c CURSOR LOCAL FAST_FORWARD FOR
        SELECT ISNULL(i.AssetId, d.AssetId),
               CASE WHEN d.AssetId IS NULL THEN 'create'
                    WHEN i.AssetId IS NULL THEN 'delete' ELSE 'update' END,
               (SELECT d.Hostname AS hostname, d.Status AS status FOR JSON PATH, WITHOUT_ARRAY_WRAPPER),
               (SELECT i.Hostname AS hostname, i.Status AS status, i.SeverityId AS severity_id
                FOR JSON PATH, WITHOUT_ARRAY_WRAPPER)
        FROM inserted i FULL OUTER JOIN deleted d ON d.AssetId = i.AssetId;
    OPEN c; FETCH NEXT FROM c INTO @Id, @Action, @Old, @New;
    WHILE @@FETCH_STATUS = 0
    BEGIN
        EXEC siem.usp_WriteAudit 'asset', @Id, @Action, @Old, @New;
        FETCH NEXT FROM c INTO @Id, @Action, @Old, @New;
    END
    CLOSE c; DEALLOCATE c;
END;
GO

/* ============================================================================
   STORED PROCEDURES — the transactional API surface.
   Multi-step work is atomic: XACT_ABORT + TRY/CATCH + explicit transaction.
   ============================================================================ */
CREATE TYPE siem.AlertIdList AS TABLE (AlertId bigint NOT NULL PRIMARY KEY);
GO

/* Idempotent ingestion: retrying a collector delivery never duplicates. */
CREATE PROCEDURE siem.usp_IngestEvent
    @LogSourceId bigint,
    @ExternalEventId nvarchar(200),
    @EventTimeUtc datetime2(3),
    @EventType varchar(80),
    @SeverityId tinyint,
    @Message nvarchar(4000),
    @AssetId bigint = NULL,
    @SourceIp varchar(45) = NULL,
    @DestinationIp varchar(45) = NULL,
    @Username nvarchar(150) = NULL,
    @Outcome varchar(10) = NULL,
    @NormalizedJson nvarchar(max) = NULL,
    @EventId bigint OUTPUT,
    @WasInserted bit OUTPUT
AS
BEGIN
    SET NOCOUNT ON;
    SET XACT_ABORT ON;
    IF @ExternalEventId IS NULL OR LTRIM(RTRIM(@ExternalEventId)) = N''
        THROW 50020, 'ExternalEventId is required for idempotent ingestion.', 1;
    BEGIN TRY
        BEGIN TRANSACTION;
        SET @EventId = NULL;  -- SELECT-assignment leaves stale value if no row matches
        SELECT @EventId = EventId
        FROM siem.SecurityEvents WITH (UPDLOCK, HOLDLOCK)
        WHERE LogSourceId = @LogSourceId
          AND ExternalEventId = @ExternalEventId
          AND EventTimeUtc = @EventTimeUtc;

        IF @EventId IS NOT NULL
        BEGIN
            SET @WasInserted = 0;
        END
        ELSE
        BEGIN
            INSERT siem.SecurityEvents
                (LogSourceId, ExternalEventId, EventTimeUtc, EventType, SeverityId, Message,
                 AssetId, SourceIp, DestinationIp, Username, Outcome, NormalizedJson)
            VALUES
                (@LogSourceId, @ExternalEventId, @EventTimeUtc, @EventType, @SeverityId, @Message,
                 @AssetId, @SourceIp, @DestinationIp, @Username, @Outcome, @NormalizedJson);
            SET @EventId = CONVERT(bigint, SCOPE_IDENTITY());
            SET @WasInserted = 1;
            UPDATE siem.LogSources
            SET LastEventAtUtc = CASE WHEN LastEventAtUtc IS NULL OR LastEventAtUtc < @EventTimeUtc
                                      THEN @EventTimeUtc ELSE LastEventAtUtc END,
                Status = 'healthy'
            WHERE LogSourceId = @LogSourceId;
        END
        COMMIT TRANSACTION;
    END TRY
    BEGIN CATCH
        IF @@TRANCOUNT > 0 ROLLBACK TRANSACTION;
        THROW;
    END CATCH
END;
GO

/* Escalate alerts into ONE incident atomically:
   incident + alert links + affected assets + alert status, or nothing. */
CREATE PROCEDURE siem.usp_CreateIncidentFromAlerts
    @AlertIds siem.AlertIdList READONLY,
    @Title nvarchar(300),
    @Category varchar(30),
    @PriorityCode varchar(2),
    @SeverityId tinyint,
    @AssignedToUserId bigint = NULL,
    @Description nvarchar(max) = NULL,
    @IncidentId bigint OUTPUT
AS
BEGIN
    SET NOCOUNT ON;
    SET XACT_ABORT ON;
    BEGIN TRY
        BEGIN TRANSACTION;
        IF EXISTS (SELECT 1 FROM @AlertIds a
                   LEFT JOIN siem.Alerts al ON al.AlertId = a.AlertId
                   WHERE al.AlertId IS NULL)
            THROW 50020, 'One or more alerts do not exist.', 1;
        IF NOT EXISTS (SELECT 1 FROM @AlertIds)
            THROW 50021, 'At least one alert is required.', 1;

        DECLARE @Actor bigint = TRY_CAST(SESSION_CONTEXT(N'UserId') AS bigint);
        DECLARE @NewIncident TABLE (IncidentId bigint NOT NULL);

        INSERT siem.Incidents
            (Title, Description, Category, PriorityCode, SeverityId,
             AssignedToUserId, ReportedByUserId, DepartmentId, DetectedAtUtc)
        OUTPUT inserted.IncidentId INTO @NewIncident
        SELECT @Title, @Description, @Category, @PriorityCode, @SeverityId,
               @AssignedToUserId, @Actor,
               (SELECT TOP (1) DepartmentId FROM siem.Alerts
                WHERE AlertId IN (SELECT AlertId FROM @AlertIds) ORDER BY AlertId),
               (SELECT MIN(FirstSeenAtUtc) FROM siem.Alerts
                WHERE AlertId IN (SELECT AlertId FROM @AlertIds));

        SELECT @IncidentId = IncidentId FROM @NewIncident;

        INSERT siem.IncidentAlerts (IncidentId, AlertId, LinkedByUserId)
        SELECT @IncidentId, AlertId, @Actor FROM @AlertIds;

        INSERT siem.IncidentAssets (IncidentId, AssetId)
        SELECT DISTINCT @IncidentId, AssetId
        FROM siem.Alerts
        WHERE AlertId IN (SELECT AlertId FROM @AlertIds) AND AssetId IS NOT NULL;

        UPDATE siem.Alerts
        SET Status = 'escalated',
            AssignedToUserId = ISNULL(AssignedToUserId, @AssignedToUserId)
        WHERE AlertId IN (SELECT AlertId FROM @AlertIds)
          AND Status IN ('new','triaged');

        COMMIT TRANSACTION;
    END TRY
    BEGIN CATCH
        IF @@TRANCOUNT > 0 ROLLBACK TRANSACTION;
        THROW;
    END CATCH
END;
GO


/* Create or refresh an alert by fingerprint: a repeat firing increments
   OccurrenceCount on the live alert instead of flooding the queue.
   DepartmentId is backfilled from the asset so RLS scoping is always set.
   NOTE: alert suppressions are checked by the caller (console simulator)
   before calling this procedure; the procedure itself does not enforce
   suppressions, so direct SQL callers must check AlertSuppressions first. */
CREATE PROCEDURE siem.usp_CreateAlert
    @RuleId bigint = NULL,
    @RuleVersion int = NULL,
    @AssetId bigint = NULL,
    @Title nvarchar(300),
    @SeverityId tinyint,
    @RiskScore tinyint,
    @Fingerprint varchar(200),
    @AssignedToUserId bigint = NULL,
    @AlertId bigint OUTPUT,
    @WasNew bit OUTPUT
AS
BEGIN
    SET NOCOUNT ON;
    SET XACT_ABORT ON;
    BEGIN TRY
        BEGIN TRANSACTION;
        SET @AlertId = NULL;  -- SELECT-assignment leaves stale value if no row matches
        SELECT @AlertId = AlertId
        FROM siem.Alerts WITH (UPDLOCK, HOLDLOCK)
        WHERE Fingerprint = @Fingerprint AND Status IN ('new','triaged','escalated');
        IF @AlertId IS NOT NULL
        BEGIN
            UPDATE siem.Alerts
            SET OccurrenceCount = OccurrenceCount + 1,
                LastSeenAtUtc = SYSUTCDATETIME(),
                RiskScore = CASE WHEN @RiskScore > RiskScore THEN @RiskScore ELSE RiskScore END
            WHERE AlertId = @AlertId;
            SET @WasNew = 0;
        END
        ELSE
        BEGIN
            INSERT siem.Alerts (RuleId, RuleVersion, AssetId, DepartmentId, Title,
                                SeverityId, RiskScore, AssignedToUserId, Fingerprint)
            SELECT @RuleId, @RuleVersion, @AssetId,
                   (SELECT DepartmentId FROM siem.Assets WHERE AssetId = @AssetId),
                   @Title, @SeverityId, @RiskScore, @AssignedToUserId, @Fingerprint;
            SET @AlertId = CONVERT(bigint, SCOPE_IDENTITY());
            SET @WasNew = 1;
        END
        COMMIT TRANSACTION;
    END TRY
    BEGIN CATCH
        IF @@TRANCOUNT > 0 ROLLBACK TRANSACTION;
        THROW;
    END CATCH
END;
GO

/* Optimistic-concurrency-safe transition: caller passes the RowVer they saw;
   a concurrent edit makes this fail loudly instead of silently overwriting. */
CREATE PROCEDURE siem.usp_TransitionIncident
    @IncidentId bigint,
    @NewStatus varchar(15),
    @RootCause nvarchar(max) = NULL,
    @ExpectedRowVer binary(8) = NULL
AS
BEGIN
    SET NOCOUNT ON;
    SET XACT_ABORT ON;
    UPDATE siem.Incidents
    SET Status = @NewStatus,
        RootCause = ISNULL(@RootCause, RootCause),
        -- CK_Incidents_ClosedConsistency: closed requires ClosedAtUtc,
        -- every other status (incl. reopened) requires it NULL.
        ClosedAtUtc = CASE WHEN @NewStatus = 'closed'
                           THEN ISNULL(ClosedAtUtc, SYSUTCDATETIME()) ELSE NULL END
    WHERE IncidentId = @IncidentId
      AND (@ExpectedRowVer IS NULL OR RowVer = @ExpectedRowVer);
    IF @@ROWCOUNT = 0
        THROW 50022, 'Incident not found or was modified concurrently (rowversion mismatch).', 1;
END;
GO

CREATE PROCEDURE siem.usp_AssignIncident
    @IncidentId bigint,
    @AssignedToUserId bigint,
    @ExpectedRowVer binary(8) = NULL
AS
BEGIN
    SET NOCOUNT ON;
    SET XACT_ABORT ON;
    UPDATE siem.Incidents
    SET AssignedToUserId = @AssignedToUserId
    WHERE IncidentId = @IncidentId
      AND (@ExpectedRowVer IS NULL OR RowVer = @ExpectedRowVer);
    IF @@ROWCOUNT = 0
        THROW 50023, 'Incident not found or was modified concurrently (rowversion mismatch).', 1;
END;
GO

/* ============================================================================
   VIEWS — SOC operational read models
   ============================================================================ */
CREATE VIEW siem.v_OpenAlertQueue WITH SCHEMABINDING AS
SELECT a.AlertId, a.PublicId, a.Title, s.Code AS Severity, a.RiskScore, a.RiskBand,
       a.Status, a.OccurrenceCount, ast.Hostname, u.FullName AS AssignedAnalyst,
       a.FirstSeenAtUtc, a.LastSeenAtUtc
FROM siem.Alerts a
JOIN siem.SeverityLevels s ON s.SeverityId = a.SeverityId
LEFT JOIN siem.Assets ast ON ast.AssetId = a.AssetId
LEFT JOIN siem.Users u ON u.UserId = a.AssignedToUserId
WHERE a.Status IN ('new','triaged','escalated');
GO

CREATE VIEW siem.v_OpenIncidents WITH SCHEMABINDING AS
SELECT i.IncidentId, i.IncidentNumber, i.Title, i.Category, i.PriorityCode,
       s.Code AS Severity, i.Status, u.FullName AS AssignedAnalyst,
       i.DetectedAtUtc, i.ResponseDueAtUtc, i.ResolutionDueAtUtc,
       CAST(CASE WHEN i.RespondedAtUtc IS NULL AND SYSUTCDATETIME() > i.ResponseDueAtUtc
                 THEN 1 ELSE 0 END AS bit) AS IsResponseSlaBreached,
       CAST(CASE WHEN SYSUTCDATETIME() > i.ResolutionDueAtUtc
                 THEN 1 ELSE 0 END AS bit) AS IsResolutionSlaBreached
FROM siem.Incidents i
JOIN siem.SeverityLevels s ON s.SeverityId = i.SeverityId
LEFT JOIN siem.Users u ON u.UserId = i.AssignedToUserId
WHERE i.Status <> 'closed';
GO

CREATE VIEW siem.v_AssetRisk WITH SCHEMABINDING AS
SELECT ast.AssetId, ast.Hostname, sev.Code AS Criticality, ast.IsInternetFacing,
       COUNT(DISTINCT a.AlertId) AS OpenAlerts,
       COUNT(DISTINCT i.IncidentId) AS OpenIncidents,
       COUNT(DISTINCT av.VulnerabilityId) AS OpenVulnerabilities,
       ISNULL(MAX(a.RiskScore), 0) AS HighestAlertRisk
FROM siem.Assets ast
JOIN siem.SeverityLevels sev ON sev.SeverityId = ast.SeverityId
LEFT JOIN siem.Alerts a ON a.AssetId = ast.AssetId AND a.Status IN ('new','triaged','escalated')
LEFT JOIN siem.IncidentAssets ia ON ia.AssetId = ast.AssetId
LEFT JOIN siem.Incidents i ON i.IncidentId = ia.IncidentId AND i.Status <> 'closed'
LEFT JOIN siem.AssetVulnerabilities av ON av.AssetId = ast.AssetId AND av.Status = 'open'
WHERE ast.DeletedAtUtc IS NULL
GROUP BY ast.AssetId, ast.Hostname, sev.Code, ast.IsInternetFacing;
GO

CREATE VIEW siem.v_AnalystWorkload WITH SCHEMABINDING AS
SELECT u.UserId, u.FullName,
       COUNT(DISTINCT a.AlertId) AS OpenAlerts,
       COUNT(DISTINCT i.IncidentId) AS OpenIncidents
FROM siem.Users u
LEFT JOIN siem.Alerts a ON a.AssignedToUserId = u.UserId AND a.Status IN ('new','triaged','escalated')
LEFT JOIN siem.Incidents i ON i.AssignedToUserId = u.UserId AND i.Status <> 'closed'
WHERE u.DeletedAtUtc IS NULL AND u.IsActive = 1
GROUP BY u.UserId, u.FullName;
GO

CREATE VIEW siem.v_IncidentMttr WITH SCHEMABINDING AS
SELECT PriorityCode,
       COUNT_BIG(*) AS ClosedIncidents,
       AVG(CONVERT(float, DATEDIFF(minute, DetectedAtUtc, ClosedAtUtc)) / 60.0) AS AvgResolutionHours,
       AVG(CONVERT(float, DATEDIFF(minute, DetectedAtUtc, RespondedAtUtc))) AS AvgResponseMinutes
FROM siem.Incidents
WHERE Status = 'closed' AND ClosedAtUtc IS NOT NULL
GROUP BY PriorityCode;
GO

/* ============================================================================
   ROW-LEVEL SECURITY
   Application sets SESSION_CONTEXT(N'UserId') and SESSION_CONTEXT(N'IsAdmin')
   per session and connects as a non-owner user in role siem_app.
   FILTER predicates scope reads; BLOCK predicates stop out-of-scope writes.
   (Members of sysadmin/db_owner bypass RLS — never run the app as owner.)
   ============================================================================ */
CREATE FUNCTION rls.fn_IncidentPredicate
    (@DepartmentId bigint, @AssignedToUserId bigint, @ReportedByUserId bigint)
RETURNS TABLE WITH SCHEMABINDING AS
RETURN SELECT 1 AS IsVisible
WHERE TRY_CAST(SESSION_CONTEXT(N'IsAdmin') AS bit) = 1
   OR @AssignedToUserId = TRY_CAST(SESSION_CONTEXT(N'UserId') AS bigint)
   OR @ReportedByUserId = TRY_CAST(SESSION_CONTEXT(N'UserId') AS bigint)
   OR EXISTS (SELECT 1 FROM siem.UserDepartmentAccess uda
              WHERE uda.UserId = TRY_CAST(SESSION_CONTEXT(N'UserId') AS bigint)
                AND uda.DepartmentId = @DepartmentId);
GO
CREATE FUNCTION rls.fn_AlertPredicate
    (@DepartmentId bigint, @AssignedToUserId bigint)
RETURNS TABLE WITH SCHEMABINDING AS
RETURN SELECT 1 AS IsVisible
WHERE TRY_CAST(SESSION_CONTEXT(N'IsAdmin') AS bit) = 1
   OR @AssignedToUserId = TRY_CAST(SESSION_CONTEXT(N'UserId') AS bigint)
   OR EXISTS (SELECT 1 FROM siem.UserDepartmentAccess uda
              WHERE uda.UserId = TRY_CAST(SESSION_CONTEXT(N'UserId') AS bigint)
                AND uda.DepartmentId = @DepartmentId);
GO
CREATE FUNCTION rls.fn_AssetPredicate
    (@DepartmentId bigint, @OwnerUserId bigint)
RETURNS TABLE WITH SCHEMABINDING AS
RETURN SELECT 1 AS IsVisible
WHERE TRY_CAST(SESSION_CONTEXT(N'IsAdmin') AS bit) = 1
   OR @OwnerUserId = TRY_CAST(SESSION_CONTEXT(N'UserId') AS bigint)
   OR EXISTS (SELECT 1 FROM siem.UserDepartmentAccess uda
              WHERE uda.UserId = TRY_CAST(SESSION_CONTEXT(N'UserId') AS bigint)
                AND uda.DepartmentId = @DepartmentId);
GO

CREATE SECURITY POLICY siem.IncidentRls
    ADD FILTER PREDICATE rls.fn_IncidentPredicate(DepartmentId, AssignedToUserId, ReportedByUserId)
        ON siem.Incidents,
    ADD BLOCK PREDICATE rls.fn_IncidentPredicate(DepartmentId, AssignedToUserId, ReportedByUserId)
        ON siem.Incidents AFTER INSERT,
    ADD BLOCK PREDICATE rls.fn_IncidentPredicate(DepartmentId, AssignedToUserId, ReportedByUserId)
        ON siem.Incidents AFTER UPDATE
WITH (STATE = ON, SCHEMABINDING = ON);
GO
CREATE SECURITY POLICY siem.AlertRls
    ADD FILTER PREDICATE rls.fn_AlertPredicate(DepartmentId, AssignedToUserId)
        ON siem.Alerts,
    ADD BLOCK PREDICATE rls.fn_AlertPredicate(DepartmentId, AssignedToUserId)
        ON siem.Alerts AFTER INSERT,
    ADD BLOCK PREDICATE rls.fn_AlertPredicate(DepartmentId, AssignedToUserId)
        ON siem.Alerts AFTER UPDATE
WITH (STATE = ON, SCHEMABINDING = ON);
GO
CREATE SECURITY POLICY siem.AssetRls
    ADD FILTER PREDICATE rls.fn_AssetPredicate(DepartmentId, OwnerUserId)
        ON siem.Assets,
    ADD BLOCK PREDICATE rls.fn_AssetPredicate(DepartmentId, OwnerUserId)
        ON siem.Assets AFTER INSERT,
    ADD BLOCK PREDICATE rls.fn_AssetPredicate(DepartmentId, OwnerUserId)
        ON siem.Assets AFTER UPDATE
WITH (STATE = ON, SCHEMABINDING = ON);
GO

/* ============================================================================
   LEAST-PRIVILEGE DATABASE ROLES
   Create logins/users separately and add them to exactly one role.
   ============================================================================ */
IF DATABASE_PRINCIPAL_ID(N'siem_app') IS NULL CREATE ROLE siem_app;
IF DATABASE_PRINCIPAL_ID(N'siem_ingestor') IS NULL CREATE ROLE siem_ingestor;
IF DATABASE_PRINCIPAL_ID(N'siem_readonly') IS NULL CREATE ROLE siem_readonly;
IF DATABASE_PRINCIPAL_ID(N'siem_auditor') IS NULL CREATE ROLE siem_auditor;
GO

GRANT SELECT, INSERT, UPDATE ON SCHEMA::siem TO siem_app;
GRANT DELETE ON siem.Departments TO siem_app;
GRANT DELETE ON siem.AssetGroups TO siem_app;
GRANT DELETE ON siem.AssetGroupMembers TO siem_app;
GRANT DELETE ON siem.RolePermissions TO siem_app;
GRANT DELETE ON siem.UserRoles TO siem_app;
GRANT DELETE ON siem.UserDepartmentAccess TO siem_app;
GRANT DELETE ON siem.RuleTechniques TO siem_app;
GRANT DELETE ON siem.AlertSuppressions TO siem_app;
/* Append-only means append-only, even if a trigger is ever disabled. */
DENY UPDATE, DELETE ON siem.AuditLog TO siem_app;
DENY UPDATE, DELETE ON siem.IncidentTimeline TO siem_app;
DENY DELETE ON siem.Evidence TO siem_app;  -- UPDATE allowed only for IsLegalHold (trigger-enforced)
DENY INSERT ON siem.AuditLog TO siem_app;  -- only via usp_WriteAudit (ownership chaining)
/* Least privilege: the app role must not grant itself access or tamper with
   the append-only event store. Identity/RBAC/policy changes are admin work. */
DENY INSERT, UPDATE, DELETE ON siem.Users TO siem_app;
DENY INSERT, UPDATE, DELETE ON siem.Roles TO siem_app;
DENY INSERT, UPDATE, DELETE ON siem.Permissions TO siem_app;
DENY INSERT, UPDATE, DELETE ON siem.RolePermissions TO siem_app;
DENY INSERT, UPDATE, DELETE ON siem.UserRoles TO siem_app;
DENY INSERT, UPDATE, DELETE ON siem.UserDepartmentAccess TO siem_app;
DENY INSERT, UPDATE, DELETE ON siem.SlaPolicies TO siem_app;
DENY INSERT, UPDATE, DELETE ON siem.RetentionPolicies TO siem_app;
DENY INSERT, UPDATE, DELETE ON siem.SchemaMigrations TO siem_app;
DENY UPDATE, DELETE ON siem.SecurityEvents TO siem_app;
DENY UPDATE, DELETE ON siem.DetectionRuleVersions TO siem_app;
GRANT EXECUTE ON TYPE::siem.AlertIdList TO siem_app;
GRANT EXECUTE ON siem.usp_CreateIncidentFromAlerts TO siem_app;
GRANT EXECUTE ON siem.usp_CreateAlert TO siem_app;
GRANT EXECUTE ON siem.usp_TransitionIncident TO siem_app;
GRANT EXECUTE ON siem.usp_AssignIncident TO siem_app;
GRANT EXECUTE ON siem.usp_IngestEvent TO siem_app, siem_ingestor;
GRANT EXECUTE ON siem.usp_VerifyAuditChain TO siem_app, siem_auditor;

GRANT SELECT ON SCHEMA::siem TO siem_readonly, siem_auditor;
/* Catalog visibility: without VIEW DEFINITION, sys.* counts (RLS policies,
   indexes, triggers) silently under-report for the app login. */
GRANT VIEW DEFINITION ON SCHEMA::siem TO siem_app, siem_readonly, siem_auditor;
/* Chain of custody is append-only like the audit log. */
DENY UPDATE, DELETE ON siem.EvidenceCustody TO siem_app;
GRANT INSERT ON siem.SecurityEvents TO siem_ingestor;
GRANT INSERT ON siem.IngestionBatches TO siem_ingestor;
GRANT SELECT, UPDATE ON siem.LogSources TO siem_ingestor;
GRANT SELECT ON siem.Assets TO siem_ingestor;
GO

/* Self-documenting schema (visible in SSMS object properties). */
EXEC sys.sp_addextendedproperty @name = N'MS_Description',
    @value = N'Normalised security events, monthly partitioned. Never ingest secrets/tokens/passwords.',
    @level0type = N'SCHEMA', @level0name = N'siem',
    @level1type = N'TABLE',  @level1name = N'SecurityEvents';
EXEC sys.sp_addextendedproperty @name = N'MS_Description',
    @value = N'Append-only hash-chained audit trail. UPDATE/DELETE denied to application role.',
    @level0type = N'SCHEMA', @level0name = N'siem',
    @level1type = N'TABLE',  @level1name = N'AuditLog';
EXEC sys.sp_addextendedproperty @name = N'MS_Description',
    @value = N'Authorisation identities only. Authentication is delegated to an IdP; no passwords stored.',
    @level0type = N'SCHEMA', @level0name = N'siem',
    @level1type = N'TABLE',  @level1name = N'Users';
EXEC sys.sp_addextendedproperty @name = N'MS_Description',
    @value = N'System-versioned temporal table: full asset history in AssetsHistory (FOR SYSTEM_TIME).',
    @level0type = N'SCHEMA', @level0name = N'siem',
    @level1type = N'TABLE',  @level1name = N'Assets';
GO

PRINT 'Professional SIEM schema created. Now run 02-seed.sql.';
GO
