-- seed-console.sql — populate the local console (SIEM_APP) with the same
-- fictional demo story as the Muse Space: P1 malware on WS-FIN-014 and
-- P2 SSH brute force. Run once in SSMS against SIEM_APP. Safe to re-run:
-- it does nothing if alerts already exist.
USE SIEM_APP;
GO
IF EXISTS (SELECT 1 FROM dbo.alerts)
BEGIN
  PRINT 'Console already has data - seed skipped.';
END
ELSE
BEGIN
  INSERT INTO dbo.assets (hostname, type, department, severity, status, internet_facing) VALUES
    ('WS-FIN-014','workstation','Finance','critical','active',0),
    ('SRV-DC-01','domain-controller','IT','critical','active',0),
    ('SRV-WEB-02','web-server','IT','high','active',1),
    ('WS-HR-007','workstation','HR','medium','active',0),
    ('SRV-DB-03','database-server','Finance','high','active',0);

  INSERT INTO dbo.security_events (source, event_type, outcome, severity, asset, username, source_ip, message) VALUES
    ('EDR','malware-detected','blocked','critical','WS-FIN-014','a.rahman','203.0.113.44','Malware detected and quarantined'),
    ('Firewall','ssh-login-failed','failure','high','SRV-WEB-02','root','198.51.100.44','Repeated SSH login failures'),
    ('Firewall','port-scan','blocked','medium','SRV-WEB-02',NULL,'198.51.100.44','Port scan detected'),
    ('EDR','process-created','success','low','WS-HR-007','s.ahmed',NULL,'Unusual process started'),
    ('AD','login-success','success','low','SRV-DC-01','admin',NULL,'Admin login');

  INSERT INTO dbo.alerts (title, rule_name, mitre, asset, severity, risk_score, status, fingerprint, occurrences) VALUES
    ('Malware detected on WS-FIN-014','EDR Malware Detection','T1204','WS-FIN-014','critical',96,'investigating','malware-ws-fin-014',3),
    ('SSH brute force against SRV-WEB-02','SSH Brute Force','T1110','SRV-WEB-02','high',82,'acknowledged','ssh-brute-srv-web-02',12),
    ('Port scan from external IP','Network Port Scan','T1046','SRV-WEB-02','medium',55,'new','portscan-srv-web-02',1),
    ('Unusual process on WS-HR-007','Suspicious Process','T1059','WS-HR-007','low',34,'new','process-ws-hr-007',1);

  INSERT INTO dbo.incidents (number, title, category, priority, severity, status, asset, assignee) VALUES
    ('INC-2026-0001','Malware outbreak on finance workstation','malware','P1','critical','investigating','WS-FIN-014','Muhammad Zain'),
    ('INC-2026-0002','SSH brute force campaign','intrusion','P2','high','triaged','SRV-WEB-02','Ghulam Abbas');

  INSERT INTO dbo.audit_log (actor, action, entity, detail) VALUES
    ('console','seed','SIEM_APP','Console populated with fictional demo story');

  PRINT 'Console seeded: 5 assets, 5 events, 4 alerts, 2 incidents.';
END
GO
