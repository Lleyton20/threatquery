-- Hunt: Off-hours database access - interactive logons nobody scheduled
-- MITRE ATT&CK: T1078 - Valid Accounts (Persistence / Defense Evasion) / T1005 - Data from Local System (Collection)
-- Hypothesis: Production databases have rhythms: application service
-- accounts query them all day and the DBA administers them during
-- business hours. An interactive logon to the database server in the
-- middle of the night - by an account that is neither the DBA nor a
-- service account - breaks that rhythm and is a classic sign of an
-- attacker (or insider) going straight for the data that matters most.
-- True positive: successful password logons to DB-PROD-01 between roughly
-- 21:00 and 06:00 from a regular user's workstation IP, repeated on more
-- than one night.
-- Benign explanations: scheduled batch jobs and backups authenticate as
-- SERVICE accounts (excluded here), and on-call DBAs log on during real
-- incidents - which is why the DBA account is named in the output for
-- review rather than silently filtered out.
SELECT ts,
       user_name,
       src_ip,
       auth_type
FROM auth_events
WHERE host = 'DB-PROD-01'
  AND success = 1
  AND user_name NOT IN ('svc_app', 'svc_backup')
  AND CAST(STRFTIME('%H', ts) AS INTEGER) NOT BETWEEN 6 AND 20
ORDER BY ts;
