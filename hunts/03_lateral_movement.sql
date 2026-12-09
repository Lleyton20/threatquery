-- Hunt: Lateral movement - one account, many hosts, one hour
-- MITRE ATT&CK: T1021 - Remote Services (Lateral Movement)
-- Hypothesis: After stealing credentials, an attacker pivots: the same
-- account suddenly authenticates to many different hosts in a short
-- period, including servers the user has never touched. Normal users live
-- on one or two machines, so a per-user count of DISTINCT target hosts
-- inside a sliding 60-minute window separates a pivot from daily work.
-- True positive: a single user with 6+ distinct hosts in an hour,
-- especially overnight, including servers or a domain controller, from the
-- user's usual workstation IP (the credential is valid - the behavior is
-- not).
-- Benign explanations: IT administrators and helpdesk staff legitimately
-- touch many machines, and patching / inventory tools authenticate as
-- service accounts - which is why this hunt is read per user, and known
-- admin accounts are reviewed against change tickets rather than ignored.
SELECT user_name,
       MAX(distinct_hosts) AS max_distinct_hosts_in_1h,
       MIN(window_start)   AS first_window_start
FROM (
    SELECT a.user_name AS user_name,
           a.ts        AS window_start,
           COUNT(DISTINCT b.host) AS distinct_hosts
    FROM auth_events a
    JOIN auth_events b
      ON b.user_name = a.user_name
     AND b.success = 1
     AND b.ts >= a.ts
     AND b.ts < datetime(a.ts, '+60 minutes')
    WHERE a.success = 1
    GROUP BY a.user_name, a.ts
    HAVING COUNT(DISTINCT b.host) >= 6
)
GROUP BY user_name
ORDER BY max_distinct_hosts_in_1h DESC;
