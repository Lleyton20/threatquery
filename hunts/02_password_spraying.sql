-- Hunt: Password spraying - one source, many accounts, few attempts each
-- MITRE ATT&CK: T1110.003 - Brute Force: Password Spraying (Credential Access)
-- Hypothesis: Password spraying tries ONE common password against MANY
-- accounts, staying under per-account lockout thresholds. Per-user failure
-- counts look innocent; the giveaway is a single source IP accumulating
-- failed logons across an abnormally wide set of distinct usernames in a
-- short window. A success inside the burst means the spray found a valid
-- password and the account must be treated as compromised.
-- True positive: one (usually external) source IP, 8+ distinct target
-- users failing within 30 minutes, evenly paced attempts, optionally one
-- success near the end of the burst.
-- Benign explanations: a misconfigured service or a user with a stale saved
-- password retries ONE account many times (few distinct users), and SSO /
-- VPN concentrator IPs aggregate many users but with normal success rates
-- and business-hours timing.
SELECT a.src_ip,
       a.ts AS window_start,
       COUNT(DISTINCT b.user_name) AS distinct_users_targeted,
       SUM(CASE WHEN b.success = 0 THEN 1 ELSE 0 END) AS failures,
       SUM(b.success) AS successes
FROM auth_events a
JOIN auth_events b
  ON b.src_ip = a.src_ip
 AND b.ts >= a.ts
 AND b.ts < datetime(a.ts, '+30 minutes')
GROUP BY a.src_ip, a.ts
HAVING COUNT(DISTINCT b.user_name) >= 8
ORDER BY distinct_users_targeted DESC;
