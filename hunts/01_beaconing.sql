-- Hunt: Beaconing - periodic check-ins to a rare domain
-- MITRE ATT&CK: T1071.001 - Application Layer Protocol: Web Protocols (Command and Control)
-- Hypothesis: Malware that has infected a host "phones home" to its command
-- and control (C2) server on a timer. Timers are regular in a way human
-- browsing never is, and the C2 domain is usually contacted by very few
-- hosts in the fleet. A host+domain pair with many requests, a very stable
-- interval between them, and a domain seen almost nowhere else is a beacon
-- until proven otherwise.
-- True positive: hundreds of evenly spaced requests from ONE host to a
-- domain no other host touches, often with a small, constant response size
-- and an outdated or unusual user agent.
-- Benign explanations: software update checkers, NTP/monitoring agents, and
-- RSS/feed pollers also poll on timers - but they use well-known vendor
-- domains contacted by many hosts, which the fleet-rarity filter removes.
WITH req AS (
    SELECT host, domain, ts,
           strftime('%s', ts) - strftime('%s',
               LAG(ts) OVER (PARTITION BY host, domain ORDER BY ts))
               AS interval_s
    FROM http_requests
),
stats AS (
    SELECT host, domain,
           COUNT(*)        AS intervals,
           AVG(interval_s) AS avg_interval_s,
           MIN(interval_s) AS min_interval_s,
           MAX(interval_s) AS max_interval_s
    FROM req
    WHERE interval_s IS NOT NULL
    GROUP BY host, domain
    HAVING COUNT(*) >= 40
)
SELECT s.host,
       s.domain,
       s.intervals + 1 AS requests,
       CAST(ROUND(s.avg_interval_s) AS INTEGER) AS avg_interval_s,
       s.min_interval_s,
       s.max_interval_s,
       (SELECT COUNT(DISTINCT h.host) FROM http_requests h
         WHERE h.domain = s.domain) AS fleet_hosts_for_domain
FROM stats s
WHERE (s.max_interval_s - s.min_interval_s) <= 0.35 * s.avg_interval_s
  AND (SELECT COUNT(DISTINCT h.host) FROM http_requests h
        WHERE h.domain = s.domain) <= 2
ORDER BY requests DESC;
