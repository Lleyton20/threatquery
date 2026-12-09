-- Hunt: DNS tunneling - data hidden in oversized subdomain labels
-- MITRE ATT&CK: T1071.004 - Application Layer Protocol: DNS (Command and Control) / T1048.003 - Exfiltration Over Unencrypted Non-C2 Protocol
-- Hypothesis: DNS is rarely blocked, so attackers encode stolen data (or
-- C2 commands) into the subdomain labels of queries to a domain they
-- control. Encoded data is long and random-looking, so the first label of
-- a tunneling query is far longer than any legitimate hostname label
-- (real ones are short words like "www", "api", "mail"). Volume matters
-- too: exfiltration needs many queries, not one.
-- True positive: dozens to hundreds of queries from one host to a single
-- rare domain, first labels 40+ characters of high-entropy text, often
-- TXT record type (TXT can carry larger payloads in responses).
-- Benign explanations: some CDNs and anti-spam / DNS-reputation services
-- encode hashes into labels, and Chrome's random-host probes use short
-- random labels - both stay well under the length and volume thresholds
-- used here, and they use widely known domains.
SELECT host,
       user_name,
       domain,
       COUNT(*) AS long_label_queries,
       MAX(LENGTH(SUBSTR(query_name, 1, INSTR(query_name, '.') - 1)))
           AS max_first_label_len,
       MIN(ts) AS first_seen,
       MAX(ts) AS last_seen
FROM dns_queries
WHERE LENGTH(SUBSTR(query_name, 1, INSTR(query_name, '.') - 1)) > 30
GROUP BY host, user_name, domain
HAVING COUNT(*) >= 20
ORDER BY long_label_queries DESC;
