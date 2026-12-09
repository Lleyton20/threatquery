-- Hunt: Suspicious parent processes - shells born from the wrong parent
-- MITRE ATT&CK: T1204.002 - User Execution: Malicious File / T1059.001 - Command and Scripting Interpreter: PowerShell / T1105 - Ingress Tool Transfer
-- Hypothesis: Process lineage is hard for malware to fake. Office
-- documents and web servers have no business spawning shells: a Word
-- document that launches PowerShell is a malicious macro until proven
-- otherwise, and an IIS worker process (w3wp.exe) launching cmd.exe is
-- the signature of a web shell. Normal software spawns predictable
-- children, so a small list of "impossible" parent -> child pairs has a
-- very high signal-to-noise ratio.
-- True positive: winword.exe / excel.exe / outlook.exe -> powershell.exe,
-- cmd.exe, wscript.exe or mshta.exe (often followed by a download tool
-- such as certutil.exe fetching a payload), or w3wp.exe -> cmd.exe.
-- Benign explanations: a few legitimate add-ins and IT-deployed macros
-- run scripts, and developers launch shells from editors - which is why
-- the parent list is limited to Office apps and the web server, and every
-- hit is reviewed with its full command line before escalation.
SELECT ts,
       host,
       user_name,
       parent_process,
       process,
       cmdline
FROM process_events
WHERE LOWER(parent_process) IN
        ('winword.exe', 'excel.exe', 'powerpnt.exe', 'outlook.exe',
         'w3wp.exe')
  AND LOWER(process) IN
        ('powershell.exe', 'cmd.exe', 'wscript.exe', 'cscript.exe',
         'mshta.exe', 'rundll32.exe')
ORDER BY ts;
