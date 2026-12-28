# Our changes to the ESCU rules

We ran modified copies of eight rules from [Splunk Security Content](https://github.com/splunk/security_content) (Apache License 2.0, Copyright Splunk Inc.). The original rules are not included here.

| ESCU rule | Findings | What we changed |
|---|---|---|
| Remote Process Instantiation via WinRM and PowerShell | 2 | Earlier step added |
| Windows Sensitive Registry Hive Dump Via CommandLine | 3 | Earlier step added |
| Ntdsutil Export NTDS | 1 | Earlier step added |
| Windows Process Command Line With Agentic Intent Identifier | 7 | One finding per machine per day, setup activity removed, earlier step added |
| Azure AD Service Principal Created | 1 | Lab admin filter, earlier step added |
| Azure AD Successful Authentication From Different Ips | 2 | Lab admin filter |
| Azure AD Global Administrator Role Assigned | 2 | Lab admin filter, earlier step added |
| Azure AD Privileged Role Assigned | 0 | Lab admin filter. Skips Global Administrator, because the rule above already covers it |

All copies were pinned to the lab index and a fixed time window, and carried a campaign tag so Splunk grouped them into one investigation.

## Do not copy the lab admin filter

It hides activity by two lab admin accounts when every source address is already known. In this attack, an admin account was used through the company's own gateway. If one of the two filtered accounts had been stolen instead, the filter would have hidden it.
