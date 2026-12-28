# Five detection rules

Written after studying the attack in AIR-DS-2026-001 (Renzon Cruz, CC BY-NC 4.0). They are lessons applied, not a live catch. Test and tune before use.

**Before you run them:** replace the index, the sourcetypes and `<LAB_ADMIN_IP>` with your own. Create the macros in [helper_macros.md](helper_macros.md), or delete the last three lines of each rule. The `security_content_ctime` macro comes with ESCU.

## [Application signs in from a new address](app_signin_from_new_address.spl)

A service principal signed in from an address first used more than one hour after the application was first seen.

- **MITRE ATT&CK:** T1078.004
- **Data:** Entra service principal sign-in logs
- **Note:** The one-hour baseline suits a short dataset. In production, compare with 30 days or more of history.

## [Azure Run Command used by an application](azure_run_command_by_application.spl)

A service principal, not a person, used Azure Run Command to run scripts on virtual machines.

- **MITRE ATT&CK:** T1651
- **Data:** Azure Activity logs, Entra sign-in logs
- **Note:** The machine name pattern fits this lab (letters then digits). Change it for your naming.

## [Certificate issued to one account in the name of another](certificate_issued_for_another_account.spl)

A certificate authority issued a certificate whose principal name differs from the account that asked for it.

- **MITRE ATT&CK:** T1649
- **Data:** Windows Security event 4887 from the certificate server
- **Note:** Known flaw: when several hosts asked for the certificate, the earlier step is looked up for the first host in the list only.

## [Database or backup file downloaded from a web server](exposed_database_or_backup_download.spl)

A database, backup or archive file was served over HTTP with status 200.

- **MITRE ATT&CK:** T1190
- **Data:** IIS logs (raw line in the field RawData)

## [High volume of POST requests to one web page](high_volume_post_to_one_page.spl)

One address sent at least 1,000 POST requests to a single page within 5 minutes. On a login page this fits password guessing.

- **MITRE ATT&CK:** T1110
- **Data:** IIS logs (raw line in the field RawData)
- **Note:** It counts requests. It does not show whether a guess worked.

See also: [our changes to the ESCU rules](escu_changes.md).
