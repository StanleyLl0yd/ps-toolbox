# PS Toolbox

[Русский](README.ru.md) · [Official project page](https://stanleyll0yd.github.io/en/research/ps-toolbox/)

PowerShell scripts for Windows system administration.

## Disabled AD users with additional groups

[DisabledUsersWithExtraGroups.v2.ps1](DisabledUsersWithExtraGroups.v2.ps1) reports disabled Active Directory user accounts with group memberships other than Domain Users. It queries the domain's PDC emulator, writes a UTF-8 CSV report, and records lookup errors separately. It does not modify Active Directory accounts or memberships.

Requires the ActiveDirectory PowerShell module and suitable directory read access. Review the script before use. The output contains directory data; store it securely. The output CSV and corresponding local error log can be overwritten or removed by a new run. The DisabledDate column is derived from userAccountControl replication metadata or whenChanged and is not guaranteed to be the original disable time. The report is not a recursive effective-access audit.

See [LICENSE](LICENSE).
