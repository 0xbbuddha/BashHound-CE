<div align="center">
  <img src="./img/bashhound_ce_logo.png" alt="BashHound Logo" width="200"/>
  
  # BashHound-CE

  **Active Directory data collector for BloodHound Community Edition written in Bash**

  [![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](https://opensource.org/licenses/MIT)
  [![BashHound](https://img.shields.io/badge/Tool-BashHound-00E2E8.svg)](https://github.com/0xbbuddha/BashHound)


  *Bash • Fast • Stealth*

</div>

---

## Description

BashHound-CE is a BloodHound Community Edition data collector written in pure Bash, inspired by [RustHound-CE](https://github.com/g0h4n/RustHound-CE) and [SharpHound](https://github.com/SpecterOps/SharpHound). It generates BloodHound CE JSON files (v6) including AD CS and Sites.

**BashHound-CE vs BashHound:**
- **BashHound-CE**: BloodHound CE format (version 6)
- **BashHound**: Legacy BloodHound format (version 5)

---

## Usage

### Quick start (RustHound-CE style)
```bash
# Domain + DC IP + LDAPS
./bashhound-ce -d ping.htb -u 'c.roberts' -p 'Passw0rd' -i 10.129.245.56 --ldaps -z

# Only the DC IP — domain is auto-discovered via rootDSE
./bashhound-ce -d 10.129.245.56 -u 'c.roberts' -p 'Passw0rd' --ldaps

# Output directory + zip-only
./bashhound-ce -d ping.htb -u user -p pass -i 10.0.0.10 --ldaps -o /tmp/bh -z --zip-only
```

### Options
```text
-d, --domain DOMAIN       AD domain or DC IP (auto-discovers naming context)
-u, --ldapuser USER       Username (user, user@domain, DOMAIN\user)
-p, --ldappassword PASS   Password (prompted if omitted)
-f, --ldapfqdn FQDN       Domain Controller FQDN
-i, --ldapip IP           Domain Controller IP
-P, --ldapport PORT       LDAP port (default 389 / 636 with --ldaps)
-o, --output DIR          Output directory (default: .)
-c, --collection METHOD   All, DCOnly, LdapOnly, Group, Trusts, ACL
-z, --zip                 Create ZIP archive (default: on)
--zip-only                Delete JSON files after ZIP
--ldaps                   Force LDAPS (port 636)
--no-tls                  Force plain LDAP
-v, --verbose             Debug output
```

If the DC answers `strongAuthRequired` on port 389, BashHound-CE automatically retries over LDAPS.

### Collection methods
| Method   | What it collects                                      |
|----------|--------------------------------------------------------|
| All      | Full LDAP + AD CS + Sites/SiteServers (default)        |
| DCOnly   | Same as All (no member-machine RPC in pure Bash)       |
| LdapOnly | Core LDAP objects + Sites (no AD CS extras)            |
| Group    | Domain + groups                                        |
| Trusts   | Domain trusts                                          |
| ACL      | Users/groups/computers/OUs/GPOs/containers for ACLs    |
| Session  | Not available in Bash — use RustHound-CE               |

### Collected object types
Users, Groups, Computers, Domains, OUs, GPOs, Containers, Trusts, Sites, SiteServers, CertTemplates, EnterpriseCAs, NTAuthStores, AIA CAs, Root CAs, IssuancePolicies.

---

## Disclaimer

Authorized testing only. Use on environments you own or have permission to assess.

---

## Related Projects

- [RustHound-CE](https://github.com/g0h4n/RustHound-CE) - BloodHound CE collector in Rust
- [SharpHound](https://github.com/SpecterOps/SharpHound) - Official BloodHound collector
- [BloodHound](https://github.com/BloodHoundAD/BloodHound) - AD relationship analysis

---

<div align="center">
  <sub>Made with Bash</sub>
</div>
