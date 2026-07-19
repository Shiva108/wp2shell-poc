# wp2shell PoC

The first ever poc of the pre-auth timing-based SQL injection PoC for the WordPress REST API batch-route confusion chain ([CVE-2026-63030](https://github.com/WordPress/wordpress-develop/security/advisories/GHSA-ff9f-jf42-662q) + [CVE-2026-60137](https://github.com/WordPress/wordpress-develop/security/advisories/GHSA-fpp7-x2x2-2mjf))

Achieved command execution, without just trying to crack the admins password.

**Affected:** WordPress 6.9.0–6.9.4 and 7.0.0–7.0.1. Fixed in 6.9.5 and 7.0.2.

```bash
# single target
python3 poc.py https://target.example
python3 poc.py https://target.example 'SELECT DATABASE()'
python3 poc.py https://target.example -c "echo "you got pwned" > /tmp/pwned.txt && id"

# batch detection across a targets list (no exploitation -- see note below)
python3 poc.py -l /home/e/Desktop/01_Projects/hackingagent/logs/wordpress_bounty_targets.txt
python3 poc.py -l targets.txt --out wp2shell_scan.json --user-agent "Mozilla/5.0 ..."
```

The targets file may contain blank lines and full-line `#` comments. A `#`
comment becomes the section label for every URL that follows it, e.g.:

```
# arbonia (Intigriti)
https://www.invado.pl

# citymesh / EDPnet (Intigriti)
https://www.citymesh.com
```

Batch mode (`-l/--targets-file`) runs the timing calibration against every
URL. It sends active SQL timing probes (e.g. `SELECT IF(cond, SLEEP(n), 0)`)
to confirm exploitability, but **does not escalate to RCE** and never
creates an administrator account. Any vulnerable target is reported and can
then be re-run with the single-target `-c COMMAND` form after explicit,
per-target authorization.

Exit codes (batch): `0` if at least one target is vulnerable; `1` if no
targets are vulnerable (this includes scans that mixed clean results with
errors, and a scan interrupted with Ctrl-C when no vulnerable target had
been found yet); `2` only when every target errored or the targets file
had no usable URLs. An interrupted scan still writes the partial JSON
report to `--out`.

**Research:** [Searchlight Cyber](https://slcyber.io/research-center/wp2shell-pre-authentication-rce-in-wordpress-core) · [Aikido](https://www.aikido.dev/blog/unauthenticated-rce-in-wordpress-wp2shell) · [Aikido Intel](https://intel.aikido.dev/cve/AIKIDO-2026-696183) · [WordPress](https://wordpress.org/news/2026/07/wordpress-7-0-2-release/)

> **Disclaimer:** This proof of concept is provided solely for authorized educational, security research, and incident response purposes; meaning, use it only on systems you own or have explicit permission to test.
