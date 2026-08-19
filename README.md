# Ewon Flexy Default Credential Scanner

A Metasploit auxiliary module that fingerprints Ewon Flexy industrial gateways
and tests factory-default credentials, paired with a Python mock target for
local development and testing.

**Status:** prototype — logic validated against the mock only. **Not tested on real
hardware.** Hardware validation against a physical Ewon Flexy is required before
this is submitted as a PR to `rapid7/metasploit-framework`.

---

## Background

This scanner was inspired by CVE-2024-7755(reported to CISA by Anurag Chevendra, Parul Sindhwad, and Dr. Faruk Kazi (CoE-CNDS Lab, VJTI Mumbai)), which highlights that Ewon Flexy devices
transmit credentials via HTTP Basic Auth (base64). Default credentials make that
exposure trivially exploitable, which is what this module detects. A related advisory,
CVE-2025-0432 (ICSA-25-023-06), covers the same credential-exposure theme on the same
device family with broader scope — cleartext transmission when credentials are added
or modified via the web interface, affecting all firmware versions.

---

## Files

| File | Purpose |
|------|---------|
| `ewon_flexy_default_creds.rb` | Metasploit auxiliary scanner module |
| `ewon_flexy_mock.py` | Flask server that impersonates an Ewon Flexy for local testing |
| `ewon_scanner_prototype.py` | Python prototype used to work out the logic before porting to Ruby |

---

## What it does

1. **Fingerprint** — sends unauthenticated GET requests to `/`, `/rcgi.bin/ParamForm`,
   and `/config.txt`. A positive match requires either the `Server: eWON` response
   header or a `WWW-Authenticate: Basic realm="eWON"` challenge. Either is sufficient;
   both together is conclusive.

2. **Credential test** — walks the four credentials documented in the Ewon user manual
   (`adm:adm`, `adm:admin`, `usr:usr`, `adm:`) plus any wordlist the operator supplies,
   and checks for HTTP 200.

3. **Report** — on a hit, writes the credential to the Metasploit database and records
   a `Default Credentials` vulnerability finding against the host.

---

## Running it locally

```bash
pip install flask requests cryptography pyftpdlib
python3 ewon_flexy_mock.py
```

The mock starts three services:

| Protocol | Port | Notes |
|----------|------|-------|
| HTTP | 8080 | Always on |
| HTTPS | 8443 | Self-signed cert, CN=eWON |
| FTP | 2121 | Same adm/usr credentials |

```bash
# Python prototype against the mock
python3 ewon_scanner_prototype.py

# Metasploit module against the mock
cp ewon_flexy_default_creds.rb $(msfdir)/modules/auxiliary/scanner/http/
msfconsole -q -x "use auxiliary/scanner/http/ewon_flexy_default_creds; set RHOSTS 127.0.0.1; set RPORT 8080; run"
```

Verify what the mock captured:

```bash
curl http://127.0.0.1:8080/_capture
```

---

## Design decisions

These are the non-obvious choices in the module and why they were made that way.

### 1. Why `prepended_creds` instead of a plain loop over the defaults?

The `Msf::Auxiliary::AuthBrute` mixin exposes `each_cred`, which reads credentials
from the `USERPASS_FILE`, `USERNAME`, and `PASSWORD` datastore options and yields
them one at a time. Passing the hardcoded defaults via `prepended_creds:` plugs them
into the front of that same iterator, so the module has one credential path instead
of two. The practical effect: an operator can supply a custom wordlist and the device
defaults will still run first without any extra logic in `run_host`. A plain loop
would have required either duplicating the iteration or running two separate passes,
and it would have bypassed the rate-limiting and stop-on-success behaviour that
`each_cred` provides.

### 2. What does `store_valid_credential` write, and why use it over `report_auth_info`?

`store_valid_credential` (from `Msf::Auxiliary::AuthBrute`) creates two database
records: a `Metasploit::Credential::Core` (the username/password pair, deduplicated
across hosts) and a `Metasploit::Credential::Login` (the association between that
credential and the specific host/port/service it was found on). The login record
carries a status of `SUCCESSFUL`, which makes it queryable by post-exploitation
modules via `creds` and usable by `auxiliary/scanner/http/ewon_flexy_default_creds`
in a second pass. `report_auth_info` is the pre-2014 API that wrote a flat note
against the host — it doesn't produce a `Login` record, so other modules can't
consume it. Any module written today should use `store_valid_credential`.

### 3. What does `send_request_cgi` do that a raw socket call doesn't?

`send_request_cgi` is `Msf::Exploit::Remote::HttpClient`'s main HTTP method. On
top of opening the connection it handles the `SSL`, `VHOST`, `HttpUsername`,
`HttpPassword`, `RPORT`, proxy, and timeout datastore options automatically, so the
module doesn't have to read those values manually. It also normalises the response
into a `Rex::Proto::Http::Response` object (`.code`, `.headers`, `.body`) rather
than raw bytes, and it re-uses persistent connections when `HttpClientPersistConn`
is set. A raw `Rex::Socket::Tcp` call gives none of that — you'd be reimplementing
HTTP parsing, option wiring, and SSL negotiation yourself.

### 4. Why is `IOC_IN_LOGS` the right `SideEffects` value?

`SideEffects` tells reviewers and operators what trace the module leaves behind.
`IOC_IN_LOGS` means the target will have a record of the connection — in this case,
the Ewon's HTTP access log will show the authentication attempts. That is accurate:
the module does make real requests that the device logs. The alternatives that do
not apply here: `ARTIFACTS_ON_DISK` (the module writes nothing to the target
filesystem), `CONFIG_CHANGES` (nothing is reconfigured), and `SCREEN_EFFECTS`
(no UI side effects). Declaring `IOC_IN_LOGS` gives an operator running this in a
production environment fair warning that the activity is visible to the device owner.

---

## References

- [Ewon Flexy Reference Guide](https://ewon.biz/sites/default/files/resource-download/ewon-flexy-reference-guide.pdf) — source for the default credential list
- [NVD — CVE-2024-7755](https://nvd.nist.gov/vuln/detail/CVE-2024-7755) — HTTP Basic Auth credential exposure on Flexy 202, firmware ≤ 14.2s0
- [CISA ICS Advisory ICSA-24-291-04](https://www.cisa.gov/news-events/ics-advisories/icsa-24-291-04) — advisory for CVE-2024-7755
- [CISA ICS Advisory ICSA-25-023-06](https://www.cisa.gov/news-events/ics-advisories/icsa-25-023-06) — related CVE-2025-0432, cleartext credential transmission, all firmware versions
- [Metasploit Contributing Guide](https://github.com/rapid7/metasploit-framework/blob/master/CONTRIBUTING.md)
