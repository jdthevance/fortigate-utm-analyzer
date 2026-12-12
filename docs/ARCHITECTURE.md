# Architecture (build plan step 1, in progress)

How the code is being reorganised into one package. Read `docs/HANDOFF.md`
for the plan and the reasons behind it.

## Target layout

```
analyzer/
  findings.py              typed Finding: the contract for reports, API, history, Go parity
  model.py                 vendor-neutral model: Device > Vdom > interfaces, zones,
                           addresses, groups, services, policies, VIPs
  vendors/
    fortigate/
      parser.py            the one FortiOS config parser (VDOM scopes, strict mode, cache)
      legacy.py            block dictionaries for the audits, served from the parse tree
      adapter.py           parse tree -> vendor-neutral model
      core.py              shared helpers: values, block extraction, severities, findings
      parsers.py           section readers (parse_firewall_policies, parse_ntp, ...)
      audits/              one module per audit area: policies, profiles, system, vpn,
                           logging, dos, sdwan, vip, certificates, fabric, ai, extended
                           (BGP/authentication), policy_intelligence, unused_objects, ...
      reports/             text.py (text reports, summary), html.py, redact.py
      vdoms.py             global / per-VDOM split of a multi-VDOM config
      app.py               the FortiGate audit command: options, per-VDOM runs, output
  cli.py, __main__.py      python3 -m analyzer {fortigate,policy,fortiweb,model}
utm.py                     wrapper: re-exports the names above and runs app.main()
fwb.py                     FortiWeb entry point
policyaudit/, fwbaudit/    engines, moving into analyzer/ next
```

The core stays standard-library-only. Web, PDF and live collection will be
optional extras.

## The rules

1. **One parse per configuration.** Every audit reads
   `analyzer.vendors.fortigate.parser`. `parse_cached()` memoises the tree on
   the identity of the config text, so the structural check, redaction,
   legacy block views, BGP/authentication audits and policy analysis share it.
2. **Strict and lenient from the same parse.** Problems that strict mode
   rejects are recorded in `Tree.strict_errors`; `utm.py` treats them as
   errors (as it always has), policy analysis treats them as warnings.
3. **Findings are typed.** Engines produce `analyzer.findings.Finding`
   (rule ID, severity, VDOM, object, evidence, controls, fingerprint).
   `utm.py --findings-json` writes them. Legacy audit domains without rule
   IDs report `LEGACY.<DOMAIN>` until the rule catalogue (step 2).
4. **Fingerprints identify a problem on an object**, so runs can be compared
   and waivers matched. Legacy (`LEGACY.*`) findings also include their
   title until they get rule IDs. Any remaining exact repeats are numbered
   and marked `evidence.object_unknown`.
5. **Vendor-neutral checks read only `analyzer.model`.** Vendor vocabulary is
   mapped to a small fixed vocabulary; anything else stays in
   `vendor_settings`.
6. **No output change without a reviewed golden diff.** `tests/test_golden.py`
   compares every output file of four fixed runs with `tests/golden/`.
   Intentional changes: `python3 scripts/golden.py --update`, and the pull
   request explains the diff.

## Tools

| Command | Use |
| --- | --- |
| `python3 scripts/golden.py` | Check outputs against `tests/golden/` (also run by the test suite) |
| `python3 scripts/golden.py --update` | Re-record after an intentional output change |
| `python3 scripts/perf.py` | Time and peak memory at 5,000 and 20,000 policies |
| `python3 -m analyzer model FILE` | Dump the vendor-neutral model as JSON |

## Step 1 progress

- [x] Golden-output harness and multi-VDOM fixture
- [x] `analyzer` package; one parser (utm.py's tree parser and ~70 text scans replaced)
- [x] Typed findings, `--findings-json`
- [x] Vendor-neutral model and FortiGate adapter
- [x] Legacy audit domains name the object of every finding (`object`,
      `object_type`); only VDOM- or device-wide statements have none
      (about 7% on the sample). Fixed the VIP check reporting equal
      ext/mapped ports twice.
- [x] Remaining custom text parsers in utm.py (SSL/AV profiles, DoS policies,
      NTP servers, SD-WAN) read the parse tree; the text scanners remain only
      as the fallback for configs that do not parse cleanly. SD-WAN fixed
      (zones, SLA thresholds); unused IPS-anomaly stub removed.
- [x] Device-wide findings reported once, under global (logging destinations,
      anti-DoS hardening, EMS, SASE); certificates and connectors audited in
      the scope that defines them. Per-VDOM TXT reports still show the
      effective logging and anti-DoS settings, global ones included.
- [ ] VDOM split on the tree instead of `split_vdoms()` text (with the move
      of the audit domains into `analyzer/`)
- [ ] Per-VDOM log overrides (`log fortianalyzer override-setting`, syslogd
      override) audited in their VDOM
- [x] Move utm.py's audit domains into `analyzer/vendors/fortigate/`; utm.py
      is a wrapper (`scripts/verify_move.py` showed all 225 definitions
      moved unchanged)
- [ ] Move policyaudit and fwbaudit into `analyzer/`; `python3 -m policyaudit`,
      `python3 -m fwbaudit` and fwb.py stay as thin wrappers
- [ ] Policy analysis resolves from `analyzer.model` instead of its own objects
