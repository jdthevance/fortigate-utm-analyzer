"""FortiGate UTM Analyzer: offline, read-only firewall configuration audit.

Layout (build plan step 1):

* ``analyzer.findings``  - the typed Finding contract every engine emits
* ``analyzer.model``     - the vendor-neutral policy model
* ``analyzer.vendors``   - one adapter per vendor; FortiGate is the first
  (``analyzer.vendors.fortigate``: parser, legacy block views, model adapter)

The core is standard-library-only and stays that way.
"""

__version__ = "5.0.0.dev0"
