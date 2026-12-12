"""Redaction of secrets in reports.

Moved from utm.py in build plan step 1; function bodies are unchanged.
"""

import re

class ReportRedactor:
    """Remove configured credential values, including multiline quoted material.

    Reports still contain topology and arbitrary free text; they are confidential.
    Secret *field values* are removed even if echoed in a name or comment.
    """
    SECRET_FIELD = re.compile(
        r'(?:password|passwd|psksecret|secret|private[-_]?key|access[-_]?key|'
        r'api[-_]?key|token|community|certificate$|^ca$)', re.I)

    def __init__(self, config_text):
        import shlex
        values = set()
        # FortiOS quoted values can span multiple lines and contain escaped quotes.
        assignment = re.compile(
            r'^\s*set\s+(\S+)\s+("(?:\\.|[^"\\])*"|[^\r\n]+)', re.M)
        for match in assignment.finditer(config_text):
            field, raw = match.groups()
            if self.SECRET_FIELD.search(field) and not field.endswith((
                    '-policy', '-expiry', '-expire', '-renewal', '-warning')):
                value = nv(raw)
                if value and value.lower() not in ('enable', 'disable', 'none'):
                    values.add(value)
                    if raw.startswith('"'):
                        try:
                            values.update(shlex.split(raw))
                        except ValueError:
                            pass
                    if value.startswith('ENC '):
                        values.add(value[4:].strip().strip('"'))
                    # Also remove each line of PEM and multiline private material.
                    if '\n' in value:
                        values.update(x.strip() for x in value.splitlines() if x.strip())
        root, _ = parse_config_tree(config_text)
        nodes = [root]
        while nodes:
            node = nodes.pop()
            if node['kind'] == 'config' and node['name'] == 'system snmp community':
                for obj in node['children']:
                    value = nv(obj['settings'].get('name', ''))
                    if value:
                        values.add(value)
            nodes.extend(node['children'])
        self.values = sorted(values, key=len, reverse=True)
        self.pattern = re.compile('|'.join(re.escape(v) for v in self.values)) if values else None

    _PEM = re.compile(r'-----BEGIN [^-]+-----.*?-----END [^-]+-----', re.S)
    _URL_CRED = re.compile(r'(https?://)[^\s/@]+:[^\s/@]+@')
    _QUERY = re.compile(r'([?&](?:api[_-]?key|token|password|secret)=)[^&\s]+', re.I)

    def text(self, value):
        text = str(value)
        cache = self.__dict__.setdefault('_cache', {})
        short = len(text) < 4096
        if short and text in cache:
            return cache[text]
        original = text
        if self.pattern:
            text = self.pattern.sub('[REDACTED]', text)
        if '-----BEGIN' in text:
            text = self._PEM.sub('[REDACTED MATERIAL]', text)
        if '://' in text:
            # Covers credentials embedded in URLs, without changing ordinary URLs.
            text = self._URL_CRED.sub(r'\1[REDACTED]@', text)
        if '=' in text:
            text = self._QUERY.sub(r'\1[REDACTED]', text)
        if short:
            cache[original] = text
        return text

    def clean(self, value):
        if isinstance(value, dict):
            return {self.text(k): self.clean(v) for k, v in value.items()}
        if isinstance(value, (list, tuple)):
            return [self.clean(v) for v in value]
        return self.text(value) if isinstance(value, str) else value


# Used inside functions only; imported last so modules can refer to each other.
from ..audits.extended import parse_config_tree  # noqa: E402,F401
from ..core import nv  # noqa: E402,F401
