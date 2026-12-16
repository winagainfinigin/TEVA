#!/usr/bin/env python3
"""Validate the external RC7 and targeted diagnostic inputs, not a Windows execution.
The private inputs are not part of the release archive. No raw values are printed.
"""
from pathlib import Path
import re
import sys
import xml.etree.ElementTree as ET


def read(path):
    raw = Path(path).read_bytes()
    return raw.decode('utf-16' if raw.startswith((b'\xff\xfe', b'\xfe\xff')) else 'utf-8-sig')


def verify(report, targeted):
    for pattern in (
        r'^TEVA 1\.5\.0-rc7 DeepRepair$',
        r'^Stop: Unresolved_NoEligibleImplementedMethod$',
        r'^Methods attempted: 0$',
        r'^Distinct unresolved incidents or evidence gaps: 5$',
        r'^task\.USO_UxBroker: ConfirmedConfigurationDefect$',
        r'^dns\.hosts-access: DiagnosticLimitation$',
        r'^firewall\.effective-access: DiagnosticLimitation$',
        r'^service\.MapsBroker: RetirementCandidate$',
        r'^appx\.[^\n:]+: EvidenceIncomplete$',
    ):
        assert re.search(pattern, report, re.M), pattern
    count = 0
    examples = set()
    for match in re.finditer(r'^Provider: ([^\n]+)\r?\nEvent ID: (\d+)\r?\n.*?^EventData: (<EventData[^\n]*?</EventData>)', targeted, re.M | re.S):
        provider, eid, xml = match.groups()
        if len(xml) > 65536 or '<!DOCTYPE' in xml.upper():
            continue
        root = ET.fromstring(xml)
        fields = {node.attrib.get('Name'): node.text or '' for node in root}
        count += 1
        if provider == 'Microsoft-Windows-StorPort' and fields.get('SenseKey') == '2' and fields.get('AddSense') == '58':
            examples.add('storport-no-media')
        if provider == 'Application Error' and eid == '1000' and fields.get('ExceptionCode', '').lower().removeprefix('0x') == 'c0000417':
            examples.add('application-exception')
        if provider == 'Microsoft-Windows-StateRepository' and fields.get('ErrorCode') == '0x15' and fields.get('SQL', '').startswith('misuse'):
            examples.add('sqlite-candidate')
        if provider == 'Microsoft-Windows-NDIS' and eid == '10400' and fields.get('IfGuid') and fields.get('ResetReason'):
            examples.add('adapter-reset')
    assert examples == {'storport-no-media', 'application-exception', 'sqlite-candidate', 'adapter-reset'}, examples
    print(f'PASS: RC7 text facts and {len(examples)} structured manual evidence families ({count} XML records inspected); input replay only, not runtime behavior.')


if __name__ == '__main__':
    if len(sys.argv) != 3:
        raise SystemExit('Usage: python3 tests/test_rc8_replay.py <RC7-report> <targeted-diagnostic-report>')
    verify(read(sys.argv[1]).replace('\r\n', '\n'), read(sys.argv[2]).replace('\r\n', '\n'))
