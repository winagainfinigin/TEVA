"""Check the exact RC6 regression report supplied separately; never package private logs."""
import re
import sys
from pathlib import Path


def verify(text):
    expected = {
        'Healthy': 102, 'Preserved': 10, 'Blocked': 2, 'Absent': 1,
        'Unknown': 8, 'Distinct unresolved incidents or evidence gaps': 5,
        'Methods attempted': 0, 'Verified scoped observations': 0,
        'Investigations attempted': 1, 'Pending reconciliation': 0,
        'Prior verified/observed repairs currently passing scoped checks': 7,
        'Prior verified/observed records without matching current healthy target': 7,
    }
    for name, value in expected.items():
        assert re.search(r'^\s*' + re.escape(name) + r': ' + str(value) + r'\s*$', text, re.M), name
    for pattern in (
        r'^TEVA 1\.5\.0-rc6 DeepRepair$',
        r'^Stop: Unresolved_NoEligibleImplementedMethod$',
        r'^appx\.[^:\n]+: EvidenceIncomplete$',
        r'^dns\.hosts-access: DiagnosticLimitation$',
        r'^firewall\.effective-access: DiagnosticLimitation$',
        r'^service\.MapsBroker: RetirementCandidate$',
        r'^task\.USO_UxBroker: ConfirmedConfigurationDefect$',
        r'Investigation Firewall: Completed; qualified observations 0 -> 0',
        r'Coverage: Partial; sampled records: 6549; unexamined channels: 229',
        r'Task last result 0x80070002',
    ):
        assert re.search(pattern, text, re.M), pattern
    assert len(re.findall(r' / : Unresolved_NoEligibleMethod$', text, re.M)) == 10
    print('PASS: RC6 report baseline (12 counts, 10 content checks, 10 noneligible plan rows). No structured event or Windows behavior replay claimed.')


if __name__ == '__main__':
    if len(sys.argv) != 2:
        raise SystemExit('Usage: python3 tests/test_report_replay.py <original-rc6-report.txt>')
    verify(Path(sys.argv[1]).read_text(encoding='utf-8-sig'))
