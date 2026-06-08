from reverse_agent.analyzers.apk import APKAnalyzer
from tests.test_apk_analyzer import build_apk


def test_apk_findings_are_evidence_based(tmp_path):
    apk = tmp_path / "app.apk"
    build_apk(apk)

    analysis = APKAnalyzer().analyze(apk.read_bytes())
    findings = {(finding.title, finding.severity) for finding in analysis.findings}

    assert ("Application is debuggable", "Medium") in findings
    assert ("Application allows backup", "Low") in findings
    assert ("Cleartext traffic is allowed", "Medium") in findings
    assert ("Exported component without permission", "Medium") in findings
    exported = [finding for finding in analysis.findings if finding.title == "Exported component without permission"]
    assert exported
    assert ".MainActivity" in exported[0].evidence
