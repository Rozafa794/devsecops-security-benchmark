import unittest
from collect import seconds, findings, jaccard, timing_rows
class CollectorTest(unittest.TestCase):
    def test_time(self): self.assertEqual(seconds('2026-12-14T00:00:00Z','2026-12-14T00:01:00Z'),60)
    def test_overlap(self): self.assertEqual(jaccard(['CVE-A','CVE-B'],['CVE-B','CVE-C']),1/3)
    def test_empty(self): self.assertIsNone(jaccard([],[]))
    def test_trivy(self): self.assertEqual(list(findings('trivy',{'Results':[{'Vulnerabilities':[{'VulnerabilityID':'CVE-EXAMPLE','Severity':'HIGH'}]}]}))[0][:2],('CVE-EXAMPLE','HIGH'))
    def test_grype(self): self.assertEqual(list(findings('grype',{'matches':[{'vulnerability':{'id':'CVE-EXAMPLE'},'artifact':{'name':'x'}}]}))[0][0],'CVE-EXAMPLE')
    def test_sarif(self): self.assertEqual(list(findings('codeql',{'runs':[{'results':[{'ruleId':'test'}]}]}))[0][0],'test')
    def test_zap(self): self.assertEqual(list(findings('zap',{'site':[{'alerts':[{'pluginid':'123','riskcode':'2'}]}]}))[0][:2],('123','2'))
    def test_invalid(self): self.assertRaises(ValueError,lambda:list(findings('trivy',{})))
if __name__=='__main__': unittest.main()
