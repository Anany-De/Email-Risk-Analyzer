import unittest
from email_risk_analyzer import analyze_email

class AnalyzerTests(unittest.TestCase):
    def test_normal(self):
        self.assertEqual(analyze_email('Meeting tomorrow at noon.')[:2], (0, 'Low'))
    def test_urgent(self):
        self.assertEqual(analyze_email('Act now!')[:2], (20, 'Low'))
    def test_sensitive(self):
        self.assertEqual(analyze_email('Please provide your OTP.')[:2], (35, 'Medium'))
    def test_phishing(self):
        self.assertEqual(analyze_email('Urgent! Verify your password at http://example.invalid')[:2], (95, 'Critical'))
    def test_trusted(self):
        self.assertEqual(analyze_email('https://example.com', {'example.com'})[0], 0)
    def test_lookalike(self):
        self.assertEqual(analyze_email('https://example.com.evil.invalid', {'example.com'})[0], 15)
    def test_attachment(self):
        self.assertEqual(analyze_email('Open invoice.exe')[0], 25)
    def test_cap(self):
        self.assertEqual(analyze_email('Urgent! Send your OTP. Claim your prize. Open file.exe http://example.invalid')[0], 100)

if __name__ == '__main__':
    unittest.main()
