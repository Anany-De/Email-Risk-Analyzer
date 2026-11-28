# Email Risk Analyzer

[![Python tests](https://github.com/Anany-De/Email-Risk-Analyzer/actions/workflows/tests.yml/badge.svg)](https://github.com/Anany-De/Email-Risk-Analyzer/actions/workflows/tests.yml)

A Python command-line cybersecurity learning project that flags suspicious email content without visiting links or accessing an inbox.

## Getting started

Requires Python 3; no external dependencies.

```bash
git clone https://github.com/Anany-De/Email-Risk-Analyzer.git
cd Email-Risk-Analyzer
python email_risk_analyzer.py
```

Paste the email subject and body, then type END on its own line.

## Detection rules

| Indicator | Points |
|---|---:|
| Urgency or threats | 20 |
| Sensitive data requests | 35 |
| Financial scam language | 20 |
| Dangerous attachment references | 25 |
| Unrecognized domains | 15 |
| Suspicious URL characteristics | 25 |

Each category counts once; total capped at 100. Low: 0–24; Medium: 25–49; High: 50–74; Critical: 75–100.

Example: Urgent! Verify your password at http://example.invalid produces 95/100 (Critical).

## Testing

```bash
python -m unittest -v
```

Eight unit tests cover normal emails, urgency, credential requests, phishing, trusted domains, deceptive domains, attachment references and score limits. GitHub Actions runs tests and a CLI smoke test on pushes and pull requests.

## Configuration and limitations

Configure TRUSTED_DOMAINS in the Python source using independently verified domains. The list is empty by default; subdomains of trusted domains are also trusted. Unknown domains are not necessarily malicious. Scores are heuristic, not probabilities. The tool does not authenticate senders, inspect actual attachments, or check live URL reputation. False positives and negatives are possible. Verify senders independently and never share credentials based on a risk score.
