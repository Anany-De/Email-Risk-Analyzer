import re
import ipaddress
from urllib.parse import urlsplit

RULES = [
    ('Urgent or threatening language', 20, r'\b(urgent|immediately|act now|within 24 hours|account suspended|account blocked|final warning)\b'),
    ('Sensitive data request', 35, r'\b(verify|send|share|provide|enter|confirm|submit)\b[^.!?\n]{0,80}\b(password|otp|pin|cvv|bank details|credit card|social security number)\b'),
    ('Financial scam language', 20, r'\b(lottery|claim your prize|wire transfer|gift cards?|you have won|guaranteed returns)\b'),
    ('Potentially dangerous attachment reference', 25, r'\b[\w.-]+\.(exe|scr|bat|cmd|js|vbs|msi|ps1)\b'),
]
TRUSTED_DOMAINS = set()
SHORTENERS = {'bit.ly', 'tinyurl.com', 't.co', 'ow.ly'}


def analyze_email(content, trusted_domains=None):
    trusted = {d.lower().rstrip('.') for d in (TRUSTED_DOMAINS if trusted_domains is None else trusted_domains)}
    findings = []
    for label, weight, pattern in RULES:
        if re.search(pattern, content, re.IGNORECASE):
            findings.append((label, weight))

    unknown, suspicious = set(), set()
    for url in re.findall(r'https?://[^\s<>"\']+|\bwww\.[^\s<>"\']+', content, re.IGNORECASE):
        url = url.rstrip('.,;!?)]}')
        try:
            parsed = urlsplit(url if '://' in url else 'https://' + url)
            host = (parsed.hostname or '').lower().rstrip('.')
            if not host:
                raise ValueError('Missing host')
            try:
                ipaddress.ip_address(host)
                is_ip = True
            except ValueError:
                is_ip = False
            if (is_ip or host in SHORTENERS or parsed.username is not None
                    or any(p.startswith('xn--') for p in host.split('.'))
                    or parsed.scheme == 'http'):
                suspicious.add(host)
            if not any(host == d or host.endswith('.' + d) for d in trusted):
                unknown.add(host)
        except ValueError:
            suspicious.add('Malformed URL')
    if unknown:
        findings.append(('Unrecognized link domains: ' + ', '.join(sorted(unknown)), 15))
    if suspicious:
        findings.append(('Suspicious URL characteristics: ' + ', '.join(sorted(suspicious)), 25))
    score = min(100, sum(weight for _, weight in findings))
    level = 'Critical' if score >= 75 else 'High' if score >= 50 else 'Medium' if score >= 25 else 'Low'
    return score, level, findings


def main():
    print('=== EMAIL RISK ANALYZER ===')
    print('Paste email subject and body. Enter END on its own line to finish.')
    lines = []
    while True:
        try:
            line = input()
        except EOFError:
            break
        if line.strip() == 'END':
            break
        lines.append(line)
    if not any(line.strip() for line in lines):
        print('No email content provided.')
        return
    score, level, findings = analyze_email('\n'.join(lines))
    print(f'\nRisk score: {score}/100\nRisk level: {level}')
    for label, weight in findings:
        print(f'[!] {label} (+{weight})')
    if not findings:
        print('No configured suspicious patterns detected.')
    print('Verify the sender independently. Do not share credentials or open unverified links or attachments.')
    print('This score is heuristic, not proof that an email is safe or malicious.')


if __name__ == '__main__':
    main()
