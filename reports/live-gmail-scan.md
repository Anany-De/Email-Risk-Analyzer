# Live Gmail Security Scan Report

**Date:** November 28, 2026  
**Scope:** 10 recent inbox messages  
**Method:** Gmail connector retrieval and JavaScript reproduction of the project's Python heuristic rules; not direct execution of the Python CLI against Gmail.

## Results

| Classification | Count |
|---|---:|
| Low | 9 |
| Medium | 1 |
| High | 0 |
| Critical | 0 |

| Anonymized message | Score / 100 | Level | Findings |
|---|---:|---|---|
| Email 01 | 0 | Low | None |
| Email 02 | 0 | Low | None |
| Email 03 | 20 | Low | Urgency-related language |
| Email 04 | 0 | Low | None |
| Email 05 | 0 | Low | None |
| Email 06 | 0 | Low | None |
| Email 07 | 0 | Low | None |
| Email 08 | 0 | Low | None |
| Email 09 | 25 | Medium | Potentially dangerous file-extension reference |
| Email 10 | 0 | Low | None |

## Observations

Email 03 matched the urgency rule. Email 09 matched the dangerous attachment-reference rule, but no actual attachment was reported. Both findings may be false positives. No high or critical scores were observed.

## Limitations and privacy

The scan used retrieved subject and body text, an empty trusted-domain list, and equivalent keyword scoring with a JavaScript URL parser. No URL was detected in the retrieved text; this does not establish that the original messages contained no HTML links. Sender authentication, live URL reputation, and attachment contents were not checked. The results do not establish phishing detection accuracy or prove that messages are safe.

No messages were modified, sent, deleted, or forwarded. No links or attachments were opened. Subjects, senders, recipients, message IDs and message bodies are intentionally omitted because this repository is public.

The repository's Python program remains a standalone CLI; this report documents a separate live connector-assisted demonstration, not a built-in Gmail integration.
