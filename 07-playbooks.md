# 07 · Triage playbooks

[Portfolio](README.md) / [Case decisions](05-response.md) / [Detection rules](02-detections.md)

These playbooks guide first-line review. Start by recording the alert time in UTC, asset owner, source system, rule version and available time range. Preserve the original evidence and work from a copy. Record missing coverage before interpreting silence.

## PB-01 · Repeated SSH failures

1. Extract server, account, source, method, time and port. Count actual authentication failures. Exclude duplicate notices and unrelated services.
2. Look for an accepted sign-in on the same key. Match flow direction and timing if coverage exists. Review change records, job retries and owner confirmation.
3. **Escalate** an unexplained success, a critical account with active abuse or suspicious post-login activity. Track failure-only bursts and assess source spread.
4. **Close or transfer** when the owner and logs support an expected cause, the affected system is accounted for and the retry issue has an owner.

## PB-02 · Suspicious Windows logon

1. Preserve the 4624 record and surrounding 4625s. Use target user, computer, logon type and source. Separate remote interactive access from network service activity.
2. Check device and VPN assignment, MFA context and normal access patterns. Pivot to the successful target logon ID on the same host.
3. **Escalate** if the user denies access, the session changes privileges or other telemetry indicates abuse. Request identity response through the approved channel.
4. **Close** after reconciling identity, source and follow-on activity. Record any missing evidence and outstanding linked case.

## PB-03 · Administrator group change

1. Collect 4732, group SID, subject, member and subject logon ID. Verify the specific group and computers affected.
2. Match host and session to the logon. Compare ticket state, actor, member, host, group and time. Find any 4733 reversal and check the current membership.
3. **Escalate** a mismatched or unapproved grant, unexpected use or uncertain remaining privilege. Include both actor and member in the handoff.
4. **Close** when authorization, access duration, actions taken and final membership have been reconciled. A reversal by itself is insufficient.

## PB-04 · Endpoint detection

1. Preserve detection ID, device, time, path, process tree, hash if available, sensor health and action status. Never open the suspect file to test it.
2. Match actions to device and detection ID. Verify action type, result and timestamp. Check other permitted remediation and any late success.
3. **Escalate immediately** for explicit failure, execution, spreading activity or a critical visibility gap. A reporting grace period must not delay an urgent response.
4. **Close** after verified treatment, endpoint health and follow-up monitoring. Track pending telemetry separately.

## PB-05 · Reported phishing

1. Preserve the original headers, message ID and trace. Inspect destinations as text. Verify the authentication source before trusting its results.
2. Compare sender identities, domain alignment and business context. Scope deliveries and quarantines. Separate opens from confirmed submissions and file execution.
3. **Escalate** suspicious delivered mail for removal. Involve identity or endpoint response for suspected credential exposure, execution or anomalous sessions.
4. **Close** when affected mailboxes, cleanup results and recipient follow-up are recorded. State exactly what telemetry was available.

## Copyable handoff

```text
Case ID and priority
UTC start, end and evidence coverage
Affected account, asset and source
Observed sequence with record IDs
Business impact and confidence
Alternative explanation checked
Missing evidence and remaining uncertainty
Actions already taken and verified
Requested next action, owner and review time
Closure criteria
```

Keep a request separate from a completed action. For example, “requested endpoint isolation” and “isolation confirmed at 15:24 by the endpoint team” carry different operational meaning.
