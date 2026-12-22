# 05 · Incident response case studies

[Portfolio](README.md) / [Reports](01-investigations.md) / [Playbooks](07-playbooks.md)

These decisions assume a first-line analyst can preserve records, correlate events and open a case. Changes to accounts, mailboxes and devices require the appropriate response owner. The sample contains no live response actions.

## Brute-force pattern on a deployment account

**Decision point.** Lines 4–8 justify review. Line 9 changes the question from repeated failure to the legitimacy of an accepted session. A deployment job could be retrying an old password.

- Preserve the log, frame references, UTC times and job history. Ask the deployment owner whether the source, time and authentication method match a known run.
- If the job and session match an approved deployment, document the supporting record and route the retry problem to operations. If the owner denies it or post-login activity looks unexpected, escalate to incident response and the system owner.
- Coordinate session termination or credential rotation with the service owner if warranted. Prematurely disabling a deployment account could disrupt releases.
- Verify normal job operation, review follow-on commands and check for continued failures before closure. Track the later backup burst separately.

## Remote sign-in with follow-on activity

**Decision point.** W09 follows three same-key failures. W11 connects that session to a change with no matching authorization. Combine the two findings in one incident.

- Preserve W04, W05, W08, W09 and W11. Request VPN assignments, MFA results, source device information and endpoint activity.
- Verify access with the user through an established channel. If denied, ask identity response to secure the account, review active sessions and determine whether revocation or a reset is appropriate.
- A confirmed user login does not settle the separate entitlement question. Verify the group change independently.
- Before closing, document device ownership, the authorization decision and whether the same source reached other accounts or hosts.

## Temporary privilege elevation

**Decision point.** W11 adds `local.help`. CHG-205 names an actor who did not perform the action and a later window. W13 removes membership after 102 seconds.

- Preserve the grant, reversal, ticket snapshot and actor session. Ask endpoint response for process and authentication records for both the actor and member.
- Verify effective privileges, surviving processes and other changes after removal. Request approved remediation of any remaining unauthorized access. A second removal would be redundant if W13 reflects current state.
- Compare W02. CHG-204 matches, removal is documented and the supplied evidence shows no contradictory use. Document it as an expected change with that scope.
- Close W11 only after reconciling authorization, reviewing use and confirming the final membership state. Document unavailable records as gaps.

## Endpoint detection with a failed action

**Decision point.** D04 explicitly records failure for LAB-42. A later successful quarantine on desk-22 is tied to LAB-43.

- Treat the failed action as urgent even before the five-minute reporting window expires. Check the sensor's last contact, event details, process tree, file location and subsequent remediation history.
- If execution or an uncontrolled threat is observed, request approved isolation and evidence preservation. If the device is unreachable, escalate the visibility gap to the endpoint owner.
- Confirm the outcome against LAB-42 on desk-22. Review related hosts using validated hashes when available. A filename alone is weak evidence.
- Verify successful treatment, healthy sensor reporting and absence of recurrence in the monitoring period. Record what the endpoint team confirmed.

## Payroll impersonation

**Decision point.** A reported message reached one inbox. A mismatched message ID makes M04 irrelevant to this case.

- Preserve headers and trace. Request a targeted search and removal through mail operations. Confirm delivery and removal status for each recipient.
- If a user clicked, inspect web and endpoint telemetry. If they entered credentials, escalate to identity response. If no interaction is found, document which sources and time range were checked.
- A legitimate vendor explanation requires independent payroll confirmation and a verified destination. Avoid a broad domain block based on one unverified message.
- Close only after disposition of the delivered copy and recipient risk are documented.

### Example escalation

> **High · desk-17 · 12 Nov 2026 UTC**  
> At 14:05:11, p.chen signed in from 198.51.100.64 following three matching failures. Session 0x8af added local.help to Administrators at 14:07:02 and removed it at 14:08:44. CHG-205 differs in actor and time. No activity by the added account has been established. Please verify authorization and preserve activity for both identities, including processes that continued after removal. Evidence W04, W05, W08, W09, W11 and W13.
