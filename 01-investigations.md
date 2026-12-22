# 01 · Investigation reports

[Portfolio](README.md) / [Evidence guide](03-log-analysis.md) / [Response decisions](05-response.md)

The timestamps are UTC. Each report separates the evidence, interpretation and recommended action. Priorities reflect this simulation. No real systems were changed.

## 01 · Password accepted after repeated failures

**High · 14 October 2026 · jump-01**

**Alert.** Five failed SSH passwords for `deploy` from `203.0.113.42` crossed the threshold at 09:14:03. The next sign-in succeeded.

1. Group [the log](auth.log#L4-L9) by server, account and address. Lines 4–8 span 115 seconds. Line 9 says the server accepted a password at 09:14:21.
2. Resolve `jump-01` to `10.20.0.15`. Match the address pair, client port 54106 and TCP destination 22 in [the flow export](network.csv). Frame 31 starts at 09:14:19. Frame 34 contains an SSH identification string.
3. Check the earlier user and the later failures separately. Lina has a single password failure before a public key login. The five `backup` failures begin after the last captured packet.

**Finding.** The server accepted credentials 18 seconds after the fifth failure. A deployment job with an outdated secret could cause retries. The packet excerpt supplies connection context and cannot tell us who authenticated.

**Decision.** Escalate the accepted session for verification. Check job history, owner confirmation, change records and subsequent commands. Request a capture covering the later backup events before judging their network context.

## 02 · Suspicious remote sign-in

**High when linked to case 03 · 12 November 2026 · desk-17**

**Alert.** A remote interactive success followed three failures for `p.chen` from `198.51.100.64` within five minutes.

1. Anchor on [W09](windows.csv#L10), a 4624 with logon type 10 at 14:05:11. Count preceding 4625 events on the same computer, account, IP and type.
2. Include W04, W05 and W08. Exclude W06 because the host changes and W07 because the account changes. The first matching failure precedes success by 201 seconds.
3. Take the successful logon ID `0x8af` forward on the same host. W10 is a separate type 3 session. W11 shares the actor and session with W09.

**Finding.** An incorrect password followed by a legitimate sign-in remains possible. The later group change makes immediate review appropriate. The sample has no MFA decision or VPN assignment.

**Decision.** Link cases 02 and 03 in one escalation. Ask the identity team to map the source to a device and contact the account owner through an established channel.

## 03 · Temporary administrator access

**High · 12 November 2026 · desk-17**

**Alert.** A 4732 added `local.help` to the built-in Administrators group 111 seconds after W09.

| Time | Reference | Observation |
| --- | --- | --- |
| 14:05:11 | W09 | Remote interactive session `0x8af` begins under `p.chen`. |
| 14:07:02 | W11 | That session adds `local.help` to the group ending in `-544`. |
| 14:07:25 | W12 | A different actor and session change a group ending in `-555`. |
| 14:08:44 | W13 | The same actor and session remove `local.help` from Administrators. |

1. Join the successful logon's target logon ID to the change event's subject logon ID on the same host and actor. Check the full group SID `S-1-5-32-544`.
2. Compare [CHG-205](changes.csv#L3) with W11. The host and member match. The approved actor is `ops.tech` and the window starts at 16:00 UTC. Both checks fail for W11.
3. Check W13. The recorded membership lasted 102 seconds. Review later activity too, since a process started in that period could continue.
4. Compare [W01–W03](windows.csv#L2-L4) on `ops-04`. The actor, machine, group, member and time agree with CHG-204. Removal occurs before the approved window ends.

**Finding.** There is no matching approval for W11 in the supplied records. An emergency change recorded elsewhere remains possible. Neither the grant nor its reversal proves the new member used the privilege.

**Decision.** Escalate W09/W11/W13 with the ticket discrepancy. Preserve session and endpoint history. Check the activity of both accounts. Treat W02 as expected under the supplied change record.

## 04 · Quarantine confirmation missing

**High · 12 November 2026 · desk-22**

**Alert.** [D03](endpoint.csv#L4) records detection `LAB-42` at 15:19:00. At the 15:30 observation cutoff it has no successful quarantine in its first five minutes.

1. Match the computer and detection ID. D04 records a failed quarantine 15 seconds later. An action event alone is insufficient.
2. D02 belongs to another computer and ID despite the identical filename. D06 is a success on the same computer for `LAB-43`.
3. D07 is 30 seconds old at cutoff. Its five-minute window remains open. Track it separately.

**Finding.** The sample confirms a failed action for LAB-42. Execution, persistence and file reputation remain unknown. No file content is included.

**Decision.** Check endpoint health, current protection state, process lineage and any later actions. Ask endpoint response to verify containment promptly. Use the authorized isolation procedure if the threat is active or remains uncontrolled.

## 05 · Payroll impersonation report

**Medium pending interaction evidence · 12 November 2026 · mail gateway**

**Alert.** At 16:22:10 an analyst reported a payroll-themed message. The trusted gateway recorded failed DMARC.

1. Compare the sender, return path and reply destination in [the header excerpt](message.txt). The envelope domain passed SPF. It differs from the visible author domain. No DKIM signature supplied an aligned pass.
2. Compare the displayed and recorded destinations as text. Pivot on the exact message ID across [the trace](mail-trace.csv).
3. One copy reached an inbox. The second was quarantined. M04 is a link-open event for a different message.

**Finding.** The request and identity mismatches support suspected phishing. This trace establishes exposure for one mailbox. It contains no matching open.

**Decision.** Preserve the message and request removal of the delivered copy under policy. Ask the recipient about interaction. Escalate promptly if there is evidence of submitted credentials, execution or a suspicious session. [Full header review](04-phishing.md).
