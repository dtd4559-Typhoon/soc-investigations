# 02 · SIEM detection rules

[Portfolio](README.md) / [Investigations](01-investigations.md) / [Playbooks](07-playbooks.md)

Each Kusto Query Language file starts with an inline `datatable`. Copy the **entire file** into an authorized KQL query editor such as Microsoft Sentinel Logs, select all the text and run the selection. The dates and cutoff are fixed. These are retrospective queries over the supplied rows. They install no scheduled rule and require no connection to an endpoint.

## R01 · Failures followed by a successful remote sign-in

[rule-01-logon.kql](rule-01-logon.kql) · [Source rows](windows.csv)

- **Logic.** Anchor on each 4624 type 10. Use an explicit inner join to preserve repeated 4625 type 10 records. Match computer, target account and source IP. Include the preceding five minutes, excluding events at the success timestamp. Require at least three failures.
- **Why it matters.** The success creates an opportunity to examine follow-on activity. A raw failure count misses that distinction.
- **Expected output.** One row for W09, `p.chen`, `desk-17`, `198.51.100.64`, session `0x8af`. Failure set W04, W05, W08 in any order.
- **Investigate.** Verify the account owner, remote access source and session history. Compare the MFA decision if present. Check R02 for associated privilege changes.
- **Tuning.** A shared gateway can pool users. Requiring the same account reduces mixing but can miss distributed activity. Four failures removes this finding. A second success can reuse preceding failures, so group duplicates during case creation.

## R02 · Administrator membership after a remote session starts

[rule-02-admin.kql](rule-02-admin.kql) · [Approvals](changes.csv)

- **Logic.** Select 4732 for `S-1-5-32-544` and correlate with a type 10 session on the same computer, actor and logon ID, up to ten minutes earlier. The start and end boundaries are inclusive.
- **Why it matters.** The logon ID ties the grant to a specific session. Matching a username across computers is too broad.
- **Expected output.** W01/W02 and W09/W11. The rule intentionally keeps approved administration visible. The ticket check in [replay.py](replay.py) removes W02 from the review queue.
- **Investigate.** Check actor, member, asset, group, approved state and time. Check for 4733 and review activity during and after membership. A reversal alone cannot establish expected behavior.
- **Tuning.** Treat routine support as a hypothesis. Session IDs can repeat after reboot. Use the host's boot interval and a stable account identifier when available. Narrowing to type 10 misses non-interactive and local changes.

## R03 · Detection without successful quarantine in five minutes

[rule-03-quarantine.kql](rule-03-quarantine.kql) · [Source rows](endpoint.csv)

- **Logic.** Select 1116 records at least five minutes old by 15:30 UTC. Match successful 1117 quarantine actions by host and detection ID from detection time through +5 minutes. A left anti join keeps detections without a matching success. `Ref` is unique in this fixture.
- **Why it matters.** A recorded attempt can fail. Filename matches can attach a different device's remediation.
- **Expected output.** D03 / LAB-42 on desk-22. D01 and D05 have confirmation. D07 is still pending. The check measures timeliness and can still flag an item remediated late.
- **Investigate.** Inspect the underlying action, outcome and error details. Look for a later fix, process activity, alternate remediation and collection gaps.
- **Tuning.** Measure delivery lag. Successful deletion or another permitted action may satisfy a real policy. This exercise requires explicit quarantine.

## Map a Sentinel workspace

[The optional SecurityEvent query](sentinel-logon.kql) applies R01 to a workspace that collects Windows Security events. It reads the last 65 minutes to evaluate the last hour of successes. Inspect event samples first. A tenant may omit source IP, record ID, logon type or domain fields. Confirm that the target account is the user being authenticated. Adapt field names before using another connector.

| Lab field | 4624 / 4625 | 4732 / 4733 |
| --- | --- | --- |
| Account | Target domain and user | Subject domain and user |
| SessionId | TargetLogonId on success | SubjectLogonId |
| SourceIP | IpAddress | Enrich from the matched session |
| Member / GroupSid | Not applicable | MemberSid or MemberName / TargetSid |
| Ref | Unique lab reference | Use host, event channel, timestamp and record ID in real data |

The endpoint CSV uses a separate normalized Defender feed. Its detection key and outcome require a verified connector mapping. The sample does not assume those fields exist in `SecurityEvent`.

**Validation boundary.** The local tests compare all inline KQL input fields and values against the CSVs. Python independently reproduces expected matches, exclusions and boundary conditions. Kusto execution and connector mapping remain unverified. The sample thresholds are learning choices.

**References** · [Kusto datatable](https://learn.microsoft.com/en-us/kusto/query/datatable-operator) · [Inner join](https://learn.microsoft.com/en-us/kusto/query/join-inner) · [Left anti join](https://learn.microsoft.com/en-us/kusto/query/join-leftanti) · [SecurityEvent fields](https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/securityevent) · [Defender events](https://learn.microsoft.com/en-us/defender-endpoint/troubleshoot-microsoft-defender-antivirus)
