# 04 · Payroll message investigation

[Portfolio](README.md) / [Safe message](message.txt) / [Mail trace](mail-trace.csv)

**Verdict · Suspected impersonation.** One delivered copy requires follow-up. A second copy was quarantined. The matching trace contains no link-open event. Interaction remains unknown.

## What triggered review

At 16:22:10 UTC on 12 November 2026, a recipient reported a same-day payroll change request. The sample is plain text with reserved domains, defanged destinations and no attachments. The two destination labels describe the simulation. They were not extracted from a live site.

## Header review

The lab treats `mx.office.example` as the trusted ingress gateway. In actual mail, first verify which gateway inserted the results and which externally supplied headers were stripped. An arbitrary sender can add a convincing header. The parser expects exactly one result for the configured gateway and does not independently validate SPF, DKIM or DMARC.

| Evidence | Observation | Interpretation |
| --- | --- | --- |
| Received | The gateway received the message at 16:20:06 UTC from 192.0.2.91. | Start the trace at the trusted hop. Earlier sender claims would need corroboration. |
| From | `payroll@office.example` | The visible author presents an internal identity. |
| Return-Path | `notices@sender.example` | The envelope identity differs from the visible author. |
| Reply-To | `review@inbox.example` | A reply would reach a third domain. Check for an approved vendor. |
| SPF | Pass for `sender.example` | The gateway reports the sending source was authorized for the envelope domain. That result alone cannot authenticate the displayed payroll domain. |
| DKIM | None | The gateway found no signature that could establish aligned authorship. |
| DMARC | Fail for `office.example` | With unaligned SPF and no aligned DKIM pass, the visible author lacks an aligned authentication result. |

The displayed portal belongs to `office[.]example` while the recorded destination is `review.sender[.]example`. A legitimate outsourced service could explain a domain mismatch. Check the approved vendor list and confirm the request through an established payroll contact. Never reply to the suspect message to verify it.

## Scope by message ID

Search for `lab-67@sender.example` including the domain. Normalize the surrounding angle brackets. The message ID is a starting point for this fixture. At scale, also verify gateway identifiers, recipients and timestamps because IDs can be reused.

| Record | Time | Result |
| --- | --- | --- |
| M01 | 16:20:06 | One inbox delivery to analyst@office.example |
| M02 | 16:20:07 | A separate copy quarantined for ops@office.example |
| M03 | 16:22:10 | Report from the inbox recipient 124 seconds after delivery |
| M04 | 16:23:41 | Excluded. This link-open event belongs to **lab-76**, a different message. |

## Handoff to mail operations

Preserve the original message, headers, gateway ID and trace. Search for related recipients using message ID, envelope sender, subject and destination. Request removal of the delivered copy and verify the result. Review URL telemetry and ask the recipient about clicks or submissions using a known channel. If credentials might have been exposed, involve identity response to review sessions and protect the account under policy. If a file ran, involve endpoint response. No removal, click or account compromise is claimed here.

**References** · [Authentication-Results and trust boundaries](https://www.rfc-editor.org/rfc/rfc8601.html) · [DMARC alignment](https://www.rfc-editor.org/rfc/rfc7489.html)
