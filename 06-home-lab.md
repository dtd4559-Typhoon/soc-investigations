# 06 · Offline home lab

[Portfolio](README.md) / [Source](replay.py) / [Tests](test_replay.py)

The lab runs on one Windows workstation. Python reads small local fixtures and produces an offline HTML review and JSON evidence export. No production accounts, cloud ingestion, virtual machines or live threats are required. The Windows and Defender events are normalized simulations. The screenshots show the actual local report generated from them.

## Data path

```mermaid
flowchart TD
    A["SSH log and flow CSV"] --> D["Match sign-ins and flows"]
    B["Windows events and tickets"] --> E["Join sessions and approvals"]
    C["Endpoint actions"] --> F["Check quarantine outcomes"]
    G["Message and trace"] --> H["Scope mailbox delivery"]
    D --> I["Python case review"]
    E --> I
    F --> I
    H --> I
    I --> J["HTML findings"]
    I --> K["JSON evidence"]
```

## Setup and reproduction

1. Download the ZIP from **Code** and extract it. Open a terminal in the folder that contains `replay.py`.
2. Check `python --version`. Use Python 3.10 or later. The Windows replay was checked on Python 3.12.14 and Edge 159. The program uses only the standard library.
3. Run `python -m unittest discover -v`. Expect 16 passing tests.
4. Run `python replay.py` and open `output/review.html`. The report has five rows. The panels beneath them expand locally even with scripting disabled.
5. Open `output/results.json` for event references, outcome details and input fingerprints. Generated outputs are replaced on each run. Copy them elsewhere first if you need to retain a comparison.

![Default local case review showing five signals](case-review.png)

The first row counts matched conversations. The Windows rows share W09 and should be combined into one incident. The last row counts matching trace records. A zero in the opens column means the supplied trace has no matching record.

## Inspect a decision

Expand **ADMIN**. CHG-204 appears under W02. The W11 ticket list is empty, even though CHG-205 refers to the same machine and member. Compare the actor and start time in [changes.csv](changes.csv).

![Expanded administrator results showing the approved comparison and unmatched grant](session-detail.png)

## Change one setting

| Command | Expected change | Lesson |
| --- | --- | --- |
| `python replay.py --rdp-min 4` | Four findings. Case 02 drops out, while 03 remains. | A privilege rule can still detect activity when the authentication threshold misses it. |
| `python replay.py --flow-seconds 1` | Five findings. Case 01 has zero matching flows. | A two-second delay exceeds the narrower join. Loss of corroboration does not undo a sign-in. |
| `python replay.py` | Five findings and six SSH flow matches | Restore the baseline. |

The endpoint cutoff is fixed at 15:30 UTC. The rule requires five minutes of follow-up. LAB-44 is 30 seconds old then. The test advances the clock to 15:34:30 with no new events to demonstrate the boundary. An analyst would first request later telemetry.

## Scope and limitations

The laptop or desktop runs a batch replay. The sample has no live Sentinel connection, mail delivery, real Defender agent, automatic response, or persistent case storage. KQL files use inline copies of the event tables. The optional workspace hunt requires an authorized Sentinel workspace. The PCAP is provided for independent review. Python uses the included flow export for matching. The fixed SSH date and host mapping apply to this scenario only.

Keep original personal logs and mail outside this repository. Use the supplied synthetic data to reproduce the cases.
