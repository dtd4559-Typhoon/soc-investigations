# 03 · Log analysis

[Portfolio](README.md) / [Case reports](01-investigations.md) / [Detection rules](02-detections.md)

## Linux authentication and network traffic

The SSH excerpt uses English syslog with an assumed date of **14 October 2026 UTC**. A fixed lab inventory maps `jump-01` to `10.20.0.15` and `files-02` to `10.20.0.22`. All observations below use the original line and frame numbers.

| [Log line](auth.log) | UTC | Source port | [First frame](network.csv) | SSH banner frame | Result |
| ---: | --- | ---: | ---: | ---: | --- |
| 4 | 09:12:08 | 54101 | 1 | 4 | Failed |
| 5 | 09:12:41 | 54102 | 6 | 9 | Failed |
| 6 | 09:13:19 | 54103 | 11 | 14 | Failed |
| 7 | 09:13:54 | 54104 | 21 | 24 | Failed |
| 8 | 09:14:03 | 54105 | 26 | 29 | Failed |
| 9 | 09:14:21 | 54106 | 31 | 34 | Accepted |

For each sign-in the replay selects the nearest earlier or simultaneous TCP/22 flow within 15 seconds, matching source IP, client port and server IP. All six start two seconds before their log entry. The connection excerpts show setup and identification only. The login result comes from the server.

### Verify the capture

Open [office.pcap](office.pcap) in Wireshark and apply these display filters one at a time.

| Filter | Expected observation |
| --- | --- |
| `ip.addr == 203.0.113.42` | 30 frames across six conversations, including 12 replies |
| `tcp.port == 54106` | Frames 31–35. SYN, SYN/ACK, ACK, SSH identification and ACK |
| `udp.port == 53` | Two frames showing a DNS question and answer |
| `tcp.port == 443` | Three handshake frames. Application data is absent |
| `icmp` | Echo request and reply |

The [flow export](network.csv) is a subset of the fields produced by the [packet analyzer](https://github.com/dtd4559-Typhoon/network-traffic-analyzer). It covers 37 frames, nine conversations, five hosts. The replay reads the CSV and fingerprints the PCAP. To recalculate the flows from bytes, run the companion analyzer on the included packet file. Both input files are identical to the companion lab samples.

**Coverage check.** The final packet is at 09:14:59.017. The first `backup` failure occurs at 09:16:31. A missing flow is expected. Line 10 identifies an invalid account on the same connection as the failure on line 11, so the replay only counts the latter.

**Rule distinction.** The companion detector alerts on a failure burst and tracks later success. This replay anchors on an accepted sign-in and asks whether five matching failures occurred in the prior 300 seconds. A failure-only burst is therefore context here. Intervening successes do not clear this retrospective count.

## Windows identity and changes

[windows.csv](windows.csv) contains 15 normalized event rows from 12 November 2026. [changes.csv](changes.csv) is a separate review source. It does not control whether a Windows event exists.

| Anchor | Keep | Exclude | Conclusion |
| --- | --- | --- | --- |
| W09 remote interactive success | W04, W05, W08 | W06 is desk-18. W07 is t.ross. | Three same-key failures in 201 seconds |
| W11 administrator grant | W09 on desk-17, session 0x8af | W10 is type 3 and session 0x920. W12 changes a different group. | The session links the sign-in to the grant |
| W13 removal | Same computer, group and member as W11 | W03 concerns temp.ops on ops-04 | 102 seconds between grant and removal |
| W15 type 10 success | W14 | Earlier failures use different keys | Single failure below threshold |

A 4624/4625 row names the target account. A 4732/4733 row names the actor in `Account` and the affected user in `Member`. In this small sample the nearest later matching removal measures elapsed time. In larger exports check overlapping grants, reboots, missing events and account SIDs before drawing that conclusion.

## Endpoint actions

In [endpoint.csv](endpoint.csv), group by computer and detection ID. D01 and D05 have successful follow-ups in 17 and 21 seconds. D03 gets a failed action after 15 seconds. D07 has only 30 seconds of follow-up at cutoff. Time order and status both matter. The filenames are labels, with no files attached.

**Field references** · [4624](https://learn.microsoft.com/en-us/windows/security/threat-protection/auditing/event-4624) · [4625](https://learn.microsoft.com/en-us/windows/security/threat-protection/auditing/event-4625) · [4732](https://learn.microsoft.com/en-us/windows/security/threat-protection/auditing/event-4732) · [4733](https://learn.microsoft.com/en-us/windows/security/threat-protection/auditing/event-4733) · [Built-in group identifiers](https://learn.microsoft.com/en-us/windows-server/identity/ad-ds/manage/understand-security-identifiers)
