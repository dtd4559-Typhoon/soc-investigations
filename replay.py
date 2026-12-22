"""Reproduce five SOC findings using only the included evidence and Python 3.10+."""
import argparse
import csv
from datetime import datetime
from email import policy
from email.parser import BytesParser
from email.utils import parseaddr
from hashlib import sha256
from html import escape
import json
from pathlib import Path
import re

ROOT = Path(__file__).resolve().parent
ADMIN = "S-1-5-32-544"
CUTOFF = "2026-11-12T15:30:00Z"
ASSETS = {"jump-01": "10.20.0.15", "files-02": "10.20.0.22"}


def stamp(value):
    dt = datetime.fromisoformat(value.replace("Z", "+00:00"))
    if dt.tzinfo is None:
        raise ValueError("Expected an explicit UTC offset")
    return dt


def seconds(before, after):
    return (stamp(after) - stamp(before)).total_seconds()


def read_rows(name):
    with (ROOT / name).open(encoding="utf-8-sig", newline="") as stream:
        rows = list(csv.DictReader(stream))
    if rows and "Ref" in rows[0]:
        refs = {r["Ref"] for r in rows}
        if "" in refs or len(refs) != len(rows):
            raise ValueError(f"Missing or duplicate reference in {name}")
    return rows


def same(a, b, *fields):
    return all(a[k] and a[k] == b[k] for k in fields)


def remote_logons(events, minimum=3):
    results = []
    for success in events:
        if success["EventID"] != "4624" or success["LogonType"] != "10":
            continue
        failed = [f["Ref"] for f in events if f["EventID"] == "4625" and f["LogonType"] == "10"
                  and same(f, success, "Computer", "Account", "SourceIP")
                  and 0 < seconds(f["TimeUTC"], success["TimeUTC"]) <= 300]
        if len(failed) >= minimum:
            results.append({"ref": success["Ref"], "failures": failed,
                            "account": success["Account"], "session": success["SessionId"]})
    return results


def admin_changes(events, tickets):
    results = []
    for add in events:
        if add["EventID"] != "4732" or add["GroupSid"] != ADMIN:
            continue
        for login in events:
            if login["EventID"] != "4624" or login["LogonType"] != "10":
                continue
            if not same(add, login, "Computer", "Account", "SessionId"):
                continue
            elapsed = seconds(login["TimeUTC"], add["TimeUTC"])
            if not 0 <= elapsed <= 600:
                continue
            approvals = [t["Ticket"] for t in tickets if t["State"] == "approved"
                         and same(t, add, "Computer", "Member", "GroupSid")
                         and t["Actor"] == add["Account"]
                         and stamp(t["StartUTC"]) <= stamp(add["TimeUTC"]) <= stamp(t["EndUTC"])]
            later = [r for r in events if r["EventID"] == "4733"
                     and same(r, add, "Computer", "Member", "GroupSid")
                     and seconds(add["TimeUTC"], r["TimeUTC"]) > 0]
            removal = min(later, key=lambda r: stamp(r["TimeUTC"]), default=None)
            results.append({"ref": add["Ref"], "login": login["Ref"], "actor": add["Account"],
                            "member": add["Member"], "seconds_from_login": int(elapsed),
                            "tickets": approvals, "removal": removal["Ref"] if removal else None,
                            "seconds_until_removal": int(seconds(add["TimeUTC"], removal["TimeUTC"]))
                            if removal else None})
    return results


def endpoint_status(events, cutoff=CUTOFF):
    results = []
    for hit in events:
        if hit["EventID"] != "1116" or not hit["DetectionId"]:
            continue
        age = seconds(hit["TimeUTC"], cutoff)
        if age < 0:
            continue
        actions = [r for r in events if r["EventID"] == "1117"
                   and same(r, hit, "Computer", "DetectionId")
                   and r["ActionTaken"] == "Quarantine"
                   and 0 <= seconds(hit["TimeUTC"], r["TimeUTC"]) <= min(age, 300)]
        success = any(a["Outcome"] == "Success" for a in actions)
        status = "confirmed" if success else ("pending" if age < 300 else "unresolved")
        results.append({"ref": hit["Ref"], "id": hit["DetectionId"], "host": hit["Computer"],
                        "actions": [a["Ref"] for a in actions], "status": status})
    return results


def mail_case(raw, trace):
    msg = BytesParser(policy=policy.default).parsebytes(raw)
    trusted = [str(h) for h in msg.get_all("Authentication-Results", [])
               if str(h).split(";", 1)[0].strip().lower() == "mx.office.example"]
    if len(trusted) != 1:
        raise ValueError("Expected a single result from the lab's trusted mail gateway")
    key = msg["Message-ID"].strip("<>")
    related = [row for row in trace if row["MessageId"] == key]
    domains = {field: parseaddr(str(msg[field]))[1].split("@")[-1].lower()
               for field in ("From", "Reply-To", "Return-Path")}
    auth = dict(re.findall(r"\b(spf|dkim|dmarc)=([a-z]+)", trusted[0], re.I))
    return {"id": key, "domains": domains, "auth": auth,
            "trace": [row["Ref"] for row in related],
            "inbox": [row["Mailbox"] for row in related if row["Disposition"] == "Inbox"],
            "opens": [row["Ref"] for row in related if row["Event"] == "link_open"]}


LOGIN = re.compile(
    r"^Oct 14 (\d\d:\d\d:\d\d) (\S+) sshd\[\d+\]: (Failed|Accepted) \S+ for "
    r"(?:invalid user )?(\S+) from (\S+) port (\d+) ssh2"
)


def ssh_case(lines, flows, lookback=15):
    """Parse this dated lab excerpt. The linked detector handles general syslog."""
    attempts = []
    for ref, line in enumerate(lines, 1):
        match = LOGIN.match(line)
        if not match:
            continue
        clock, host, outcome, account, source, port = match.groups()
        when = "2026-10-14T" + clock + "Z"
        peers = [f for f in flows if f["src"] == source and f["dst"] == ASSETS.get(host)
                 and f["sport"] == port and f["dport"] == "22" and f["protocol"] == "TCP"
                 and 0 <= seconds(f["first"], when) <= lookback]
        peer = max(peers, key=lambda f: stamp(f["first"]), default=None)
        attempts.append({"line": ref, "time": when, "outcome": outcome, "port": port,
                         "host": host, "account": account, "source": source,
                         "frame": int(peer["first_frame"]) if peer else None})
    groups = []
    for row in sorted(attempts, key=lambda r: stamp(r["time"])):
        if row["outcome"] != "Accepted":
            continue
        failures = [r for r in attempts if r["outcome"] == "Failed"
                    and same(row, r, "host", "account", "source")
                    and 0 < seconds(r["time"], row["time"]) <= 300]
        if len(failures) >= 5:
            groups.append({"success": row["line"], "failures": [f["line"] for f in failures],
                           "frames": [f["frame"] for f in failures + [row] if f["frame"]],
                           "delay": int(min(seconds(f["time"], row["time"]) for f in failures))})
    return {"attempts": attempts, "clusters": groups,
            "last_packet": max((f["last"] for f in flows), key=stamp, default=None)}


def investigate(threshold=3, lookback=15):
    windows = read_rows("windows.csv")
    net = read_rows("network.csv")
    return {
        "settings": {"rdp_minimum": threshold, "flow_lookback_seconds": lookback, "cutoff": CUTOFF},
        "ssh": ssh_case((ROOT / "auth.log").read_text(encoding="utf-8").splitlines(), net, lookback),
        "rdp": remote_logons(windows, threshold),
        "admin": admin_changes(windows, read_rows("changes.csv")),
        "endpoint": endpoint_status(read_rows("endpoint.csv")),
        "mail": mail_case((ROOT / "message.txt").read_bytes(), read_rows("mail-trace.csv")),
        "sha256": {f: sha256((ROOT / f).read_bytes()).hexdigest() for f in
                   ("auth.log", "office.pcap", "network.csv", "windows.csv", "changes.csv",
                    "endpoint.csv", "message.txt", "mail-trace.csv")},
    }


def findings(data):
    rows = []
    for item in data["ssh"]["clusters"]:
        rows.append(("01", "SSH access", f"{len(item['failures'])} failures, then success "
                     f"{item['delay']} s later", f"Line {item['success']} / {len(item['frames'])} flows"))
    for item in data["rdp"]:
        rows.append(("02", "Remote sign-in", f"{item['account']} after {len(item['failures'])} failures",
                     f"{item['ref']} / {item['session']}"))
    for item in data["admin"]:
        if not item["tickets"]:
            rows.append(("03", "Local administrator", f"{item['member']} added without a matching ticket",
                         f"{item['login']} / {item['ref']}"))
    for item in data["endpoint"]:
        if item["status"] == "unresolved":
            rows.append(("04", "Endpoint alert", f"{item['host']} has no timely quarantine confirmation",
                         f"{item['ref']} / {item['id']}"))
    mail = data["mail"]
    if mail["auth"].get("dmarc") == "fail" and mail["inbox"]:
        rows.append(("05", "Mail delivery", f"DMARC failed, {len(mail['inbox'])} inbox delivery",
                     f"{len(mail['trace'])} records / {len(mail['opens'])} opens"))
    return rows


def render(data):
    rows = findings(data)
    table = "".join("<tr>" + "".join(f"<td>{escape(str(v))}</td>" for v in row)
                    + "</tr>" for row in rows)
    title = f"{len(rows)} findings for review"
    settings = data["settings"]
    details = "".join(f"<details><summary>{escape(name.upper())}</summary>"
                      f"<pre>{escape(json.dumps(body, indent=2))}</pre></details>"
                      for name, body in data.items())
    return (ROOT / "report-template.html").read_text(encoding="utf-8").replace(
        "{TITLE}", title).replace("{MIN}", str(settings["rdp_minimum"])).replace(
        "{GAP}", str(settings["flow_lookback_seconds"])).replace("{ROWS}", table).replace(
        "{DETAILS}", details)


if __name__ == "__main__":
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("--rdp-min", type=int, default=3)
    cli.add_argument("--flow-seconds", type=int, default=15)
    options = cli.parse_args()
    if options.rdp_min < 1 or options.flow_seconds < 0:
        cli.error("rdp-min must be positive and flow-seconds cannot be negative")
    result = investigate(options.rdp_min, options.flow_seconds)
    out = ROOT / "output"
    out.mkdir(exist_ok=True)
    (out / "results.json").write_text(json.dumps(result, indent=2) + "\n", encoding="utf-8")
    (out / "review.html").write_text(render(result), encoding="utf-8")
    for row in findings(result):
        print(" | ".join(row))
    print("Review output/review.html and output/results.json")
