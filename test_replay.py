"""Regression checks for lab rules, negative controls and evidence references."""
import csv
from pathlib import Path
import re
import unittest

import replay as lab


class ReviewTests(unittest.TestCase):
    def setUp(self):
        self.win = lab.read_rows("windows.csv")
        self.av = lab.read_rows("endpoint.csv")
        self.changes = lab.read_rows("changes.csv")

    def test_default_queue(self):
        report = lab.investigate()
        self.assertEqual([r[0] for r in lab.findings(report)], ["01", "02", "03", "04", "05"])
        self.assertEqual(len(report["sha256"]), 8)
        self.assertIn("5 findings for review", lab.render(report))

    def test_ssh_join(self):
        data = lab.investigate()["ssh"]
        self.assertEqual(len(data["attempts"]), 13)
        self.assertEqual(data["clusters"], [{"success": 9, "failures": [4, 5, 6, 7, 8],
                                             "frames": [1, 6, 11, 21, 26, 31], "delay": 18}])
        backup = [r for r in data["attempts"] if r["account"] == "backup"]
        self.assertEqual(len(backup), 5)
        self.assertTrue(all(lab.seconds(data["last_packet"], r["time"]) > 0 for r in backup))

    def test_short_lookback_preserves_auth(self):
        cluster = lab.investigate(lookback=1)["ssh"]["clusters"][0]
        self.assertEqual((cluster["success"], cluster["frames"]), (9, []))

    def test_source_port_is_part_of_match(self):
        flows = lab.read_rows("network.csv")
        flows[7]["sport"] = "41000"
        raw = (lab.ROOT / "auth.log").read_text().splitlines()
        self.assertNotIn(31, lab.ssh_case(raw, flows)["clusters"][0]["frames"])

    def test_host_and_account_exclusions(self):
        row, = lab.remote_logons(self.win)
        self.assertEqual((row["ref"], row["failures"]), ("W09", ["W04", "W05", "W08"]))
        self.assertEqual(lab.remote_logons(self.win, 4), [])

    def test_login_bounds(self):
        fail, success = self.win[3], self.win[8]
        for clock, hits in [("14:00:10", 0), ("14:00:11", 1), ("14:05:11", 0), ("14:06:07", 0)]:
            with self.subTest(clock=clock):
                fail["TimeUTC"] = "2026-11-12T" + clock + "Z"
                self.assertEqual(len(lab.remote_logons([fail, success], 1)), hits)

    def test_source_and_logon_type(self):
        for changed in ({"SourceIP": "192.0.2.201"}, {"LogonType": "3"}):
            self.assertEqual(lab.remote_logons([dict(self.win[3], **changed), self.win[8]], 1), [])

    def test_admin_context(self):
        ok, review = lab.admin_changes(self.win, self.changes)
        self.assertEqual((ok["ref"], ok["tickets"]), ("W02", ["CHG-204"]))
        self.assertEqual((review["login"], review["ref"], review["removal"]), ("W09", "W11", "W13"))
        self.assertEqual((review["seconds_from_login"], review["seconds_until_removal"]), (111, 102))
        self.assertEqual(review["tickets"], [])

    def test_wrong_session_no_join(self):
        self.win[10]["SessionId"] = "0x099"
        self.assertEqual([r["ref"] for r in lab.admin_changes(self.win, self.changes)], ["W02"])

    def test_approval_needs_both_actor_and_window(self):
        self.changes[1]["Actor"] = "p.chen"
        self.assertEqual(lab.admin_changes(self.win, self.changes)[1]["tickets"], [])
        self.changes[1]["StartUTC"] = "2026-11-12T14:00:00Z"
        self.assertEqual(lab.admin_changes(self.win, self.changes)[1]["tickets"], ["CHG-205"])

    def test_action_outcome_and_observation_window(self):
        rows = lab.endpoint_status(self.av)
        self.assertEqual([r["status"] for r in rows], ["confirmed", "unresolved", "confirmed", "pending"])
        self.assertEqual(rows[1]["actions"], ["D04"])
        later = lab.endpoint_status(self.av, "2026-11-12T15:34:30Z")
        self.assertEqual(later[-1]["status"], "unresolved")

    def test_action_identity_and_boundary(self):
        hit, action = self.av[:2]
        for override, expected in [({"Computer": "desk-22"}, "unresolved"),
                                   ({"DetectionId": "LAB-42"}, "unresolved"),
                                   ({"TimeUTC": "2026-11-12T15:20:00Z"}, "confirmed"),
                                   ({"TimeUTC": "2026-11-12T15:20:01Z"}, "unresolved")]:
            with self.subTest(change=override):
                out = lab.endpoint_status([hit, dict(action, **override)])
                self.assertEqual(out[0]["status"], expected)

    def test_exact_message_key(self):
        mail = lab.investigate()["mail"]
        self.assertEqual(mail["trace"], ["M01", "M02", "M03"])
        self.assertEqual(mail["opens"], [])
        self.assertEqual(mail["auth"], {"spf": "pass", "dkim": "none", "dmarc": "fail"})
        self.assertNotEqual(mail["domains"]["From"], mail["domains"]["Return-Path"])

    def test_missing_or_duplicate_gateway_rejected(self):
        raw = (lab.ROOT / "message.txt").read_bytes()
        for data in (raw.replace(b"mx.office.example", b"mx.elsewhere.example"),
                     b"Authentication-Results: mx.office.example; spf=pass\n" + raw):
            with self.assertRaises(ValueError):
                lab.mail_case(data, [])

    def test_template_escapes_fields(self):
        report = lab.investigate()
        report["rdp"][0]["account"] = "<em>example</em>"
        html = lab.render(report)
        self.assertIn("&lt;em&gt;example&lt;/em&gt;", html)
        self.assertNotIn("<em>example", html)

    def test_inline_kql_data_matches_csv(self):
        # Check fixture parity, not query compilation. The lab does not emulate Kusto.
        files = sorted(lab.ROOT.glob("rule-*.kql"))
        self.assertEqual(len(files), 3)
        for path in files:
            source = path.read_text(encoding="utf-8")
            header = re.search(r"datatable\((.+)\)", source).group(1)
            fields = [pair.split(":")[0] for pair in header.split(", ")]
            table = source.split("\n[\n")[1].split("\n];")[0]
            table = re.sub(r"datetime\(([^)]+)\)", r"\1", table).replace("int(null)", "")
            rows = list(csv.reader(table.split(",\n"), skipinitialspace=True))
            expected = self.av if path.name.startswith("rule-03") else self.win
            self.assertEqual(fields, list(expected[0]))
            self.assertEqual(rows, [list(r.values()) for r in expected])


if __name__ == "__main__":
    unittest.main()
