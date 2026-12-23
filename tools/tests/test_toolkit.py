#!/usr/bin/env python3
"""Unit tests for the portable BotOptimizer companion toolkit."""

import json
import os
import sqlite3
import stat
import sys
import tempfile
import unittest
from unittest import mock

TOOLS_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
REPO_ROOT = os.path.dirname(TOOLS_DIR)
sys.path.insert(0, TOOLS_DIR)

import _orca_paths
import apply_staged
import audit_pii_lint
import build_bot_dossier
import discover_roster
import make_audit_prompt
import make_meta_prompt
import rebuild_index
import stale_wait_check


class TestDiscoverRoster(unittest.TestCase):
    def test_three_distinct_families(self):
        agents = [
            {"id": "claude", "name": "Claude", "default": False},
            {"id": "codex", "name": "Codex", "default": True},
            {"id": "antigravity", "name": "Antigravity", "default": False},
            {"id": "cursor", "name": "Cursor", "default": False},
        ]
        models = {
            "claude": [
                {"id": "claude-haiku-sample", "label": "Haiku", "isDefault": False, "efforts": [{"value": "low"}]},
                {"id": "claude-opus-sample", "label": "Opus", "isDefault": True, "efforts": [{"value": "high"}, {"value": "max"}]},
            ],
            "codex": [
                {"id": "gpt-codex-sample", "label": "Codex Flagship", "isDefault": True, "efforts": [{"value": "high"}, {"value": "xhigh"}]},
            ],
            "antigravity": [
                {"id": "gemini-pro-sample", "label": "Gemini Pro", "isDefault": True, "efforts": [{"value": "high"}, {"value": "extra-high"}]},
            ],
            "cursor": [
                {"id": "claude-opus-sample", "label": "Opus via Cursor", "isDefault": True, "efforts": [{"value": "high"}]},
            ],
        }
        roster = discover_roster.build_roster(agents, models)
        self.assertEqual(roster["mode"], "multi-family-3")
        self.assertEqual(roster["distinct_families"], 3)
        fams = {p["family"] for p in roster["audit_passes"]}
        self.assertEqual(fams, {"anthropic", "openai", "google"})
        self.assertNotEqual(roster["fixer"]["family"], roster["validator"]["family"])
        self.assertIn(discover_roster.normalize_effort_name(roster["meta_reviewer"]["effort"]), ("xhigh", "max"))
        md = discover_roster.render_markdown(roster)
        self.assertIn("Configured CLI & Model Roster", md)
        self.assertIn("claude-pass.md", md)

    def test_excludes_signed_out_and_unknown_families(self):
        agents = [
            {"id": "claude", "name": "Claude", "default": True},
            {"id": "pi", "name": "Pi", "default": False},
            {"id": "custom-cli", "name": "Custom", "default": False},
        ]
        models = {
            "claude": [{"id": "claude-sonnet-sample", "isDefault": True, "efforts": ["high"]}],
            "pi": [],
            "custom-cli": [{"id": "proprietary-model-x", "isDefault": True, "efforts": ["none", "extra-high"]}],
        }
        errors = {"pi": "The provider account is signed out."}
        roster = discover_roster.build_roster(agents, models, errors_by_agent=errors)
        self.assertEqual(roster["mode"], "single-family-split")
        self.assertEqual(roster["distinct_families"], 1)
        self.assertEqual(len(roster["skipped_agents"]), 1)
        self.assertEqual(roster["skipped_agents"][0]["agent"], "pi")
        md = discover_roster.render_markdown(roster)
        self.assertIn("Skipped / Unavailable CLIs", md)
        self.assertIn("signed out", md)

    def test_multi_provider_cursor_only_splits_into_families(self):
        agents = [{"id": "cursor", "name": "Cursor", "default": True}]
        models = {
            "cursor": [
                {"id": "claude-opus-sample", "label": "Opus", "isDefault": False, "efforts": ["high"]},
                {"id": "chatgpt-sample", "label": "GPT", "isDefault": False, "efforts": ["high", "extra-high"]},
                {"id": "gemini-flagship-sample", "label": "Gemini", "isDefault": False, "efforts": ["none", "extra-high"]},
            ]
        }
        roster = discover_roster.build_roster(agents, models)
        self.assertEqual(roster["mode"], "multi-family-3")
        self.assertEqual({p["family"] for p in roster["audit_passes"]}, {"anthropic", "openai", "google"})
        google_pass = [p for p in roster["audit_passes"] if p["family"] == "google"][0]
        self.assertEqual(google_pass["effort"], "extra-high")

    def test_gemini_not_penalized_for_mini_and_aliases_recognized(self):
        gem_score = discover_roster.score_model({"id": "gemini-sample", "label": "Gemini", "efforts": ["high"]})
        mini_score = discover_roster.score_model({"id": "gpt-mini-sample", "label": "Mini", "efforts": ["high"]})
        self.assertGreater(gem_score, mini_score)
        self.assertEqual(discover_roster.infer_family("other", "qwen3-coder"), "qwen")
        self.assertEqual(discover_roster.infer_family("other", "chatgpt-latest"), "openai")
        self.assertEqual(discover_roster.infer_family("other", "gemma-sample"), "google")
        self.assertEqual(discover_roster.infer_family("custom", "unknown-xyz"), "unknown")
        self.assertEqual(discover_roster.pick_effort(["none", "extra-high"], discover_roster.EFFORT_RANK_META), "extra-high")
        self.assertIsNone(discover_roster.pick_effort(["none", "off"], discover_roster.EFFORT_RANK_STANDARD))


class TestApplyStaged(unittest.TestCase):
    def test_freeze_verify_apply_exec_bit_and_refuse_orca_managed(self):
        with tempfile.TemporaryDirectory() as td:
            src = os.path.join(td, "staged.sh")
            dst = os.path.join(td, "target.md")
            new_dst = os.path.join(td, "new_script.sh")
            manifest = os.path.join(td, "manifest.json")
            backups = os.path.join(td, "backups")
            with open(src, "w", encoding="utf-8") as fh:
                fh.write("#!/bin/sh\necho new\n")
            if not sys.platform.startswith("win"):
                os.chmod(src, 0o755)
            with open(dst, "w", encoding="utf-8") as fh:
                fh.write("old content\n")
            apply_staged.freeze_manifest(manifest, [src])
            _, mismatches = apply_staged.verify_manifest(manifest)
            self.assertEqual(mismatches, [])

            applied = apply_staged.apply_staged(manifest, [f"{src}={dst}", f"{src}={new_dst}"], backups)
            self.assertEqual(len(applied), 2)
            with open(dst, encoding="utf-8") as fh:
                self.assertEqual(fh.read(), "#!/bin/sh\necho new\n")
            with open(applied[0]["backup"], encoding="utf-8") as fh:
                self.assertEqual(fh.read(), "old content\n")
            if not sys.platform.startswith("win"):
                self.assertTrue(bool(stat.S_IMODE(os.stat(new_dst).st_mode) & stat.S_IXUSR))

            with open(src, "w", encoding="utf-8") as fh:
                fh.write("tampered\n")
            _, mismatches2 = apply_staged.verify_manifest(manifest)
            self.assertEqual(len(mismatches2), 1)

            apply_staged.freeze_manifest(manifest, [src])
            managed_dst = os.path.join(td, "AGENTS.md")
            with self.assertRaises(ValueError):
                apply_staged.apply_staged(manifest, [f"{src}={managed_dst}"], os.path.join(td, "b2"))


class TestAuditPiiLint(unittest.TestCase):
    def test_detects_external_email_and_expanded_secrets(self):
        with tempfile.TemporaryDirectory() as td:
            _orca_paths.safe_chmod(td, 0o700)
            f_ok = os.path.join(td, "ok.md")
            with open(f_ok, "w", encoding="utf-8") as fh:
                fh.write(
                    "Safe: user@example.org and "
                    + "pkg" + "@" + "1.2.3-beta.rc and "
                    + "ops" + "@" + "internal.test\n"
                )
            _orca_paths.safe_chmod(f_ok, 0o600)
            res = audit_pii_lint.lint_directory(td, allow_domains=["internal.test"])
            self.assertEqual(res["external_emails_count"], 0)
            self.assertEqual(res["secret_hits_count"], 0)
            self.assertEqual(res["bad_permissions_count"], 0)

            f_bad = os.path.join(td, "bad.md")
            jwt_fake = "eyJ" + "a" * 12 + ".eyJ" + "b" * 12 + "." + "c" * 12
            pem_fake = "-----BEGIN " + "RSA PRIVATE KEY-----"
            with open(f_bad, "w", encoding="utf-8") as fh:
                fh.write(
                    "Leaked: " + "alice" + "@" + "customer-domain.invalid\n"
                    + "ghu_" + "A" * 24 + "\n"
                    + "glpat-" + "B" * 20 + "\n"
                    + "xoxp-" + "C" * 16 + "\n"
                    + jwt_fake + "\n"
                    + pem_fake + "\n"
                )
            _orca_paths.safe_chmod(f_bad, 0o644)
            res2 = audit_pii_lint.lint_directory(td, allow_domains=["internal.test"])
            self.assertEqual(res2["external_emails_count"], 1)
            self.assertEqual(res2["secret_hits_count"], 5)
            if not sys.platform.startswith("win"):
                self.assertEqual(res2["bad_permissions_count"], 1)


class TestPromptsAndIndex(unittest.TestCase):
    def test_make_audit_and_meta_prompts_and_index(self):
        with tempfile.TemporaryDirectory() as td:
            bots_root = os.path.join(td, "bots")
            bot_dir = os.path.join(bots_root, "sample-bot")
            os.makedirs(bot_dir)
            with open(os.path.join(bot_dir, "bot.json"), "w", encoding="utf-8") as fh:
                json.dump({"id": "bot-sample-id", "name": "Sample Bot", "agent": "codex"}, fh)

            playbook = os.path.join(REPO_ROOT, "skills", "audit-playbook", "SKILL.md")
            name, prompt = make_audit_prompt.build_prompt(
                "sample-bot",
                os.path.join(td, "dossier"),
                bots_root=bots_root,
                playbook_path=playbook,
            )
            self.assertEqual(name, "Sample Bot")
            self.assertIn("Sample Bot", prompt)
            self.assertIn("Core Read-Only Audit Charter", prompt)

            audits_root = os.path.join(td, "audits")
            slug_dir = os.path.join(audits_root, "sample-bot")
            os.makedirs(slug_dir)
            with open(os.path.join(slug_dir, "codex-pass.md"), "w", encoding="utf-8") as fh:
                fh.write("# Codex pass\n")
            with open(os.path.join(slug_dir, "report.md"), "w", encoding="utf-8") as fh:
                fh.write("# Report\n")

            mprompt, passes, rep = make_meta_prompt.build_meta_prompt(
                "Sample Bot",
                "sample-bot",
                os.path.join(td, "dossier"),
                audits_root=audits_root,
                playbook_path=playbook,
            )
            self.assertEqual(len(passes), 1)
            self.assertTrue(rep["exists"])
            self.assertIn("codex-pass.md", mprompt)

            idx_md = rebuild_index.render_index(audits_dir=audits_root, bots_root=bots_root, items_db=os.path.join(td, "none.sqlite"))
            self.assertIn("Sample Bot", idx_md)
            self.assertIn("`codex-pass.md`", idx_md)


class TestStaleWaitCheck(unittest.TestCase):
    def test_detects_expired_wait_stale_work_and_ignores_pr_hashes(self):
        self.assertEqual(
            stale_wait_check.extract_item_numbers("Fix PR #123, PR#99, PRs #12 and #13, repo#45, MR #7, plus item #42"),
            [42],
        )
        self.assertEqual(stale_wait_check.extract_item_numbers("Reopen item 77 after pull request #88"), [77])

        with tempfile.TemporaryDirectory() as td:
            bots_root = os.path.join(td, "bots")
            bot_dir = os.path.join(bots_root, "sample-bot")
            os.makedirs(bot_dir)
            with open(os.path.join(bot_dir, "bot.json"), "w", encoding="utf-8") as fh:
                json.dump({"id": "bot-sample-id", "name": "Sample Bot", "agent": "codex"}, fh)

            data_dir = os.path.join(td, "orca-data")
            os.makedirs(data_dir)
            ci = sqlite3.connect(os.path.join(data_dir, "bot-items.sqlite"))
            ci.execute("CREATE TABLE items (uid TEXT, number INTEGER, title TEXT, status TEXT, owner_bot_id TEXT)")
            ci.execute("CREATE TABLE item_links (item_uid TEXT, kind TEXT, ref TEXT)")
            ci.execute("INSERT INTO items VALUES ('u1', 42, 'Waiting item', 'waiting', 'bot-sample-id')")
            ci.execute("INSERT INTO items VALUES ('u2', 123, 'Done item', 'done', 'bot-sample-id')")
            ci.execute("INSERT INTO items VALUES ('u3', 43, 'Healthy waiting with spent prior wake', 'waiting', 'bot-sample-id')")
            ci.execute("INSERT INTO item_links VALUES ('u1', 'automation', 'auto-1')")
            ci.execute("INSERT INTO item_links VALUES ('u3', 'automation', 'auto-1')")
            ci.execute("INSERT INTO item_links VALUES ('u3', 'automation', 'auto-2')")
            ci.commit()
            ci.close()

            cw = sqlite3.connect(os.path.join(data_dir, "bot-work.sqlite"))
            cw.execute("CREATE TABLE bot_work (id TEXT, bot_id TEXT, dispatch_id TEXT, task_id TEXT, source TEXT, external_id TEXT, created_at INTEGER, closed_at INTEGER)")
            cw.execute("INSERT INTO bot_work VALUES ('w1', 'bot-sample-id', 'd1', 't1', 'chat', 'c1', 1700000000000, NULL)")
            cw.commit()
            cw.close()

            co = sqlite3.connect(os.path.join(data_dir, "orchestration.db"))
            co.execute("CREATE TABLE dispatch_contexts (id TEXT, status TEXT)")
            co.execute("INSERT INTO dispatch_contexts VALUES ('d1', 'completed')")
            co.commit()
            co.close()

            with open(os.path.join(data_dir, "bot-look-around.json"), "w", encoding="utf-8") as fh:
                json.dump({
                    "bots": {
                        "bot-sample-id": {
                            "suggestions": [
                                {"id": "sg1", "status": "open", "title": "Review PR #123 and PR#123 on org/repo#123"},
                                {"id": "sg2", "status": "open", "title": "Follow up on item #123"},
                            ]
                        }
                    }
                }, fh)

            autos_path = os.path.join(td, "autos.json")
            with open(autos_path, "w", encoding="utf-8") as fh:
                json.dump({
                    "result": [
                        {"id": "auto-1", "name": "Expired wake", "enabled": True, "once": {"by": 1700000000000}},
                        {"id": "auto-2", "name": "Healthy future wake", "enabled": True, "once": {"by": 1700090000000}},
                    ]
                }, fh)

            rep = stale_wait_check.check_stale_waits(
                bot_folder="sample-bot",
                bots_root=bots_root,
                orca_data_dir=data_dir,
                automations_json=autos_path,
                now_ms=1700010000000,
            )
            self.assertEqual(len(rep["expired_waiting_items"]), 1)
            self.assertEqual(rep["expired_waiting_items"][0]["item_number"], 42)
            self.assertEqual(len(rep["stale_open_bot_work"]), 1)
            self.assertEqual(len(rep["stale_look_around_suggestions"]), 1)
            self.assertEqual(rep["stale_look_around_suggestions"][0]["suggestion_id"], "sg2")


class TestBuildBotDossierPortable(unittest.TestCase):
    def test_pem_body_fully_redacted_multiline_and_json_escaped(self):
        pem_hdr = "-----BEGIN " + "RSA PRIVATE KEY-----"
        pem_ftr = "-----END " + "RSA PRIVATE KEY-----"
        body_marker = "MIIEOWIBAAKCAQEASUPERSECRETBODYLINE1234567890"
        multi = f"before\n{pem_hdr}\n{body_marker}\n{pem_ftr}\nafter"
        out_multi = build_bot_dossier.redact_secrets(multi)
        self.assertNotIn(body_marker, out_multi)
        self.assertIn("[REDACTED:PEM_PRIVATE_KEY]", out_multi)
        self.assertIn("after", out_multi)

        escaped = json.dumps({"k": multi})
        out_esc = build_bot_dossier.redact_secrets(escaped)
        self.assertNotIn(body_marker, out_esc)
        self.assertIn("[REDACTED:PEM_PRIVATE_KEY]", out_esc)

    def test_dossier_non_default_home_no_fchmod_no_zstd_and_redaction(self):
        with tempfile.TemporaryDirectory() as td:
            bots_root = os.path.join(td, "custom-home", "bots")
            bot_dir = os.path.join(bots_root, "sample-bot")
            os.makedirs(bot_dir)
            with open(os.path.join(bot_dir, "bot.json"), "w", encoding="utf-8") as fh:
                json.dump({"id": "bot-sample-id", "name": "Sample Bot", "agent": "claude"}, fh)
            with open(os.path.join(bot_dir, "SOUL.md"), "w", encoding="utf-8") as fh:
                fh.write("# Sample Bot\n")

            claude_root = os.path.join(td, "claude-projects")
            slug_dir = os.path.join(claude_root, _orca_paths.claude_project_slug(bot_dir))
            os.makedirs(slug_dir)
            with open(os.path.join(slug_dir, "sess1.jsonl"), "w", encoding="utf-8") as fh:
                fh.write(json.dumps({
                    "type": "assistant",
                    "message": {"content": [{"type": "tool_use", "id": "tu1", "name": "Read", "input": {"file_path": "SOUL.md"}}]},
                }) + "\n")
                fh.write(json.dumps({"note": "ghu_" + "X" * 24}) + "\n")

            data_dir = os.path.join(td, "orca-data")
            prof_dir = os.path.join(data_dir, "profiles", "work-profile")
            os.makedirs(prof_dir)
            cp = sqlite3.connect(os.path.join(prof_dir, "profile-state.db"))
            cp.execute("CREATE TABLE profile_state_documents (domain TEXT, payload TEXT)")
            cp.execute("CREATE TABLE profile_state_automation_runs (ordinal INTEGER, payload TEXT)")
            cp.execute(
                "INSERT INTO profile_state_documents VALUES ('bots', ?)",
                (json.dumps([{"id": "bot-sample-id", "lookAround": {"on": True, "every": "mornings", "focus": "PRs"}}]),),
            )
            cp.commit()
            cp.close()

            ci = sqlite3.connect(os.path.join(data_dir, "bot-items.sqlite"))
            ci.execute(
                "CREATE TABLE items (uid TEXT, number INTEGER, owner_bot_id TEXT, title TEXT, "
                "done_means TEXT, status TEXT, status_note TEXT, created_at INTEGER, updated_at INTEGER, closed_at INTEGER)"
            )
            ci.execute("CREATE TABLE item_events (item_uid TEXT, kind TEXT, actor TEXT, data TEXT, created_at INTEGER)")
            ci.execute("CREATE TABLE item_links (item_uid TEXT, kind TEXT, ref TEXT, label TEXT, created_at INTEGER)")
            ci.commit()
            ci.close()

            cw = sqlite3.connect(os.path.join(data_dir, "bot-work.sqlite"))
            cw.execute(
                "CREATE TABLE bot_work (id TEXT, bot_id TEXT, dispatch_id TEXT, task_id TEXT, source TEXT, "
                "external_id TEXT, title TEXT, close_reason TEXT, created_at INTEGER, closed_at INTEGER)"
            )
            cw.commit()
            cw.close()

            cd = sqlite3.connect(os.path.join(data_dir, "agent-session-domain.db"))
            cd.execute(
                "CREATE TABLE agent_session_records (session_id TEXT, adopted_native_id TEXT, record_json TEXT)"
            )
            cd.execute(
                "CREATE TABLE journal_items (id TEXT, session_id TEXT, ordinal INTEGER, kind TEXT, "
                "message_role TEXT, payload_json TEXT, output_blob BLOB)"
            )
            rec_obj = {
                "provider": "claude",
                "title": "Sample Home Chat",
                "launchDirectory": bot_dir,
                "updatedAt": 1700000000000,
                "location": {"workspaceId": "ws-sample"},
            }
            cd.execute(
                "INSERT INTO agent_session_records VALUES ('sess-home-1', 'sess1', ?)",
                (json.dumps(rec_obj),),
            )
            cd.execute(
                "INSERT INTO journal_items VALUES ('j1', 'sess-home-1', 1, 'tool-call', 'assistant', ?, NULL)",
                (json.dumps({"body": {"toolCallId": "tc1", "toolName": "read_file", "input": {"path": "SOUL.md"}, "status": "completed"}}),),
            )
            cd.commit()
            cd.close()

            co = sqlite3.connect(os.path.join(data_dir, "orchestration.db"))
            co.execute(
                "CREATE TABLE messages (id TEXT, sender TEXT, recipient TEXT, message_type TEXT, "
                "subject TEXT, body TEXT, status TEXT, reply_to TEXT, created_at INTEGER, updated_at INTEGER)"
            )
            co.execute(
                "CREATE TABLE dispatch_contexts (id TEXT, task_id TEXT, run_id TEXT, status TEXT, "
                "creator_handle TEXT, creator_orca_session_id TEXT, assignee_handle TEXT, "
                "assignee_orca_session_id TEXT, created_at INTEGER, updated_at INTEGER)"
            )
            co.execute(
                "CREATE TABLE bot_requests (message_id TEXT, from_bot_id TEXT, to_bot_id TEXT, "
                "purpose TEXT, created_at INTEGER, awaiting INTEGER, record TEXT)"
            )
            co.execute(
                "CREATE TABLE bot_request_outcomes (message_id TEXT, outcome TEXT)"
            )
            co.execute(
                "CREATE TABLE open_bot_requests (from_handle TEXT, message_id TEXT)"
            )
            co.execute(
                "CREATE TABLE unread_worker_report_dispatches (dispatch_id TEXT, message_id TEXT)"
            )
            co.execute(
                "CREATE TABLE worker_dock_provider_failures (id TEXT, source TEXT, settlement TEXT, changed_at INTEGER, entry TEXT)"
            )
            co.execute(
                "CREATE TABLE worker_terminal_resources (origin_dispatch_id TEXT, owner_dispatch_id TEXT, "
                "ownership_state TEXT, release_state TEXT, retained_reason TEXT, resume_session TEXT)"
            )
            co.commit()
            co.close()

            with open(os.path.join(data_dir, "bot-look-around.json"), "w", encoding="utf-8") as fh:
                json.dump({"bots": {"bot-sample-id": {"runs": [], "suggestions": []}}}, fh)

            errs = []
            fake_zstd = b"\x28\xb5\x2f\xfd\x00\x01\x02"
            with mock.patch.object(build_bot_dossier, "_get_libzstd", return_value=None):
                build_bot_dossier.decompress_output_blob(fake_zstd, errors_list=errs, zstd_bin="")
                build_bot_dossier.decompress_output_blob(fake_zstd, errors_list=errs, zstd_bin="")
            self.assertEqual(len(errs), 1)

            out_dir = os.path.join(td, "out")
            fake_orca = mock.Mock(returncode=0, stdout='{"result": []}', stderr="")
            with mock.patch.object(build_bot_dossier.subprocess, "run", return_value=fake_orca):
                with mock.patch.object(_orca_paths.os, "fchmod", side_effect=OSError("unsupported"), create=True):
                    res = build_bot_dossier.build_dossier(
                        "sample-bot",
                        out_dir,
                        bots_root=bots_root,
                        orca_data_dir=data_dir,
                        claude_projects_dir=claude_root,
                        codex_dir=os.path.join(td, "codex"),
                        agy_roots=[],
                        config_dir=os.path.join(td, "cfg"),
                        zstd_bin="",
                    )
            self.assertEqual(res["exit_code"], 0)
            self.assertEqual(res["collection_errors"], [])
            self.assertEqual(res["coordinator_sessions"], 1)
            with open(os.path.join(out_dir, "transcript_digest.md"), encoding="utf-8") as fh:
                digest = fh.read()
            self.assertIn("Native Claude JSONLs: 1 top-level", digest)
            self.assertIn("every=`mornings`", digest)
            self.assertIn("ghu_" + "@claude:sess1.jsonl=1", digest)
            self.assertNotIn("ghu_" + "X" * 24, digest)


if __name__ == "__main__":
    unittest.main()
