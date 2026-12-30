import io
import os
import pathlib
import subprocess
import sys
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout

SCRIPTS_DIR = pathlib.Path(__file__).resolve().parent.parent / "scripts"
sys.path.insert(0, str(SCRIPTS_DIR))

import check_agent_guidance as guidance
import check_design_review_trailer as trailer
import check_pr_policy as pr_policy
import check_repo_hygiene as hygiene
import check_supabase_isolation as supabase_iso
import check_xcodegen_sync as xcodegen


def init_git_repo(root: pathlib.Path) -> None:
    subprocess.run(["git", "-C", str(root), "init", "-b", "main"], check=True, stdout=subprocess.DEVNULL)
    subprocess.run(["git", "-C", str(root), "config", "user.email", "test@example.com"], check=True)
    subprocess.run(["git", "-C", str(root), "config", "user.name", "Test"], check=True)


def commit_all(root: pathlib.Path, message: str) -> str:
    subprocess.run(["git", "-C", str(root), "add", "-A"], check=True)
    subprocess.run(["git", "-C", str(root), "commit", "-m", message], check=True, stdout=subprocess.DEVNULL)
    return subprocess.check_output(["git", "-C", str(root), "rev-parse", "HEAD"], text=True).strip()


class RepoHygieneTests(unittest.TestCase):
    def test_blocks_secrets_forbidden_files_media_and_patterns(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            init_git_repo(root)
            (root / ".env").write_text("SECRET=1\n")
            (root / ".env.example").write_text("SECRET=\n")
            (root / "demo.mp4").write_bytes(b"\x00fakevideo")
            (root / "src").mkdir()
            # Construct synthetic token dynamically so this test file itself stays clean.
            fake_gh = "ghp_" + "A" * 36
            (root / "src" / "app.ts").write_text(f"const tok = '{fake_gh}';\n// AGPL-3.0\n")
            (root / "netlify" / "functions").mkdir(parents=True)
            (root / "netlify" / "functions" / "extra.mjs").write_text("export default () => {};\n")
            commit_all(root, "initial")

            tracked = hygiene.git_tracked_files(root)
            self.assertTrue(hygiene.check_forbidden_files(tracked, hygiene.DEFAULT_FORBIDDEN_FILES, [".env.example"]))
            self.assertFalse(hygiene.check_forbidden_files([".env.example"], hygiene.DEFAULT_FORBIDDEN_FILES, [".env.example"]))
            self.assertTrue(hygiene.check_media_files(tracked, block_videos=True, block_screenshots=False, allow_media_paths=[]))
            self.assertFalse(hygiene.check_media_files(tracked, block_videos=True, block_screenshots=False, allow_media_paths=["demo.mp4"]))
            self.assertTrue(hygiene.check_secrets(root, tracked, []))
            self.assertTrue(hygiene.check_allowed_dir_entries(tracked, ["netlify/functions:proxy.mjs"]))
            self.assertFalse(hygiene.check_allowed_dir_entries(["netlify/functions/proxy.mjs"], ["netlify/functions:proxy.mjs"]))
            self.assertTrue(hygiene.check_allowed_dir_entries(tracked, ["netlify/functions:"]))
            self.assertTrue(
                hygiene.check_forbidden_patterns(
                    root, tracked, "src/*::AGPL::clean-room license violation"
                )
            )

    def test_immutable_paths(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            init_git_repo(root)
            (root / "docs" / "brand").mkdir(parents=True)
            (root / "docs" / "brand" / "logo.svg").write_text("<svg/>")
            base = commit_all(root, "base")

            (root / "docs" / "brand" / "logo.svg").write_text("<svg id='edited'/>")
            head = commit_all(root, "edit immutable")

            violations = hygiene.check_immutable_paths(root, ["docs/brand/"], base, head)
            self.assertEqual(len(violations), 1)

    def test_nested_env_files_blocked_and_innocent_env_paths_allowed(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            init_git_repo(root)
            # Innocent non-dot paths that must never false-positive.
            for rel in (
                "env/config.ts",
                "scripts/env",
                "docs/env.local",
                "src/env.production",
                "lib/env.development",
                ".env.example",
                "sub/.env.example",
            ):
                p = root / rel
                p.parent.mkdir(parents=True, exist_ok=True)
                p.write_text("OK=1\n")
            commit_all(root, "innocent env paths")

            tracked_clean = hygiene.git_tracked_files(root)
            self.assertEqual(
                hygiene.check_forbidden_files(tracked_clean, hygiene.DEFAULT_FORBIDDEN_FILES, [".env.example"]),
                [],
            )
            with redirect_stdout(io.StringIO()), redirect_stderr(io.StringIO()):
                self.assertEqual(hygiene.main(["--root", str(root)]), 0)

            # Nested dotenv secrets must all be caught.
            nested_bad = [
                "services/api/.env",
                "apps/web/.env.local",
                "apps/web/.env.production",
                "packages/cli/.env.development",
            ]
            for rel in nested_bad:
                p = root / rel
                p.parent.mkdir(parents=True, exist_ok=True)
                p.write_text("SECRET=1\n")
            commit_all(root, "add nested dotenv files")

            tracked_bad = hygiene.git_tracked_files(root)
            violations = hygiene.check_forbidden_files(
                tracked_bad, hygiene.DEFAULT_FORBIDDEN_FILES, [".env.example"]
            )
            self.assertEqual(
                sorted(violations),
                sorted(f"forbidden tracked file: {rel}" for rel in nested_bad),
            )
            # Leading ./ prefix normalization must still catch nested dotfiles.
            self.assertEqual(
                hygiene.check_forbidden_files(["./nested/.env"], hygiene.DEFAULT_FORBIDDEN_FILES, [".env.example"]),
                ["forbidden tracked file: ./nested/.env"],
            )
            # Allow rule .env.example matches nested .env.example, not non-dot env.example.
            self.assertTrue(hygiene.matches_any_prefix_or_glob("sub/.env.example", [".env.example"]))
            self.assertFalse(hygiene.matches_any_prefix_or_glob("docs/env.example", [".env.example"]))
            with redirect_stdout(io.StringIO()), redirect_stderr(io.StringIO()):
                self.assertEqual(hygiene.main(["--root", str(root)]), 1)

    def test_dotdir_media_allowlist_preserves_leading_dot(self):
        tracked = [
            ".agents/skills/demo/icon.png",
            "./.agents/skills/demo/preview.webp",
            "agents/skills/foo.png",
            ".agents/skills_extra/bar.png",
        ]
        violations = hygiene.check_media_files(
            tracked,
            block_videos=True,
            block_screenshots=True,
            allow_media_paths=[".agents/skills/"],
        )
        self.assertEqual(
            violations,
            [
                "committed screenshot/image outside allowlist: agents/skills/foo.png",
                "committed screenshot/image outside allowlist: .agents/skills_extra/bar.png",
            ],
        )

    def test_blocks_supabase_google_meta_and_raw_bearer_secrets_and_allows_placeholders(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            init_git_repo(root)
            (root / "src").mkdir()
            (root / "tests").mkdir()
            # Build synthetic secrets dynamically so this test file stays clean.
            supa_jwt = "eyJ" + "aB12cD34eF56gH78"
            supa_url = f"https://demo.supabase.co/storage/v1/object/sign/priv/clip.mp4?token={supa_jwt}"
            supa_upload = f"https://demo.supabase.co/storage/v1/object/upload/sign/priv/clip.mp4?token={supa_jwt}"
            goog_upload = "https://www.googleapis.com/upload/drive/v3/files?uploadType=resumable&upload_id=" + ("AEnB2Up" + "x9Y8z7W6v5U4t3")
            igaa_tok = "IGAA" + "k9M8n7B6v5C4x3Z2a1S0d9F8g7H6"
            eaag_tok = "EAAG" + "m4N3b2V1c0X9z8A7s6D5f4G3h2J1"
            eaa_tok = "EAA" + "p0O9i8U7y6T5r4E3w2Q1a2S3d4F5"
            raw_bearer = "Authorization: " + "Bearer " + "s3cr3tTok3nValu3_9876543210"

            (root / "src" / "leaks.txt").write_text(
                "\n".join([supa_url, supa_upload, goog_upload, igaa_tok, eaag_tok, eaa_tok, raw_bearer]) + "\n"
            )
            (root / "src" / "benign.md").write_text(
                "\n".join(
                    [
                        "https://demo.supabase.co/storage/v1/object/sign/priv/clip.mp4?token=<jwt>",
                        "https://www.googleapis.com/upload/drive/v3/files?upload_id=<session_id>",
                        "Authorization: Bearer <token>",
                        "Authorization: Bearer YOUR_ACCESS_TOKEN_HERE_12345",
                        "Authorization: Bearer PLACEHOLDER_TOKEN_VALUE_12345",
                        f"{raw_bearer}  # ci:allow-secret",
                    ]
                )
                + "\n"
            )
            (root / "tests" / "fixture.txt").write_text(raw_bearer + "\n")
            commit_all(root, "secret scan cases")

            tracked = hygiene.git_tracked_files(root)
            violations = hygiene.check_secrets(root, tracked, ["tests/"])
            self.assertEqual(len(violations), 7, msg=f"unexpected violations: {violations}")
            for v in violations:
                self.assertTrue(v.startswith("src/leaks.txt:"), msg=f"unexpected file flagged: {v}")
            self.assertTrue(any("Supabase signed URL" in v for v in violations))
            self.assertTrue(any("Google resumable upload session URI" in v for v in violations))
            self.assertTrue(any("Meta/Instagram access token" in v for v in violations))
            self.assertTrue(any("Raw Authorization Bearer token" in v for v in violations))
            self.assertEqual(hygiene.check_secrets(root, ["src/benign.md", "tests/fixture.txt"], ["tests/"]), [])


class AgentGuidanceTests(unittest.TestCase):
    def test_valid_and_invalid_guidance(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            init_git_repo(root)
            (root / "docs").mkdir()
            (root / "docs" / "guide.md").write_text("# Guide\n")
            (root / "docs" / "My Guide.md").write_text("# My Guide\n")
            (root / "AGENTS.md").write_text("# Agents\nSee [guide](docs/guide.md) and [my](docs/My%20Guide.md).\n")
            skill_dir = root / ".agents" / "skills" / "demo"
            skill_dir.mkdir(parents=True)
            (skill_dir / "SKILL.md").write_text("---\nname: demo\ndescription: Demo skill\n---\n# Demo\n")
            commit_all(root, "init")

            self.assertEqual(
                guidance.main(["--root", str(root), "--require-agents-md", "--require-skills", "demo"]),
                0,
            )

            # Break a link
            (root / "AGENTS.md").write_text("# Agents\nSee [missing](docs/nope.md).\n")
            self.assertEqual(guidance.main(["--root", str(root)]), 1)

    def test_blocks_escaping_symlinks_and_symlinked_agents_md(self):
        with tempfile.TemporaryDirectory() as outer:
            outer_path = pathlib.Path(outer)
            outside_secret = outer_path / "outside.txt"
            outside_secret.write_text("top-secret\n")
            root = outer_path / "repo"
            root.mkdir()
            init_git_repo(root)
            (root / "AGENTS.md").write_text("# Canonical\n")
            (root / "CLAUDE.md").symlink_to("AGENTS.md")
            (root / "escape.txt").symlink_to("../outside.txt")
            commit_all(root, "escaping symlink")

            tracked = guidance.git_tracked_files(root)
            sym_violations = guidance.check_broken_symlinks(root, tracked)
            self.assertEqual(len(sym_violations), 1)
            self.assertIn("escapes repository root", sym_violations[0])

            # Replace AGENTS.md with a symlink to another tracked file -> must be rejected.
            (root / "real.md").write_text("# Real\n")
            (root / "AGENTS.md").unlink()
            (root / "AGENTS.md").symlink_to("real.md")
            root_violations = guidance.check_root_guidance(
                root, require_agents_md=False, max_agents_bytes=0, require_claude_symlink=False
            )
            self.assertEqual(len(root_violations), 1)
            self.assertIn("not a symlink", root_violations[0])

    def test_validates_local_images_and_strips_inline_and_fenced_code(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            init_git_repo(root)
            (root / "docs").mkdir()
            (root / "docs" / "ok.png").write_bytes(b"\x89PNG\r\n\x1a\n")
            (root / "docs" / "guide.md").write_text("# Guide\n")
            (root / "AGENTS.md").write_text(
                "# Agents\n"
                "Inline code `[fake](docs/missing.md)` and ``multi `tick` ![fake](docs/missing.png)``.\n"
                "Valid image ![logo](docs/ok.png) and nested [![badge](docs/ok.png)](docs/guide.md).\n"
                "````markdown\n"
                "```\n"
                "![inside-4-tick-fence](docs/nope.png)\n"
                "~~~\n"
                "[still-inside](docs/nope.md)\n"
                "````\n"
            )
            commit_all(root, "valid images and code spans")
            tracked = guidance.git_tracked_files(root)
            self.assertEqual(guidance.check_markdown_links(root, tracked, check_all_md=True), [])

            # Broken local image outside code must fail.
            (root / "AGENTS.md").write_text("# Agents\n![broken](docs/does-not-exist.png)\n")
            violations = guidance.check_markdown_links(root, tracked, check_all_md=True)
            self.assertEqual(len(violations), 1)
            self.assertIn("docs/does-not-exist.png", violations[0])

    def test_yaml_block_scalar_and_nested_frontmatter(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            init_git_repo(root)
            (root / "AGENTS.md").write_text("# Agents\n")

            good_folded = root / ".agents" / "skills" / "folded"
            good_folded.mkdir(parents=True)
            (good_folded / "SKILL.md").write_text(
                "---\n"
                "name: folded\n"
                "description: >-\n"
                "  First folded line\n"
                "  second folded line.\n"
                "metadata:\n"
                "  version: 1.1.1\n"
                "---\n# Folded\n"
            )
            good_literal = root / ".agents" / "skills" / "literal"
            good_literal.mkdir(parents=True)
            (good_literal / "SKILL.md").write_text(
                "---\n"
                "name: literal\n"
                "description: |\n"
                "  Literal line 1\n"
                "  Literal line 2\n"
                "---\n# Literal\n"
            )
            commit_all(root, "valid block scalar skills")
            self.assertEqual(guidance.check_skills_dir(root, ".agents/skills", require_skills=["folded", "literal"]), [])

            # Empty block scalar description must fail!
            bad_empty = root / ".agents" / "skills" / "empty-desc"
            bad_empty.mkdir(parents=True)
            (bad_empty / "SKILL.md").write_text("---\nname: empty-desc\ndescription: >\n---\n# Bad\n")
            violations = guidance.check_skills_dir(root, ".agents/skills", require_skills=[])
            self.assertTrue(any("empty-desc/SKILL.md: frontmatter must include description" in v for v in violations))


class DesignReviewTrailerTests(unittest.TestCase):
    def test_enforces_trailer_and_doc_consistency(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            init_git_repo(root)
            (root / "docs").mkdir()
            (root / "docs" / "DESIGN-SYSTEM.md").write_text("# DS\n")
            (root / "index.html").write_text("<html/>\n")
            base = commit_all(root, "init\n\nDesign-System: updated; initial")

            (root / "index.html").write_text("<html>v2</html>\n")
            good = commit_all(root, "update markup\n\nDesign-System: unchanged; layout only")
            self.assertEqual(
                trailer.check_range(root, base, good, trailer_key="Design-System", doc_path="docs/DESIGN-SYSTEM.md"),
                [],
            )

            (root / "docs" / "DESIGN-SYSTEM.md").write_text("# DS v2\n")
            bad = commit_all(root, "edit ds\n\nDesign-System: unchanged; forgot to say updated")
            violations = trailer.check_range(root, good, bad, trailer_key="Design-System", doc_path="docs/DESIGN-SYSTEM.md")
            self.assertEqual(len(violations), 1)


class SupabaseIsolationTests(unittest.TestCase):
    def test_checks_prefixes_auth_and_buckets(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            (root / "supabase" / "functions" / "app-cms-save").mkdir(parents=True)
            (root / "supabase" / "functions" / "_shared").mkdir(parents=True)
            (root / "supabase" / "migrations").mkdir(parents=True)
            (root / "supabase" / "migrations" / "001_init.sql").write_text(
                "CREATE TABLE public.app_cms_items (id int);\n"
                "INSERT INTO storage.buckets (id, name) VALUES ('app-cms-private', 'app-cms-private');\n"
            )
            self.assertEqual(supabase_iso.check_functions(root, "app-cms-"), [])
            self.assertEqual(
                supabase_iso.check_migrations(root, object_prefix="app_cms_", allowed_buckets={"app-cms-private"}),
                [],
            )

            # Add violations
            (root / "supabase" / "functions" / "other-fn").mkdir()
            (root / "supabase" / "migrations" / "002_bad.sql").write_text(
                "ALTER TABLE auth.users ADD COLUMN x text;\n"
                "CREATE TABLE public.other_table (id int);\n"
            )
            self.assertEqual(len(supabase_iso.check_functions(root, "app-cms-")), 1)
            self.assertEqual(
                len(supabase_iso.check_migrations(root, object_prefix="app_cms_", allowed_buckets={"app-cms-private"})),
                2,
            )

    def test_strip_sql_comments_preserves_quoted_literals_and_identifiers(self):
        sql = (
            "CREATE/*c*/TABLE public.\"foo--bar\" ("
            "a text DEFAULT '/* not a comment */', "
            "b text DEFAULT 'keep--dashes', "
            "c text DEFAULT E'it\\'s /* still literal'"
            "); -- trailing comment\n"
            "CREATE /* outer /* inner */ still comment */ FUNCTION public.app_cms_fn() "
            "RETURNS void LANGUAGE sql AS $$ SELECT '-- keep /* keep */'; $$;"
        )
        stripped = supabase_iso.strip_sql_comments(sql)
        self.assertIn("CREATE TABLE", stripped)
        self.assertIn('"foo--bar"', stripped)
        self.assertIn("'/* not a comment */'", stripped)
        self.assertIn("'keep--dashes'", stripped)
        self.assertIn("E'it\\'s /* still literal'", stripped)
        self.assertIn("$$ SELECT '-- keep /* keep */'; $$", stripped)
        self.assertNotIn("trailing comment", stripped)
        self.assertNotIn("still comment", stripped)

    def test_blocks_all_sql_namespace_bypasses(self):
        bypass_cases = [
            ("01_quoted_public.sql", 'CREATE TABLE "public"."stolen_table" (id int);\n'),
            ("02_quoted_auth.sql", 'ALTER TABLE "auth"."users" ADD COLUMN x text;\n'),
            (
                "03_trigger_auth.sql",
                "CREATE TRIGGER on_auth_user AFTER INSERT ON auth.users "
                "FOR EACH ROW EXECUTE FUNCTION public.app_cms_handle();\n",
            ),
            (
                "04_unlogged_table.sql",
                "CREATE UNLOGGED TABLE public.stolen_cache (id int);\n",
            ),
            (
                "05_drop_storage.sql",
                "DROP TABLE IF EXISTS storage.objects;\n",
            ),
            (
                "06_dml_foreign_schema.sql",
                "INSERT INTO other_schema.records (v) VALUES ('x');\n"
                "UPDATE other_schema.records SET v = 'y';\n"
                "DELETE FROM other_schema.records;\n"
                "WITH d AS (DELETE FROM other_schema.hidden RETURNING *) SELECT * FROM d;\n",
            ),
            (
                "07_comment_smuggle.sql",
                "CREATE/*c*/TABLE public.stolen_a (id int);\n"
                'CREATE /* outer /* inner */ */ TABLE "public" /* c */ . /* c */ "stolen_b" (id int);\n'
                "CREATE TABLE public.app_cms_ok (note text DEFAULT '/*'); "
                "CREATE TABLE public.stolen_c (id int); -- */\n",
            ),
            (
                "08a_multirow_buckets.sql",
                "INSERT INTO storage.buckets (id, name) VALUES "
                "('app-cms-private', 'a--b'), ('stolen-bucket', 'stolen-bucket');\n",
            ),
            (
                "08b_reordered_buckets.sql",
                'INSERT INTO "storage"."buckets" ("name", "id", "public") '
                "VALUES ('app-cms-private', 'stolen-bucket', true);\n",
            ),
            (
                "08c_select_buckets.sql",
                "INSERT INTO storage.buckets (name, id) SELECT 'app-cms-private', 'stolen-bucket';\n",
            ),
            (
                "09_UPPERCASE.SQL",
                "CREATE TABLE public.upper_stolen (id int);\n",
            ),
        ]

        expected_counts = {
            "06_dml_foreign_schema.sql": 4,
            "07_comment_smuggle.sql": 3,
        }

        for filename, sql in bypass_cases:
            with self.subTest(case=filename), tempfile.TemporaryDirectory() as tmp:
                root = pathlib.Path(tmp)
                mig_dir = root / "supabase" / "migrations"
                mig_dir.mkdir(parents=True)
                (mig_dir / filename).write_text(sql)
                violations = supabase_iso.check_migrations(
                    root,
                    object_prefix="app_cms_",
                    allowed_buckets={"app-cms-private"},
                )
                self.assertEqual(
                    len(violations),
                    expected_counts.get(filename, 1),
                    msg=f"{filename} violations={violations}",
                )

        # seed.sql must also be scanned even when supabase/migrations/ does not exist.
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            (root / "supabase").mkdir(parents=True)
            (root / "supabase" / "seed.sql").write_text(
                "INSERT INTO public.other_table (id) VALUES (1);\n"
                "INSERT INTO storage.buckets (name, id) VALUES ('ok', 'evil-bucket');\n"
            )
            violations = supabase_iso.check_migrations(
                root,
                object_prefix="app_cms_",
                allowed_buckets={"app-cms-private"},
            )
            self.assertEqual(len(violations), 2, msg=f"seed.sql violations={violations}")
            with redirect_stdout(io.StringIO()), redirect_stderr(io.StringIO()):
                self.assertEqual(
                    supabase_iso.main(
                        [
                            "--root",
                            str(root),
                            "--object-prefix",
                            "app_cms_",
                            "--allowed-buckets",
                            "app-cms-private",
                        ]
                    ),
                    1,
                )

    def test_accepts_pg_dump_alter_table_only_and_valid_supabase_patterns(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            mig_dir = root / "supabase" / "migrations"
            mig_dir.mkdir(parents=True)
            (mig_dir / "001_pg_dump.sql").write_text(
                "CREATE TABLE public.app_cms_items (id uuid PRIMARY KEY, user_id uuid REFERENCES auth.users(id));\n"
                "CREATE UNLOGGED TABLE public.app_cms_cache (k text);\n"
                "ALTER TABLE ONLY public.app_cms_items ADD CONSTRAINT app_cms_items_user_fk "
                "FOREIGN KEY (user_id) REFERENCES auth.users(id);\n"
                "ALTER TABLE IF EXISTS ONLY public.app_cms_items ENABLE ROW LEVEL SECURITY;\n"
                "CREATE INDEX idx_app_cms_items_user ON public.app_cms_items (user_id);\n"
                'CREATE POLICY "own_rows" ON public.app_cms_items FOR SELECT USING (auth.uid() = user_id);\n'
                'CREATE POLICY "bucket_read" ON storage.objects FOR SELECT USING (bucket_id = \'app-cms-private\');\n'
                "CREATE TRIGGER set_updated_at BEFORE UPDATE ON public.app_cms_items "
                "FOR EACH ROW EXECUTE FUNCTION public.app_cms_touch();\n"
                "INSERT INTO storage.buckets (name, id) VALUES ('Display Name', 'app-cms-private') "
                "ON CONFLICT (id) DO UPDATE SET name = EXCLUDED.name;\n"
            )
            self.assertEqual(
                supabase_iso.check_migrations(
                    root,
                    object_prefix="app_cms_",
                    allowed_buckets={"app-cms-private"},
                ),
                [],
            )
            with redirect_stdout(io.StringIO()), redirect_stderr(io.StringIO()):
                self.assertEqual(
                    supabase_iso.main(
                        [
                            "--root",
                            str(root),
                            "--object-prefix",
                            "app_cms_",
                            "--allowed-buckets",
                            "app-cms-private",
                        ]
                    ),
                    0,
                )

            # ALTER TABLE ONLY on an unprefixed table must still fail (and report the table, not 'ONLY').
            (mig_dir / "002_bad_only.sql").write_text(
                "ALTER TABLE ONLY public.other_table ADD COLUMN x text;\n"
            )
            violations = supabase_iso.check_migrations(
                root,
                object_prefix="app_cms_",
                allowed_buckets={"app-cms-private"},
            )
            self.assertEqual(
                violations,
                ["supabase/migrations/002_bad_only.sql: public object 'public.other_table' must start with 'app_cms_'"],
            )

    def test_config_toml_function_parity(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            (root / "supabase" / "functions" / "app-cms-save").mkdir(parents=True)
            (root / "supabase" / "functions" / "app-cms-team").mkdir(parents=True)
            (root / "supabase" / "functions" / "_shared").mkdir(parents=True)
            (root / "supabase" / "functions" / "tests").mkdir(parents=True)

            # Without config.toml, parity check is a no-op.
            self.assertEqual(supabase_iso.check_config_toml_parity(root, "app-cms-"), [])

            # Complete config.toml passes.
            cfg = root / "supabase" / "config.toml"
            cfg.write_text(
                'project_id = "demo"\n\n'
                "[functions.app-cms-save]\n"
                "verify_jwt = false\n\n"
                "[functions.app-cms-team]\n"
                "verify_jwt = true\n"
            )
            self.assertEqual(supabase_iso.check_config_toml_parity(root, "app-cms-"), [])

            # Missing [functions.app-cms-team] block must fail.
            cfg.write_text("[functions.app-cms-save]\nverify_jwt = false\n")
            missing = supabase_iso.check_config_toml_parity(root, "app-cms-")
            self.assertEqual(len(missing), 1)
            self.assertIn("missing [functions.app-cms-team]", missing[0])

            # Missing verify_jwt or non-boolean verify_jwt must fail.
            cfg.write_text(
                "[functions.app-cms-save]\n"
                'entrypoint = "./functions/app-cms-save/index.ts"\n\n'
                "[functions.app-cms-team]\n"
                'verify_jwt = "false"\n'
            )
            bad_jwt = supabase_iso.check_config_toml_parity(root, "app-cms-")
            self.assertEqual(len(bad_jwt), 2)
            self.assertTrue(all("verify_jwt" in v for v in bad_jwt))

            # Prefix violation in config.toml must fail when function_prefix is supplied.
            cfg.write_text(
                "[functions.app-cms-save]\nverify_jwt = false\n"
                "[functions.app-cms-team]\nverify_jwt = false\n"
                "[functions.other-fn]\nverify_jwt = false\n"
            )
            bad_prefix = supabase_iso.check_config_toml_parity(root, "app-cms-")
            self.assertEqual(len(bad_prefix), 1)
            self.assertIn("other-fn", bad_prefix[0])

            # Main CLI surfaces config.toml parity failures with exit code 1.
            with redirect_stdout(io.StringIO()), redirect_stderr(io.StringIO()):
                self.assertEqual(
                    supabase_iso.main(["--root", str(root), "--function-prefix", "app-cms-"]),
                    1,
                )


class XcodeGenSyncTests(unittest.TestCase):
    def test_detects_missing_swift_file_in_pbxproj(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            init_git_repo(root)
            (root / "App").mkdir()
            (root / "App" / "Main.swift").write_text("struct Main {}\n")
            (root / "Demo.xcodeproj").mkdir()
            (root / "Demo.xcodeproj" / "project.pbxproj").write_text("/* Main.swift */ path = Main.swift;\n")
            commit_all(root, "init")

            self.assertEqual(
                xcodegen.check_sync(root, pbxproj_rel="Demo.xcodeproj/project.pbxproj", source_dirs=["App"], exclude_globs=[]),
                [],
            )

            (root / "App" / "Orphan.swift").write_text("struct Orphan {}\n")
            commit_all(root, "add orphan")
            violations = xcodegen.check_sync(
                root, pbxproj_rel="Demo.xcodeproj/project.pbxproj", source_dirs=["App"], exclude_globs=[]
            )
            self.assertEqual(len(violations), 1)

            (root / "project.yml").write_text("targets:\n  Demo:\n    sources:\n      - path: App\n")
            self.assertEqual(
                xcodegen.check_project_yml(root, project_yml_rel="project.yml", forbid_tracked_xcodeproj=False),
                [],
            )
            self.assertTrue(
                xcodegen.check_project_yml(root, project_yml_rel="project.yml", forbid_tracked_xcodeproj=True)
            )

    def test_standalone_forbid_tracked_xcodeproj_exits_nonzero(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            init_git_repo(root)
            (root / "Demo.xcodeproj").mkdir()
            (root / "Demo.xcodeproj" / "project.pbxproj").write_text("// tracked xcodeproj\n")
            commit_all(root, "track xcodeproj")

            # Standalone --forbid-tracked-xcodeproj without --project-yml or --pbxproj must exit 1.
            err_buf = io.StringIO()
            with redirect_stdout(io.StringIO()), redirect_stderr(err_buf):
                rc = xcodegen.main(["--root", str(root), "--forbid-tracked-xcodeproj"])
            self.assertEqual(rc, 1)
            self.assertIn("Demo.xcodeproj/project.pbxproj", err_buf.getvalue())

            # Once removed from Git, standalone --forbid-tracked-xcodeproj exits 0.
            subprocess.run(
                ["git", "-C", str(root), "rm", "-rf", "Demo.xcodeproj"],
                check=True,
                stdout=subprocess.DEVNULL,
            )
            commit_all(root, "remove tracked xcodeproj")
            with redirect_stdout(io.StringIO()), redirect_stderr(io.StringIO()):
                rc_clean = xcodegen.main(["--root", str(root), "--forbid-tracked-xcodeproj"])
            self.assertEqual(rc_clean, 0)


class WorkflowRegressionTests(unittest.TestCase):
    REPO_ROOT = pathlib.Path(__file__).resolve().parent.parent

    def test_guardrails_workflow_cleans_mktemp_and_runs_standalone_xcodeproj_flag(self):
        workflow = (self.REPO_ROOT / ".github" / "workflows" / "guardrails.yml").read_text(encoding="utf-8")
        self.assertIn(
            "inputs.xcodegen_project_yml != '' || inputs.xcodegen_pbxproj != '' || inputs.xcodegen_forbid_tracked_xcodeproj",
            workflow,
        )
        self.assertIn("trap 'if [ -n \"$CHANGED_FILE\" ]; then rm -f -- \"$CHANGED_FILE\"; fi' EXIT", workflow)

        # Empirically verify the EXIT trap removes the temp file even when the command fails.
        with tempfile.TemporaryDirectory() as tmp:
            marker = pathlib.Path(tmp) / "created_path.txt"
            proc = subprocess.run(
                [
                    "bash",
                    "--noprofile",
                    "--norc",
                    "-euo",
                    "pipefail",
                    "-c",
                    (
                        'CHANGED_FILE=""\n'
                        'trap \'if [ -n "$CHANGED_FILE" ]; then rm -f -- "$CHANGED_FILE"; fi\' EXIT\n'
                        'CHANGED_FILE="$(mktemp)"\n'
                        f'printf "%s" "$CHANGED_FILE" > "{marker}"\n'
                        'exit 1\n'
                    ),
                ],
                check=False,
            )
            self.assertEqual(proc.returncode, 1)
            created_path = pathlib.Path(marker.read_text(encoding="utf-8").strip())
            self.assertFalse(created_path.exists(), f"mktemp file leaked: {created_path}")

    def test_python_tests_workflow_handles_multiline_extra_test_dirs(self):
        workflow_lines = (self.REPO_ROOT / ".github" / "workflows" / "python-tests.yml").read_text(
            encoding="utf-8"
        ).splitlines()
        run_idx = next(i for i, line in enumerate(workflow_lines) if line.strip() == "run: |")
        script_lines = []
        for line in workflow_lines[run_idx + 1 :]:
            if line and not line.startswith(" " * 10):
                break
            script_lines.append(line[10:] if len(line) >= 10 else "")
        bash_script = "\n".join(script_lines) + "\n"

        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            log_file = root / "ran.log"
            for rel_dir, label in (
                ("tests", "main"),
                ("dir_a", "dir_a"),
                ("dir_b", "dir_b"),
                ("dir_c", "dir_c"),
            ):
                d = root / rel_dir
                d.mkdir(parents=True, exist_ok=True)
                (d / "test_ok.py").write_text(
                    "import pathlib, unittest\n"
                    f"class T(unittest.TestCase):\n"
                    f"    def test_run(self):\n"
                    f"        with open({str(log_file)!r}, 'a', encoding='utf-8') as f:\n"
                    f"            f.write({(label + chr(10))!r})\n"
                )

            env = os.environ.copy()
            env.update(
                {
                    "PYTHONDONTWRITEBYTECODE": "1",
                    "CI_WORKDIR": ".",
                    "CI_PYTHONPATH": ".",
                    "CI_DISCOVER_DIR": "tests",
                    "CI_PATTERN": "test_*.py",
                    "CI_EXTRA_DIRS": "dir_a, dir_b\n\n  dir_c \n",
                }
            )
            proc = subprocess.run(
                ["bash", "--noprofile", "--norc", "-c", bash_script],
                cwd=root,
                env=env,
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(proc.returncode, 0, msg=proc.stdout + proc.stderr)
            self.assertEqual(log_file.read_text(encoding="utf-8").splitlines(), ["main", "dir_a", "dir_b", "dir_c"])

            # Verify a failing test on a subsequent line fails the workflow instead of being dropped.
            (root / "dir_c" / "test_ok.py").write_text(
                "import unittest\n"
                "class T(unittest.TestCase):\n"
                "    def test_fail(self):\n"
                "        self.fail('boom on line 2')\n"
            )
            proc_fail = subprocess.run(
                ["bash", "--noprofile", "--norc", "-c", bash_script],
                cwd=root,
                env=env,
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertNotEqual(proc_fail.returncode, 0)
            self.assertIn("boom on line 2", proc_fail.stdout + proc_fail.stderr)

    def test_workflows_route_trusted_actors_to_self_hosted_and_forks_to_hosted(self):
        import json
        import re
        from types import SimpleNamespace

        def eval_gh_runs_on(expr: str, ctx: dict) -> list[str]:
            """Evaluate GitHub Actions fromJSON(...) expression in pure Python."""
            m = re.fullmatch(r"fromJSON\((.+)\)", expr.strip())
            self.assertIsNotNone(m, msg=f"runs-on must wrap fromJSON(...): {expr}")
            inner = m.group(1)
            py_expr = inner.replace("&&", " and ").replace("||", " or ")

            def to_ns(obj):
                if isinstance(obj, dict):
                    return SimpleNamespace(**{k: to_ns(v) for k, v in obj.items()})
                return obj

            result_json = eval(py_expr, {"__builtins__": {}}, {"github": to_ns(ctx)})
            return json.loads(result_json)

        workflows_dir = self.REPO_ROOT / ".github" / "workflows"
        expected_local = ["self-hosted", "Linux", "X64", "sable-node-linux"]
        expected_hosted = ["ubuntu-24.04"]

        for name in ("guardrails.yml", "python-tests.yml", "self-check.yml"):
            text = (workflows_dir / name).read_text(encoding="utf-8")
            matches = re.findall(r"runs-on:\s*\$\{\{\s*(.+?)\s*\}\}", text)
            self.assertTrue(matches, msg=f"{name} must use a dynamic runs-on expression")
            for expr in matches:
                for actor in ("skyerus", "github-actions[bot]", "odneme"):
                    same_repo_pr = {
                        "actor": actor,
                        "event_name": "pull_request",
                        "repository": "skyerus/demo",
                        "event": {"pull_request": {"head": {"repo": {"full_name": "skyerus/demo"}}}},
                    }
                    push_ev = {"actor": actor, "event_name": "push", "repository": "skyerus/demo", "event": {}}
                    for ctx in (same_repo_pr, push_ev):
                        self.assertEqual(eval_gh_runs_on(expr, ctx), expected_local, msg=f"{name} ctx={ctx}")

                fork_pr = {
                    "actor": "skyerus",
                    "event_name": "pull_request",
                    "repository": "skyerus/demo",
                    "event": {"pull_request": {"head": {"repo": {"full_name": "external/demo"}}}},
                }
                ext_actor = {
                    "actor": "external-contributor",
                    "event_name": "pull_request",
                    "repository": "skyerus/demo",
                    "event": {"pull_request": {"head": {"repo": {"full_name": "skyerus/demo"}}}},
                }
                for ctx in (fork_pr, ext_actor):
                    self.assertEqual(eval_gh_runs_on(expr, ctx), expected_hosted, msg=f"{name} ctx={ctx}")

    def test_guardrails_requires_pinned_40_char_ci_ref(self):
        workflow = (self.REPO_ROOT / ".github" / "workflows" / "guardrails.yml").read_text(encoding="utf-8")
        # ci_ref must be required and must not default to mutable 'main'.
        ci_ref_block = workflow.split("ci_ref:", 1)[1].split("check_secrets:", 1)[0]
        self.assertIn("required: true", ci_ref_block)
        self.assertNotIn("default:", ci_ref_block)

        # Extract and execute the Validate pinned ci_ref commit SHA step script.
        step_section = workflow.split("name: Validate pinned ci_ref commit SHA", 1)[1].split(
            "name: Checkout repository", 1
        )[0]
        run_lines = step_section.split("run: |", 1)[1].splitlines()
        bash_script = "\n".join(line[10:] if len(line) >= 10 else "" for line in run_lines) + "\n"

        valid_sha = "bd5114a59fff26f0646cf779a9b70738688f82f1"
        ok = subprocess.run(
            ["bash", "--noprofile", "--norc", "-euo", "pipefail", "-c", bash_script],
            env={**os.environ, "CI_REF": valid_sha},
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(ok.returncode, 0, msg=ok.stdout + ok.stderr)

        for bad_ref in ("main", "", "bd5114a", valid_sha.upper(), valid_sha + "0", valid_sha + "\n", "refs/heads/main"):
            with self.subTest(bad_ref=bad_ref):
                res = subprocess.run(
                    ["bash", "--noprofile", "--norc", "-euo", "pipefail", "-c", bash_script],
                    env={**os.environ, "CI_REF": bad_ref},
                    capture_output=True,
                    text=True,
                    check=False,
                )
                self.assertNotEqual(res.returncode, 0, msg=f"bad ci_ref {bad_ref!r} should have failed")


class PrPolicyTests(unittest.TestCase):
    def test_flagship_media_and_ui_screenshots(self):
        errs, warns = pr_policy.check_pr_policy(
            labels={"flagship"},
            body="Shipped cool thing",
            changed_files=["App/View.swift"],
            media_labels={"flagship", "launch"},
            ui_screenshot_paths=["App/"],
            ui_screenshot_mode="warn",
        )
        self.assertEqual(len(errs), 1)
        self.assertEqual(len(warns), 1)

        errs2, warns2 = pr_policy.check_pr_policy(
            labels={"flagship"},
            body="Shipped\nMedia: https://drive.google.com/drive/folders/abc\n![shot](https://github.com/user-attachments/assets/1)",
            changed_files=["App/View.swift"],
            media_labels={"flagship", "launch"},
            ui_screenshot_paths=["App/"],
            ui_screenshot_mode="warn",
        )
        self.assertEqual(errs2, [])
        self.assertEqual(warns2, [])


if __name__ == "__main__":
    unittest.main()
