import os
import pathlib
import subprocess
import sys
import tempfile
import unittest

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
