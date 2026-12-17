from tools.audit_post_fix_issues import audit, resolve_run_dir


def test_audit_reports_all_issues_with_valid_schema():
    rows = audit()
    assert [row["issue_id"] for row in rows] == list("ABCDEFGHIJKL")
    assert all(row["evidence"] and "safe_to_fix" in row for row in rows)


def test_audit_accepts_an_explicit_isolated_run(tmp_path):
    run_dir = tmp_path / "outputs" / "runs" / "run-a"
    run_dir.mkdir(parents=True)
    (run_dir / "manifest.json").write_text("{}", encoding="utf-8")

    assert resolve_run_dir(run_dir) == run_dir.resolve()
