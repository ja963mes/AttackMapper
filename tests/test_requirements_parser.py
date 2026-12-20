from attackmapper.requirements_parser import Pinned, Skipped, parse_requirements


def test_parses_pinned_lines(tmp_path):
    sample = tmp_path / "requirements.txt"
    sample.write_text(
        "django==3.2.0\n"
        "Python_Dateutil==2.8.2\n"
        "requests == 2.31.0\n"
        "flask==2.0.1  # pinned for an old plugin\n"
        "      \n"
        "# dev tools\n",
        encoding="utf-8",
    )
    kept, skipped = parse_requirements(sample)
    assert kept == [
        Pinned("django", "3.2.0"),
        Pinned("python-dateutil", "2.8.2"),
        Pinned("requests", "2.31.0"),
        Pinned("flask", "2.0.1"),
    ]
    assert skipped == []


def test_unpinned_line_is_skipped(tmp_path):
    sample = tmp_path / "requirements.txt"
    sample.write_text("numpy>=1.20\n", encoding="utf-8")
    kept, skipped = parse_requirements(sample)
    assert kept == []
    assert skipped == [Skipped("numpy>=1.20", "not pinned to an exact version")]


# --- 7.2 friendlier input handling ---

import pytest

from attackmapper.requirements_parser import RequirementsError


def test_extras_are_dropped_from_the_name(tmp_path):
    sample = tmp_path / "requirements.txt"
    sample.write_text("requests[socks]==2.25.0\n", encoding="utf-8")
    assert parse_requirements(sample) == ([Pinned("requests", "2.25.0")], [])


def test_environment_markers_are_ignored(tmp_path):
    sample = tmp_path / "requirements.txt"
    sample.write_text(
        'pywin32==306 ; sys_platform == "win32"\n'
        'typing-extensions==4.0.0; python_version < "3.8"\n',
        encoding="utf-8",
    )
    kept, skipped = parse_requirements(sample)
    assert kept == [Pinned("pywin32", "306"), Pinned("typing-extensions", "4.0.0")]
    assert skipped == []


def test_two_specifiers_are_not_an_exact_pin(tmp_path):
    sample = tmp_path / "requirements.txt"
    sample.write_text("django==3.2.0,<4\nflask==2.*\n", encoding="utf-8")
    kept, skipped = parse_requirements(sample)
    assert kept == []
    assert [s.reason for s in skipped] == ["not pinned to an exact version"] * 2


def test_malformed_line_reports_its_line_number(tmp_path):
    sample = tmp_path / "requirements.txt"
    sample.write_text("django==3.2.0\nnot a valid line!!\n", encoding="utf-8")
    with pytest.raises(RequirementsError) as err:
        parse_requirements(sample)
    assert err.value.line_no == 2
    assert err.value.line == "not a valid line!!"


def test_reads_utf16_from_powershell(tmp_path):
    sample = tmp_path / "requirements.txt"
    sample.write_bytes("django==3.2.0\r\nflask==2.0.1\r\n".encode("utf-16"))
    kept, _ = parse_requirements(sample)
    assert kept == [Pinned("django", "3.2.0"), Pinned("flask", "2.0.1")]


def test_hash_inside_a_url_is_not_a_comment(tmp_path):
    sample = tmp_path / "requirements.txt"
    sample.write_text("pkg @ https://example.com/pkg.zip#sha256=abc\n", encoding="utf-8")
    kept, skipped = parse_requirements(sample)
    assert kept == []
    assert skipped[0].line == "pkg @ https://example.com/pkg.zip#sha256=abc"
