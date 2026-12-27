"""The errata: each cited defect, checked against the document."""

from __future__ import annotations

from curvecheck import standards


def test_counts_of_each_outcome() -> None:
    counts = standards.counts()
    assert counts[standards.CONFIRMED] == 5
    assert counts[standards.FORMATTING] == 2
    assert counts[standards.NOT_FOUND] == 1


def test_table_a2_is_one_bit_short() -> None:
    status, computed = standards.check_table_a2_p255()
    assert status == standards.CONFIRMED
    assert "253 bits" in computed
    assert "INVALID" in computed


def test_b2_4_keeps_c_equal_to_n() -> None:
    status, computed = standards.check_b2_4_strict_inequality()
    assert status == standards.CONFIRMED
    assert "unchanged" in computed
    assert "0" in computed


def test_e3_reports_no_root_for_zero() -> None:
    assert standards.tonelli_shanks_as_printed(0, 97) is None
    # and still finds roots for ordinary residues
    assert standards.tonelli_shanks_as_printed(4, 97) in (2, 95)


def test_c3_4_as_printed_rejects_a_sha256_generated_curve() -> None:
    status, computed = standards.check_c3_4_hardcoded_160()
    assert status == standards.CONFIRMED
    assert "rejects it: False" in computed
    assert "accepts it: True" in computed


def test_appendix_i_is_not_a_formula() -> None:
    status, computed = standards.check_appendix_i_formula()
    assert status == standards.NOT_FOUND
    assert "List of Symbols" in computed


def test_b283_and_b571_are_formatting_only() -> None:
    for check in (standards.check_b283_stray_0x, standards.check_b571_hex_word):
        status, computed = check()
        assert status == standards.FORMATTING
        assert computed


def test_b571_hex_equals_its_decimal() -> None:
    _, computed = standards.check_b571_hex_word()
    assert "equals the decimal order printed beside it: True" in computed


def test_every_erratum_names_its_sources() -> None:
    from curvecheck.sources import SOURCES

    for erratum in standards.verify_all():
        assert erratum.sources
        for key in erratum.sources:
            assert key in SOURCES, key


def test_report_text_lists_all_eight() -> None:
    text = standards.format_all()
    for erratum in standards.verify_all():
        assert erratum.location in text, erratum.id


def test_g2_is_marked_as_read_not_run() -> None:
    erratum = {item.id: item for item in standards.verify_all()}["g2-step7-order-vs-scalar"]
    assert erratum.how == "read from the document"
    assert "not kP" in erratum.computed
