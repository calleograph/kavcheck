"""Синтетический бюллетень. Тестовые пороги не являются критериями конкретной CVE."""
import pytest

from app.inventory.msrc_builds import evaluate, parse_cvrf, platform_key


CLIENT = "Windows 11 Version 24H2 for x64-based Systems"
SERVER = "Windows Server 2025"
CVE = "CVE-2099-1111"


def bulletin(names=(CLIENT,), *, tag="Windows Hyper-V", title="Example component", fixed="10.0.26100.100", affected=None):
    ids = list(map(str, range(len(names))))
    return {"ProductTree": {"FullProductName": [{"ProductID": i, "Value": n} for i, n in zip(ids, names)]},
            "Vulnerability": [{"CVE": CVE, "Title": {"Value": title},
                               "ProductStatuses": [{"Type": 3, "ProductID": ids if affected is None else affected}],
                               "Notes": [{"Type": 7, "Title": tag, "Value": tag}],
                               "Remediations": [{"Type": 2, "SubType": "Security Update", "Description": {"Value": "1234567"},
                                                 "ProductID": ids, "FixedBuild": fixed}]}]}


def facts(version="10.0.26100.99", caption="Windows 11 Enterprise", arch="AMD64"):
    return [{"kind": "os", "name": "Windows", "version": version, "status": caption, "state": "present"},
            {"kind": "os", "name": "Architecture", "status": arch, "state": "present"}]


def hyperv(state):
    return {"kind": "feature", "name": "Microsoft-Hyper-V", "state": state}


def test_parse_keeps_only_exact_windows_products_known_affected_and_vendor_fixes():
    data = bulletin([CLIENT, SERVER, "Windows 11 Version 24H2 for ARM64-based Systems",
                     "Example Server on Windows Server 2025", "Windows Server 2025 Datacenter: Azure Edition"],
                    affected=["0", "2", "3", "4"])
    v = data["Vulnerability"][0]
    fix = v["Remediations"][0]
    v["Remediations"].extend([dict(fix), dict(fix, FixedBuild="4.8.9999.1"),
                              dict(fix, SubType="Security Hotpatch Update", FixedBuild="10.0.26100.95"),
                              dict(fix, SubType="Unsupported", FixedBuild="10.0.26100.250"), dict(fix, Type=1)])
    data["Vulnerability"].append(dict(v, CVE="ADV00001"))
    rules = parse_cvrf(data)
    assert {(r["arch"], r["channel"]) for r in rules} == {
        (arch, ch) for arch in ["AMD64", "ARM64"] for ch in ["standard", "hotpatch"]}
    assert len(rules) == 4 and all(r["family"] == "11" and r["kb"] == "KB1234567" for r in rules)
    assert {r["component"] for r in rules} == {"Windows Hyper-V"}


def test_no_catalog_overwrite_from_unrecognizable_document():
    for malformed in [{}, {"Vulnerability": [], "ProductTree": {}}]:
        with pytest.raises(ValueError):
            parse_cvrf(malformed)


def test_possible_only_for_present_role_and_full_matching_platform_below_fix():
    rules = parse_cvrf(bulletin())
    assert platform_key(facts()) == ("11", 26100, "AMD64")
    for data in [facts("10.0.26100"), facts(arch="ARM64"), facts(caption="Windows Server 2025"),
                 facts("10.0.26100.100"), facts("10.0.26100.101"), facts("6.3.26100.42")]:
        assert evaluate([*data, hyperv("present")], rules) == []
    row, = evaluate([*facts(), hyperv("present")], rules)
    assert row["possible"] and row["state"] == "present" and "Windows Hyper-V" in row["status"]
    assert evaluate([*facts(), hyperv("absent")], rules) == []
    unknown, = evaluate(facts(), rules)
    assert unknown["state"] == "unknown" and not unknown["possible"]


def test_vendor_tag_is_required_for_role_match_even_if_title_names_kernel_or_hyperv():
    rules = parse_cvrf(bulletin(tag="", title="Windows Kernel and Windows Hyper-V"))
    row, = evaluate([*facts(), hyperv("present")], rules)
    assert not row["possible"] and row["state"] == "unknown"
    assert row["name"] == CVE and "Windows Kernel and Windows Hyper-V" in row["status"]


def test_full_server_core_and_hotpatch_only_possible_below_all_applicable_limits():
    data = bulletin([SERVER, SERVER + " (Server Core installation)"], tag="Windows Kernel")
    server = facts(caption="Microsoft Windows Server 2025 Standard")
    rules = parse_cvrf(data)
    assert evaluate(server, rules)[0]["possible"]
    full = [r for r in rules if r["core"] == "full"]
    assert not evaluate(server, full)[0]["possible"]
    assert evaluate([*server, {"kind": "os", "name": "InstallationType", "state": "present", "status": "Server Core"}], full) == []
    v = data["Vulnerability"][0]
    v["Remediations"].append(dict(v["Remediations"][0], SubType="Security Hotpatch Update", FixedBuild="10.0.26100.95"))
    rules = parse_cvrf(data)
    ambiguous, = evaluate(server, rules)
    assert not ambiguous["possible"] and "ветвь" in ambiguous["status"]
    older = facts("10.0.26100.94", caption="Microsoft Windows Server 2025 Standard")
    assert evaluate(older, rules)[0]["possible"]
