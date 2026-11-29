"""Each hunt must find the attack in its recording and nothing in the others.

Running every hunt against every *other* case's data is a cheap false-positive
check: four real recordings full of normal Windows noise.
"""

import pytest

from hunt.hunts import HUNTS
from hunt.loader import CASE_FILES, load_case


@pytest.fixture(scope="module")
def data():
    return {case: load_case(case) for case in CASE_FILES}


def test_case01_lsass_dump(data):
    f = HUNTS["case01"](data["case01"])
    sources = [t.source for t in f.timeline]
    assert sources.count("Sysmon 10") == 2
    assert "Sysmon 1" in sources and "Sysmon 11" in sources
    assert f.iocs["dump_file"] == {r"C:\Users\wardog\AppData\Local\Temp\lsass-comsvcs.dmp"}
    assert f.hosts == {"WORKSTATION5"}


def test_case02_runkey_and_beacon(data):
    f = HUNTS["case02"](data["case02"])
    assert r"HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Run\Updater" in f.iocs["registry_key"]
    assert r"HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Debug" in f.iocs["registry_key"]
    assert f.iocs["c2"] == {"10.10.10.5:80"}
    assert any("median interval 5.1s" in n for n in f.notes)
    assert any("cachedGroupPolicySettings" in n for n in f.notes)


def test_case03_remote_task_links_both_hosts(data):
    f = HUNTS["case03"](data["case03"])
    assert f.hosts == {"WORKSTATION5", "WORKSTATION6"}
    assert f.iocs["source_ip"] == {"172.18.39.5"}
    assert f.iocs["task_name"] == {r"\Microsoft\Windows\SoftwareProtectionPlatform\EventCacheManager"}
    assert any("SYSTEM" in t.detail and "BootTrigger" in t.detail for t in f.timeline)


def test_case04_eventlog_disabled(data):
    f = HUNTS["case04"](data["case04"])
    assert f.iocs["c2"] == {"192.168.56.40:8443"}
    assert f.iocs["sha256"] == {"3B57E2BE22E224AD6E9C43D9D25930594AA4D2C0F411A3A0111FE7CFB29C601E"}
    assert any("Start 2 -> 4" in n for n in f.notes)


@pytest.mark.parametrize("hunt", list(HUNTS))
@pytest.mark.parametrize("other", list(CASE_FILES))
def test_no_false_positives_on_other_recordings(data, hunt, other):
    if hunt == other:
        pytest.skip("same case")
    assert not HUNTS[hunt](data[other]).detected, f"{hunt} fired on {other}"
