#!/usr/bin/env python3


from __future__ import annotations

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from registry import state


def build_input(member: dict, slip: dict, policy: dict, spent: int,
                meter_rev: int, overrides: dict | None = None) -> dict:

    inp = {

        "root": policy["roster_root"],
        "domain": policy["domain_field"],
        "claimRef": str(state.field_from_text(slip["ref"])),
        "recipient": str(int(slip["recipient"], 16)),
        "cutoffSerial": str(int(policy["cutoff_serial"])),
        "minAgeYears": str(int(policy["min_age_years"])),
        "quotaStandard": str(int(policy["quota_standard"])),
        "quotaPriority": str(int(policy["quota_priority"])),
        "meterRev": str(int(meter_rev)),

        "memberSecret": str(int(member["secret"])),
        "memberId": str(int(member["member_id"])),
        "memberFamily": str(int(member["family"])),
        "birthSerial": str(int(member["birth_serial"])),
        "spent": str(int(spent)),
        "famSel": str(int(member["family"])),
        "pathElements": [str(x) for x in member["path_elements"]],
        "pathIndices": [int(x) for x in member["path_indices"]],
    }
    if overrides:
        inp.update(overrides)
    return inp


def for_member(member_id: int, ref: str | None = None,
               overrides: dict | None = None) -> dict:

    policy = state.load_policy()
    members = state.load_members()
    claims = state.load_claims()
    metering = state.load_metering()

    member = state.member_by_id(members, member_id)
    if member is None:
        raise KeyError(f"Member {member_id} not in member list")
    if ref is None:
        slips = [s for s in claims["slips"] if int(s["member_id"]) == int(member_id)]
        if not slips:
            raise KeyError(f"Member {member_id} did not claim receipt this period")
        slip = slips[0]
    else:
        slip = state.slip_by_ref(claims, ref)
        if slip is None:
            raise KeyError(f"Receipt {ref} not in issuance list for this period")
    return build_input(member, slip, policy,
                       state.spent_of(metering, member_id),
                       state.metering_revision(metering), overrides)
