"""Composite diagnosis tools — host posture and troubleshoot."""

from __future__ import annotations

from enforcement_mcp.parsers import (
    parse_avc_denials,
    parse_fanotify_denials,
    parse_getenforce,
    parse_getsebool,
    parse_semanage_login,
)
from enforcement_mcp.sanitize import (
    SanitizationError,
    quote_arg,
    sanitize_path,
    sanitize_process_name,
)
from enforcement_mcp.scoring import ScoringProfile, compute_score, get_profile
from enforcement_mcp.ssh import SSHBackend


async def host_posture(
    ssh: SSHBackend,
    scoring_profile: str | ScoringProfile | None = None,
) -> dict:
    """Comprehensive security posture summary."""
    mode = parse_getenforce((await ssh.execute("getenforce")).stdout)

    policy_type = "unknown"
    config_result = await ssh.execute("grep '^SELINUXTYPE=' /etc/selinux/config 2>/dev/null")
    if config_result.success and "=" in config_result.stdout:
        policy_type = config_result.stdout.strip().split("=")[1]

    avc_result = await ssh.execute("timeout 15 ausearch --input-logs -m AVC -ts today")
    avc_collection_ok = avc_result.exit_code <= 1
    avc_denials = parse_avc_denials(avc_result.stdout) if avc_collection_ok else []
    denial_count = len(avc_denials)

    type_counts: dict[str, int] = {}
    for d in avc_denials:
        st = d.get("source_type", "unknown")
        type_counts[st] = type_counts.get(st, 0) + 1
    top_types = sorted(type_counts, key=lambda k: type_counts[k], reverse=True)[:5]

    modules_result = await ssh.execute("semodule -l 2>/dev/null | grep -v '^[a-z].*\t$'")
    custom_modules: list[str] = []
    if modules_result.success:
        for line in modules_result.stdout.strip().split("\n"):
            if line.strip():
                custom_modules.append(line.strip().split()[0])

    bools_result = await ssh.execute("getsebool -a")
    all_bools = parse_getsebool(bools_result.stdout)
    non_default = [b["name"] + "=" + b["state"] for b in all_bools if b["state"] == "on"]

    selinux_info = {
        "mode": mode,
        "policy_type": policy_type,
        "denial_count_24h": denial_count,
        "top_denied_types": top_types,
        "custom_modules": custom_modules[:10],
        "booleans_non_default": non_default[:20],
    }

    fap_installed = (await ssh.execute("rpm -q fapolicyd 2>/dev/null")).exit_code == 0
    fapolicyd_info: dict
    if fap_installed:
        fap_active = (
            await ssh.execute("systemctl is-active fapolicyd 2>/dev/null")
        ).stdout.strip() == "active"
        fap_rules_result = await ssh.execute(
            "cat /etc/fapolicyd/rules.d/*.rules 2>/dev/null | grep -c -v '^#\\|^$'"
        )
        fap_rules = int(fap_rules_result.stdout.strip()) if fap_rules_result.success else 0
        fap_trust_result = await ssh.execute("fapolicyd-cli --list 2>/dev/null | wc -l")
        fap_trust = int(fap_trust_result.stdout.strip()) if fap_trust_result.success else 0
        fap_cmd = "timeout 15 ausearch --input-logs -m FANOTIFY -ts today"
        fap_denials_result = await ssh.execute(fap_cmd)
        if fap_denials_result.exit_code <= 1:
            fap_denial_list = parse_fanotify_denials(fap_denials_result.stdout)
        else:
            fap_denial_list = []

        fapolicyd_info = {
            "installed": True,
            "active": fap_active,
            "rules": fap_rules,
            "trust_db_entries": fap_trust,
            "denials_24h": len(fap_denial_list),
        }
    else:
        fapolicyd_info = {"installed": False, "active": False}

    login_result = await ssh.execute("semanage login -l 2>/dev/null")
    mls_mappings = parse_semanage_login(login_result.stdout)
    mls_info = {
        "policy": policy_type,
        "user_mappings": len(mls_mappings),
    }

    collection_errors = []

    if not avc_collection_ok:
        collection_errors.append({
            "command": "ausearch -m AVC",
            "exit_code": avc_result.exit_code,
            "detail": avc_result.stderr.strip()[:200] or f"exit code {avc_result.exit_code}",
        })

    profile = (
        scoring_profile
        if isinstance(scoring_profile, ScoringProfile)
        else get_profile(scoring_profile)
    )

    score, scored_findings, verdict = compute_score(
        profile,
        mode=mode,
        denial_count=denial_count,
        fap_installed=fap_installed,
        fap_active=fapolicyd_info.get("active", False),
        aide_configured=True,
        aide_changes=0,
        non_default_bools=len(non_default),
    )

    findings = []
    if not avc_collection_ok:
        findings.append("WARNING: AVC denial collection failed — score may be inaccurate")
    for f in scored_findings:
        findings.append(f"-{f['penalty']}: {f['description']}")

    result = {
        "selinux": selinux_info,
        "fapolicyd": fapolicyd_info,
        "mls": mls_info,
        "posture_score": score,
        "verdict": verdict,
        "scoring_profile": profile.name,
        "scoring_framework": profile.framework,
        "findings": findings,
        "scored_findings": scored_findings,
    }
    if collection_errors:
        result["collection_errors"] = collection_errors
    return result


async def troubleshoot(
    ssh: SSHBackend | None,
    symptom: str,
    process: str | None = None,
    path: str | None = None,
    raw_avc_text: str | None = None,
    raw_fanotify_text: str | None = None,
) -> dict:
    """Composite diagnostic — find root cause of a blocked operation.

    If raw_avc_text / raw_fanotify_text provided, analyze those instead
    of querying via SSH. Enables offline triage from log aggregator output.
    """
    chain = []
    denials_found: list[dict] = []
    not_the_cause = []
    collection_errors: list[dict] = []
    offline = raw_avc_text is not None or raw_fanotify_text is not None

    if offline:
        chain.append({"step": "mode", "finding": "offline analysis from raw text"})

        if raw_avc_text:
            avc_denials_parsed = parse_avc_denials(raw_avc_text)
            if process:
                avc_denials_parsed = [
                    d for d in avc_denials_parsed
                    if d.get("comm") == process or process in str(d.get("source_type", ""))
                ]
            if avc_denials_parsed:
                chain.append({
                    "step": "AVC denials (raw)",
                    "finding": f"{len(avc_denials_parsed)} denial(s) found",
                })
                denials_found.extend(avc_denials_parsed)
            else:
                chain.append({
                    "step": "AVC denials (raw)",
                    "finding": "none in provided text",
                })
                not_the_cause.append({
                    "subsystem": "selinux",
                    "reason": "No AVC denials in provided text",
                })

        if raw_fanotify_text:
            fap_denials_parsed = parse_fanotify_denials(raw_fanotify_text)
            if path:
                fap_denials_parsed = [
                    d for d in fap_denials_parsed if path in str(d.get("exe", ""))
                ]
            if fap_denials_parsed:
                chain.append({
                    "step": "fapolicyd denials (raw)",
                    "finding": f"{len(fap_denials_parsed)} denial(s) found",
                })
                denials_found.extend(fap_denials_parsed)
            else:
                chain.append({
                    "step": "fapolicyd denials (raw)",
                    "finding": "none in provided text",
                })
                not_the_cause.append({
                    "subsystem": "fapolicyd",
                    "reason": "No FANOTIFY denials in provided text",
                })
    else:
        if ssh is None:
            return {"error": "no_connection", "message": "SSH required for live analysis"}
        mode = parse_getenforce((await ssh.execute("getenforce")).stdout)
        chain.append({"step": "SELinux mode", "finding": mode})

        if mode != "disabled" and process:
            try:
                process = sanitize_process_name(process)
            except SanitizationError as e:
                return e.to_dict()
            avc_result = await ssh.execute(
                "timeout 15 ausearch --input-logs -m AVC -ts recent"
            )
            if avc_result.exit_code > 1:
                collection_errors.append({
                    "subsystem": "selinux",
                    "command": "ausearch -m AVC",
                    "exit_code": avc_result.exit_code,
                    "detail": (avc_result.stderr.strip()[:200]
                              or f"exit code {avc_result.exit_code}"),
                })
                chain.append({
                    "step": f"AVC denials for {process}",
                    "finding": f"COLLECTION FAILED (exit {avc_result.exit_code})",
                })
            else:
                avc_denials_list = parse_avc_denials(avc_result.stdout)
                if process:
                    avc_denials_list = [
                        d for d in avc_denials_list
                        if d.get("comm") == process or process in str(d.get("source_type", ""))
                    ]
                if avc_denials_list:
                    chain.append(
                        {
                            "step": f"AVC denials for {process}",
                            "finding": f"{len(avc_denials_list)} denial(s) found",
                        }
                    )
                    denials_found.extend(avc_denials_list)
                else:
                    chain.append({"step": f"AVC denials for {process}", "finding": "none"})
                    not_the_cause.append(
                        {
                            "subsystem": "selinux",
                            "reason": f"No AVC denials for {process}",
                        }
                    )
        elif mode == "disabled":
            not_the_cause.append({"subsystem": "selinux", "reason": "SELinux is disabled"})

        fap_installed = (await ssh.execute("rpm -q fapolicyd 2>/dev/null")).exit_code == 0
        if fap_installed:
            fap_cmd = "timeout 15 ausearch --input-logs -m FANOTIFY -ts recent"
            fap_result = await ssh.execute(fap_cmd)
            if fap_result.exit_code > 1:
                detail = (fap_result.stderr.strip()[:200]
                          or f"exit code {fap_result.exit_code}")
                collection_errors.append({
                    "subsystem": "fapolicyd",
                    "command": "ausearch -m FANOTIFY",
                    "exit_code": fap_result.exit_code,
                    "detail": detail,
                })
                chain.append({
                    "step": "fapolicyd denials",
                    "finding": f"COLLECTION FAILED (exit {fap_result.exit_code})",
                })
            else:
                fap_denials = parse_fanotify_denials(fap_result.stdout)
                if path:
                    fap_denials = [d for d in fap_denials if path in str(d.get("exe", ""))]
                if fap_denials:
                    chain.append(
                        {
                            "step": "fapolicyd denials",
                            "finding": f"{len(fap_denials)} denial(s) found",
                        }
                    )
                    denials_found.extend(fap_denials)
                else:
                    chain.append({"step": "fapolicyd denials", "finding": "none"})
                    not_the_cause.append(
                        {
                            "subsystem": "fapolicyd",
                            "reason": "No FANOTIFY denials",
                        }
                    )
        else:
            not_the_cause.append(
                {
                    "subsystem": "fapolicyd",
                    "reason": "fapolicyd not installed",
                }
            )

    if path and not offline and ssh is not None:
        try:
            path = sanitize_path(path)
        except SanitizationError as e:
            return e.to_dict()
        dac_result = await ssh.execute(f"ls -la {quote_arg(path)} 2>/dev/null")
        if dac_result.success:
            chain.append({"step": "DAC permissions", "finding": dac_result.stdout.strip()})
        else:
            chain.append(
                {
                    "step": "DAC permissions",
                    "finding": "path not found or not accessible",
                }
            )

    root_cause = "unknown"
    confidence = "low"
    had_collection_errors = bool(collection_errors)

    selinux_denials = [d for d in denials_found if "source_type" in d]
    fapolicyd_denials_found = [d for d in denials_found if "obj_trust" in d]

    if selinux_denials:
        root_cause = "selinux"
        confidence = "high"
    elif fapolicyd_denials_found:
        root_cause = "fapolicyd"
        confidence = "high"
    elif not denials_found:
        if had_collection_errors:
            root_cause = "collection_incomplete"
            confidence = "low"
        else:
            root_cause = "not_enforcement"
            confidence = "high"

    result: dict = {
        "symptom": symptom,
        "root_cause": root_cause,
        "confidence": confidence,
        "chain": chain,
        "denials_found": denials_found,
        "not_the_cause": not_the_cause,
    }

    if had_collection_errors:
        result["collection_errors"] = collection_errors

    if root_cause == "collection_incomplete":
        result["suggestions"] = [
            "Audit data collection failed — results are incomplete",
            "Check that ausearch/audit-libs is installed on the target",
            "Verify the SSH user has permission to read /var/log/audit/",
            "Retry after fixing collection issues before ruling out enforcement",
        ]
    elif root_cause == "not_enforcement":
        result["suggestions"] = [
            "Check application configuration",
            "Check application error logs",
            "Verify the target file/service exists and is accessible",
        ]

    return result
