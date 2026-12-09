"""Which of the registry's tools `tools/list` shows.

Every registry entry stays a tool and stays callable, by its name or through
`call_action`; a toolset only chooses what a client is shown, so an agent's
context holds the tools of its job and not all of them.

    WIDAR_MCP_TOOLSETS=marking,verify       stdio (or --toolsets; --tools,
                                            WIDAR_MCP_TOOLS the same)
    https://widar.com/mcp?toolsets=verify   the hosted server, per client

A name is `core` (the default: an agent's start, systems, marking,
verification, certificates and domains), `all`, a job below, or a resource,
the first word of an entry's id (`domains`, `badge`). The public checks,
sign-up, the documentation tools and the discovery tools (`search_actions`,
`describe_action`, `call_read_action`, `call_action`) are always shown.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Iterable, Optional

# Shown whatever is chosen, also to a client with no key: the public checks
# and sign-up.
ALWAYS = frozenset(
    {
        "public_verifications.create",
        "public_verifications.check_url",
        "verify_pages.check",
        "public_verifications.result",
        "signups.create",
    }
)

# The default: what an agent needs to start, set up a system, mark, verify,
# and get its free certificate for a validated domain.
CORE = ALWAYS | frozenset(
    {
        "signups.verify",
        "workspace.get",
        "overview.get",
        "systems.create",
        "systems.list",
        "systems.get",
        "systems.update",
        "systems.submit_validation",
        "policies.list",
        "policies.create",
        "policies.publish",
        "markings.create",
        "mark_records.list",
        "marking_failures.list",
        "plugin_keys.create",
        "verifications.create",
        "verifications.get",
        "verifications.list",
        "verifications.result",
        "verify_pages.update",
        "verify_pages.publish",
        "legal_entity.update",
        "legal_entity.submit",
        "domains.create",
        "domains.get",
        "domains.validate",
        "certificates.create",
        "certificates.get",
        "certificates.list",
        "certificates.renew",
        "plans.list",
        "checkout_sessions.create",
        "events.list",
    }
)

# Jobs: each a set of resources (the first word of an entry's id).
JOBS: dict[str, frozenset[str]] = {
    "account": frozenset(
        {"setup", "setup_steps", "search", "mcp_server", "downloads", "conversations", "assistant_actions", "support_tickets", "sales_meetings", "upgrade_requests", 
            "signups",
            "workspace",
            "workspaces",
            "workspace_members",
            "member_sign_ins",
            "invites",
            "me",
            "me_sign_ins",
            "sessions",
            "audit_log",
            "keys",
            "key_check",
            "agent_prompts",
            "uploads",
            "api_logs",
            "overview",
        }
    ),
    "marking": frozenset(
        {"marking", "licensees", 
            "systems",
            "policies",
            "markings",
            "mark_records",
            "marking_failures",
            "marking_stats",
            "plugin_keys",
            "installs",
            "watermark_keys",
            "classifications",
            "disclosure_kits",
            "disclosure_labels",
        }
    ),
    "signing": frozenset({"timestamp_authority", "hosted_manifests", "install_manifests", "install_signatures", "signed_documents", "signatures", "manifests", "timestamps", "tsa_credentials", "tsa_certificates"}),
    "documents": frozenset({"marking_batches", "signing_log", "settings_documents", "uploads"}),
    "certificates": frozenset({"certificates", "domains", "enrolment_tokens", "certificate_log", "legal_entity", "legal_entity_messages", "settings_certificates", "attestations", "attestation_measurements", "renewal_agents"}),
    "verify": frozenset(
        {"public_verify_pages", "shared_results", "detection_settings", 
            "verifications",
            "verify_pages",
            "verify_page_feedback",
            "public_verifications",
            "interop_verifications",
            "detection_membership",
            "external_schemes",
            "recover",
            "accreditations",
        }
    ),
    "evidence": frozenset(
        {"evidence_shares", "compliance_packs", 
            "evidence_record",
            "evidence_packs",
            "test_runs",
            "compliance",
            "compliance_checks",
            "compliance_alerts",
            "compliance_tasks",
            "trust_page",
            "trust_pages",
            "access_requests",
        }
    ),
    "directory": frozenset({"member_listing", "members", "badge"}),
    "routes": frozenset({"routes", "route_reports"}),
    "billing": frozenset(
        {"addons", "held_items", "partner_brand", "partner_revenue_share", "partner_workspaces", 
            "billing",
            "plans",
            "plan",
            "credit",
            "receipts",
            "usage",
            "billing_activity",
            "card",
            "auto_reload",
            "low_balance_email",
            "billing_company",
            "checkout_sessions",
            "agent_payments",
        }
    ),
    "settings": frozenset(
        {
            "settings_general",
            "settings_security",
            "settings_notifications",
            "settings_data",
            "settings_marking",
            "settings_classify",
            "settings_certificates",
            "settings_verify_pages",
            "settings_disclose",
            "settings_documents",
            "settings_uses",
            "workspace_logo",
            "sso",
            "sso_sign_ins",
        }
    ),
    "notifications": frozenset({"alert_rules", "connections", "webhooks", "webhook_deliveries", "webhook_inbox", "event_types", "test_triggers", "events", "realtime"}),
}

SPECIAL = ("core", "all")


@dataclass(frozen=True)
class Selection:
    """What `tools/list` shows: every entry (`everything`), or the entries
    named by id, and those of the resources named; the public checks and
    sign-up always."""

    everything: bool = False
    ids: frozenset[str] = frozenset()
    resources: frozenset[str] = frozenset()

    def shows(self, entry_id: str) -> bool:
        return self.everything or entry_id in ALWAYS or entry_id in self.ids or entry_id.split(".", 1)[0] in self.resources


DEFAULT = Selection(ids=CORE)


def names(resources: Iterable[str]) -> list[str]:
    """Every name a selection takes, for its help and its refusal."""
    return [*SPECIAL, *sorted(JOBS), *sorted(set(resources) - set(JOBS))]


def parse(raw: Optional[str], resources: Iterable[str]) -> tuple[Selection, list[str]]:
    """The selection a comma-separated list names, and the names it does not
    know. Nothing named is the default; only unknown names is the default too."""
    known = set(resources)
    words = [w.strip().lower() for w in (raw or "").split(",") if w.strip()]
    if not words:
        return DEFAULT, []
    ids: set[str] = set()
    picked: set[str] = set()
    unknown: list[str] = []
    for w in words:
        if w == "all":
            return Selection(everything=True), [u for u in words if u not in known and u not in JOBS and u not in SPECIAL]
        if w == "core":
            ids |= CORE
        elif w in JOBS:
            picked |= JOBS[w]
        elif w in known:
            picked.add(w)
        else:
            unknown.append(w)
    if not ids and not picked:
        return DEFAULT, unknown
    return Selection(ids=frozenset(ids), resources=frozenset(picked)), unknown
