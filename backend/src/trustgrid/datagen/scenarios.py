"""Scripted scenarios (spec section 16): twelve stories, one function each, and what the plan says
about them.

A script returns events at fixed offsets from the start and never uses the dataset seed, so its
attack events land at the same timestamps in every dataset. The stories are in scenarios_identity,
_endpoint, _supplier and _benign; what they share is in scenarios_kit.
"""

from dataclasses import dataclass

from trustgrid.datagen.scenarios_benign import sc12_benign_baseline
from trustgrid.datagen.scenarios_endpoint import (
    sc03_clickfix,
    sc04_seo_ransomware,
    sc09_fast_exfil,
    sc11_data_only_extortion,
)
from trustgrid.datagen.scenarios_identity import (
    sc02_helpdesk_takeover,
    sc08_ai_abuse,
    sc10_service_account,
)
from trustgrid.datagen.scenarios_kit import NextId, ScenarioResult, ScenarioScript
from trustgrid.datagen.scenarios_supplier import (
    sc01_oauth_abuse,
    sc05_poisoned_package,
    sc06_fake_worker,
    sc07_hypervisor,
)

__all__ = ["CATALOG", "REGISTRY", "NextId", "ScenarioCard", "ScenarioResult", "ScenarioScript"]

REGISTRY: dict[str, ScenarioScript] = {
    "SC-01": sc01_oauth_abuse,
    "SC-02": sc02_helpdesk_takeover,
    "SC-03": sc03_clickfix,
    "SC-04": sc04_seo_ransomware,
    "SC-05": sc05_poisoned_package,
    "SC-06": sc06_fake_worker,
    "SC-07": sc07_hypervisor,
    "SC-08": sc08_ai_abuse,
    "SC-09": sc09_fast_exfil,
    "SC-10": sc10_service_account,
    "SC-11": sc11_data_only_extortion,
    "SC-12": sc12_benign_baseline,
}


@dataclass(frozen=True)
class ScenarioCard:
    """The scenario's row in the plan. The rules it expects are in the script's result."""

    name: str
    narrative: str
    outcome: str
    benign: bool = False


CATALOG: dict[str, ScenarioCard] = {
    "SC-01": ScenarioCard(
        "OAuth integration token abuse",
        "A trusted sales-engagement integration is compromised; its tokens read data from "
        "downstream CRM tenants. The traffic resembles normal automation.",
        "One incident; the blast radius lists the affected tenants; a revocation plan is made.",
    ),
    "SC-02": ScenarioCard(
        "Help-desk social engineering to admin takeover",
        "A caller convinces the help desk to reset MFA, then signs in from a new device and "
        "creates an admin account.",
        "A critical incident that names the new administrator.",
    ),
    "SC-03": ScenarioCard(
        "ClickFix to infostealer to cloud credentials",
        "An employee pastes a command from a spoofed page; credentials and tokens are stolen and "
        "reused from a new location.",
        "One incident across web, endpoint, identity and cloud.",
    ),
    "SC-04": ScenarioCard(
        "SEO-poisoned admin tool to ransomware",
        "An administrator downloads a trojaned tool; the attacker moves through the servers, "
        "takes data out, deletes backups and deploys ransomware.",
        "A critical incident with signs of extortion and the time to exfiltration.",
    ),
    "SC-05": ScenarioCard(
        "Poisoned package at build time",
        "A malicious version of an npm package runs code when it is installed, in several build "
        "environments.",
        "The affected builds are listed with the path of the dependency.",
    ),
    "SC-06": ScenarioCard(
        "Fake IT worker",
        "A remote contractor with an invented identity is hired, installs remote tools and copies "
        "code repositories.",
        "The contractor is put forward for a person to review, with reasons.",
    ),
    "SC-07": ScenarioCard(
        "Hypervisor persistence",
        "An attacker takes over the virtualization platform and hides the traffic that controls "
        "it in encrypted web sessions, for months.",
        "An incident on an infrastructure asset, with no workstation involved.",
    ),
    "SC-08": ScenarioCard(
        "AI assistant abuse",
        "With stolen credentials, an intruder uses an internal assistant to find runbooks, "
        "secrets and network maps.",
        "A chain of alerts tied to one compromised identity.",
    ),
    "SC-09": ScenarioCard(
        "72-minute exfiltration",
        "First access, more privileges and data taken out within about an hour, across identity, "
        "cloud and servers.",
        "A critical incident that says the data left in less than 72 minutes.",
    ),
    "SC-10": ScenarioCard(
        "Stale service account escalation",
        "An old key of a service account with too many permissions is used to write IAM policy "
        "and escalate.",
        "A critical incident; the way up is on the privilege graph.",
    ),
    "SC-11": ScenarioCard(
        "Extortion without encryption",
        "Data is stolen and used for extortion; nothing is encrypted.",
        "An incident labelled data extortion, although nothing was encrypted.",
    ),
    "SC-12": ScenarioCard(
        "A normal week",
        "Backups and their rotation, admin changes in a change window, service accounts at work, "
        "travel, software updates and uploads.",
        "Nothing. Every alert here is a false alarm.",
        benign=True,
    ),
}
