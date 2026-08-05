from __future__ import annotations

import json
import re
from datetime import datetime
from typing import Any, Literal, Self

from pydantic import BaseModel, ConfigDict, Field, model_validator


class ApiTokenCreate(BaseModel):
    model_config = ConfigDict(extra="forbid")

    name: str = Field(min_length=1, max_length=128)
    subject: str | None = Field(default=None, min_length=1, max_length=512)
    roles: list[str] = Field(default_factory=list, max_length=8)
    scopes: list[str] = Field(default_factory=list, max_length=64)
    expires_at: datetime | None = None
    justification: str = Field(min_length=1, max_length=2000)

    @model_validator(mode="after")
    def validate_token(self) -> Self:
        if len(set(self.roles)) != len(self.roles):
            raise ValueError("roles must not contain duplicates")
        if len(set(self.scopes)) != len(self.scopes):
            raise ValueError("scopes must not contain duplicates")
        if self.expires_at is not None and self.expires_at.tzinfo is None:
            raise ValueError("expires_at must include a timezone")
        return self


class ApiTokenRevoke(BaseModel):
    model_config = ConfigDict(extra="forbid")

    reason: str = Field(min_length=1, max_length=2000)


class DirectorySettingsWrite(BaseModel):
    model_config = ConfigDict(extra="forbid")

    enabled: bool
    url: str = Field(min_length=1, max_length=2048)
    domain: str = Field(min_length=1, max_length=512)
    base_dn: str = Field(min_length=1, max_length=4096)
    bind_dn: str = Field(min_length=1, max_length=4096)
    bind_password: str | None = Field(default=None, min_length=16, max_length=4096)
    validate_tls: bool = True
    ca_file: str | None = Field(default=None, max_length=4096)
    computer_search_base: str | None = Field(default=None, max_length=4096)
    user_search_base: str | None = Field(default=None, max_length=4096)
    group_search_base: str | None = Field(default=None, max_length=4096)
    sync_interval_minutes: int = Field(default=60, ge=5, le=10080)
    session_minutes: int = Field(default=60, ge=5, le=1440)
    group_role_mappings: list[str] = Field(default_factory=list, max_length=128)
    justification: str = Field(min_length=1, max_length=2000)


class DirectDeploymentRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    template_id: str = Field(min_length=1, max_length=128, pattern=r"^[a-z0-9][a-z0-9._-]*$")
    template_revision: int | None = Field(default=None, ge=1)
    computer_ids: list[int] = Field(min_length=1, max_length=1000)
    parameters: dict[str, Any] = Field(default_factory=dict)
    justification: str = Field(min_length=1, max_length=2000)
    preview_hash: str | None = Field(default=None, pattern=r"^[0-9a-f]{64}$")

    @model_validator(mode="after")
    def validate_deployment(self) -> Self:
        if len(set(self.computer_ids)) != len(self.computer_ids):
            raise ValueError("computer_ids must not contain duplicates")
        if len(json.dumps(self.parameters, separators=(",", ":"))) > 16_384:
            raise ValueError("parameters exceed 16384 encoded characters")
        if self.parameters:
            raise ValueError("the current built-in task templates do not accept parameters")
        return self


class DeploymentActionRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    justification: str = Field(min_length=1, max_length=2000)


class MetadataCreate(BaseModel):
    model_config = ConfigDict(extra="forbid")

    kind: str = Field(min_length=1, max_length=128)
    external_id: str | None = Field(default=None, max_length=512)
    revision: str | None = Field(default=None, max_length=128)
    payload: dict[str, Any] = Field(default_factory=dict)
    source: str = Field(default="api", min_length=1, max_length=128)


class ExperimentRecord(BaseModel):
    model_config = ConfigDict(extra="allow")

    schema_version: Literal["wsus-research-experiment-v1"]
    experiment_id: str = Field(min_length=1, max_length=128, pattern=r"^[A-Za-z0-9._-]+$")
    objective: str = Field(min_length=1, max_length=4000)
    status: Literal["planned", "running", "completed", "failed", "blocked", "cancelled"]
    client: dict[str, Any]
    environment: dict[str, Any]
    procedure: list[str] = Field(min_length=1, max_length=200)
    expected_result: str = Field(min_length=1, max_length=8000)
    actual_result: str = Field(min_length=1, max_length=8000)
    interpretation: str = Field(min_length=1, max_length=8000)
    confidence: Literal["low", "medium", "high"]
    cleanup: dict[str, Any]


class EvidenceCreate(BaseModel):
    model_config = ConfigDict(extra="forbid")

    experiment_id: str | None = Field(default=None, max_length=128)
    evidence_type: str = Field(min_length=1, max_length=128)
    reference: str = Field(min_length=1, max_length=2048)
    sha256: str | None = Field(default=None, pattern=r"^[0-9a-fA-F]{64}$")
    metadata: dict[str, Any] = Field(default_factory=dict)


class ApprovalWrite(BaseModel):
    model_config = ConfigDict(extra="forbid")

    update_id: str = Field(pattern=r"^[0-9a-fA-F]{8}(?:-[0-9a-fA-F]{4}){3}-[0-9a-fA-F]{12}$")
    target_group: str = Field(min_length=1, max_length=128)
    state: Literal["approved", "uninstall", "not-approved"]
    actor: str = Field(min_length=1, max_length=256)
    source: str = Field(default="admin-api", min_length=1, max_length=128)
    dry_run: bool = False
    justification: str | None = Field(default=None, max_length=2000)
    deadline_at: datetime | None = None
    expires_at: datetime | None = None
    maintenance_window: str | None = Field(default=None, max_length=256)
    reboot_policy: Literal["respect_client_policy", "allow_restart", "suppress_restart"] = (
        "respect_client_policy"
    )
    emergency: bool = False
    requires_second_approval: bool = False
    template_name: str | None = Field(default=None, max_length=128)

    @model_validator(mode="after")
    def validate_policy(self) -> Self:
        for name, value in (("deadline_at", self.deadline_at), ("expires_at", self.expires_at)):
            if value is not None and value.tzinfo is None:
                raise ValueError(f"{name} must include a timezone")
        if (
            self.deadline_at is not None
            and self.expires_at is not None
            and self.deadline_at >= self.expires_at
        ):
            raise ValueError("deadline_at must be earlier than expires_at")
        if self.emergency and self.requires_second_approval:
            raise ValueError("emergency and requires_second_approval are mutually exclusive")
        return self


class GlobalUpdateStateRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    update_ids: list[str] = Field(min_length=1, max_length=1000)
    justification: str = Field(min_length=1, max_length=2000)
    actor: str = Field(min_length=1, max_length=256)
    source: str = Field(default="management-api", min_length=1, max_length=128)
    dry_run: bool = False

    @model_validator(mode="after")
    def normalize_and_validate_ids(self) -> Self:
        self.update_ids = [item.strip().strip("{}").lower() for item in self.update_ids]
        if any(
            not re.fullmatch(r"[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}", item)
            for item in self.update_ids
        ):
            raise ValueError("every update_id must be a GUID")
        if len(set(self.update_ids)) != len(self.update_ids):
            raise ValueError("update_ids must not contain duplicates")
        return self


class ClientTagWrite(BaseModel):
    model_config = ConfigDict(extra="forbid")

    tag: str = Field(min_length=1, max_length=64, pattern=r"^[A-Za-z0-9._-]+$")
    actor: str = Field(min_length=1, max_length=256)
    action: Literal["add", "remove"] = "add"


class TestGroupWrite(BaseModel):
    model_config = ConfigDict(extra="forbid")

    name: str = Field(min_length=1, max_length=128, pattern=r"^[A-Za-z0-9._-]+$")
    description: str = Field(default="", max_length=2000)
    actor: str = Field(min_length=1, max_length=256)


class ClientGroupAssignment(BaseModel):
    model_config = ConfigDict(extra="forbid")

    group_name: str = Field(min_length=1, max_length=128, pattern=r"^[A-Za-z0-9._-]+$")
    actor: str = Field(min_length=1, max_length=256)


ReplayMatchField = Literal[
    "method",
    "path",
    "query_string",
    "headers",
    "body_sha256",
]


def default_replay_match_fields() -> list[ReplayMatchField]:
    return ["method", "path", "query_string", "headers", "body_sha256"]


class ReplayTransformation(BaseModel):
    model_config = ConfigDict(extra="forbid")

    kind: Literal["replace_text", "set_header"]
    source_evidence: str = Field(min_length=1, max_length=2048)
    exchange_index: int | None = Field(default=None, ge=0, le=199)
    search: str | None = Field(default=None, min_length=1, max_length=4096)
    replacement: str | None = Field(default=None, max_length=4096)
    header: str | None = Field(
        default=None,
        min_length=1,
        max_length=128,
        pattern=r"^[!#$%&'*+.^_`|~0-9A-Za-z-]+$",
    )
    value: str | None = Field(default=None, max_length=4096)

    @model_validator(mode="after")
    def validate_kind_fields(self) -> Self:
        if self.kind == "replace_text":
            if self.search is None or self.replacement is None:
                raise ValueError("replace_text requires search and replacement")
            if self.header is not None or self.value is not None:
                raise ValueError("replace_text does not accept header or value")
        elif self.header is None or self.value is None:
            raise ValueError("set_header requires header and value")
        elif self.search is not None or self.replacement is not None:
            raise ValueError("set_header does not accept search or replacement")
        return self


class ReplayScenarioCreate(BaseModel):
    model_config = ConfigDict(extra="forbid")

    name: str = Field(min_length=1, max_length=128, pattern=r"^[A-Za-z0-9._-]+$")
    source_session_id: int = Field(gt=0)
    mode: Literal["strict", "exploratory"] = "strict"
    match_fields: list[ReplayMatchField] = Field(
        default_factory=default_replay_match_fields,
        min_length=1,
        max_length=5,
    )
    transformations: list[ReplayTransformation] = Field(default_factory=list, max_length=50)
    response_authorized: bool = False
    actor: str = Field(min_length=1, max_length=256)
    evidence_references: list[str] = Field(default_factory=list, max_length=50)

    @model_validator(mode="after")
    def validate_scenario(self) -> Self:
        if len(set(self.match_fields)) != len(self.match_fields):
            raise ValueError("match_fields must not contain duplicates")
        if self.mode == "exploratory" and self.response_authorized:
            raise ValueError("exploratory scenarios cannot authorize responses")
        return self


class ReplayRunRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    requests: list[dict[str, Any]] = Field(min_length=1, max_length=100)
    authorize_response: bool = False
    run_label: str | None = Field(default=None, max_length=128, pattern=r"^[A-Za-z0-9._-]+$")


class ReplayRunCancel(BaseModel):
    model_config = ConfigDict(extra="forbid")

    actor: str = Field(min_length=1, max_length=256)


DynamicGroupField = Literal[
    "os_name",
    "os_build",
    "architecture",
    "device_type",
    "reported_hostname",
    "fqdn",
    "domain",
    "ad_ou",
    "tag",
    "scan_status",
    "reboot_required",
    "last_contact_days",
    "compliance_state",
    "source",
    "evidence_state",
]

DynamicGroupOperator = Literal[
    "equals",
    "not_equals",
    "contains",
    "starts_with",
    "ends_with",
    "in",
    "not_in",
    "greater_than",
    "less_than",
    "is_true",
    "is_false",
]


class DynamicGroupCondition(BaseModel):
    model_config = ConfigDict(extra="forbid")

    field: DynamicGroupField
    operator: DynamicGroupOperator
    value: str | int | bool | list[str] | None = None

    @model_validator(mode="after")
    def validate_condition(self) -> Self:
        if self.operator in {"is_true", "is_false"}:
            if self.value is not None:
                raise ValueError(f"{self.operator} must not include a value")
            return self
        if self.value is None:
            raise ValueError(f"{self.operator} requires a value")
        if self.operator in {"greater_than", "less_than"} and not isinstance(self.value, int):
            raise ValueError(f"{self.operator} requires an integer value")
        if self.operator in {"in", "not_in"} and not isinstance(self.value, list):
            raise ValueError(f"{self.operator} requires a list value")
        if isinstance(self.value, list):
            if not self.value or len(self.value) > 100:
                raise ValueError("condition lists must contain between 1 and 100 values")
            if len(set(self.value)) != len(self.value):
                raise ValueError("condition lists must not contain duplicates")
        return self


class DynamicGroupRule(BaseModel):
    model_config = ConfigDict(extra="forbid")

    match: Literal["all", "any"] = "all"
    conditions: list[DynamicGroupCondition] = Field(min_length=1, max_length=25)


class ManagementGroupCreate(BaseModel):
    model_config = ConfigDict(extra="forbid")

    name: str = Field(min_length=1, max_length=128, pattern=r"^[A-Za-z0-9._ -]+$")
    type: Literal["wsus", "dynamic", "deployment_ring"] = "wsus"
    description: str = Field(default="", max_length=2000)
    actor: str = Field(min_length=1, max_length=256)
    parent_id: int | None = Field(default=None, gt=0)
    rule: DynamicGroupRule | None = None

    @model_validator(mode="after")
    def validate_rule(self) -> Self:
        if self.type == "dynamic" and self.rule is None:
            raise ValueError("dynamic groups require a rule")
        if self.type != "dynamic" and self.rule is not None:
            raise ValueError("only dynamic groups may include a rule")
        return self


class ManagementGroupMembers(BaseModel):
    model_config = ConfigDict(extra="forbid")

    host_ids: list[int] = Field(min_length=1, max_length=1000)
    actor: str = Field(min_length=1, max_length=256)

    @model_validator(mode="after")
    def validate_host_ids(self) -> Self:
        if any(item <= 0 for item in self.host_ids):
            raise ValueError("host_ids must be positive integers")
        if len(set(self.host_ids)) != len(self.host_ids):
            raise ValueError("host_ids must not contain duplicates")
        return self


class ManagementApprovalRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    update_ids: list[str] = Field(min_length=1, max_length=1000)
    group_ids: list[int] = Field(min_length=1, max_length=1000)
    state: Literal["approved", "uninstall", "not-approved", "same-as-parent"]
    actor: str = Field(min_length=1, max_length=256)
    source: str = Field(default="management-api", min_length=1, max_length=128)
    justification: str | None = Field(default=None, max_length=2000)
    deadline_at: datetime | None = None
    expires_at: datetime | None = None
    maintenance_window: str | None = Field(default=None, max_length=256)
    reboot_policy: Literal["respect_client_policy", "allow_restart", "suppress_restart"] = (
        "respect_client_policy"
    )
    emergency: bool = False
    requires_second_approval: bool = False
    template_name: str | None = Field(default=None, max_length=128)
    apply_to_children: bool = False

    @model_validator(mode="after")
    def normalize_and_validate_ids(self) -> Self:
        self.update_ids = [item.strip().strip("{}").lower() for item in self.update_ids]
        if any(
            not re.fullmatch(r"[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}", item)
            for item in self.update_ids
        ):
            raise ValueError("every update_id must be a GUID")
        if any(item <= 0 for item in self.group_ids):
            raise ValueError("group_ids must be positive integers")
        if len(set(self.update_ids)) != len(self.update_ids):
            raise ValueError("update_ids must not contain duplicates")
        if len(set(self.group_ids)) != len(self.group_ids):
            raise ValueError("group_ids must not contain duplicates")
        for name, value in (("deadline_at", self.deadline_at), ("expires_at", self.expires_at)):
            if value is not None and value.tzinfo is None:
                raise ValueError(f"{name} must include a timezone")
        if (
            self.deadline_at is not None
            and self.expires_at is not None
            and self.deadline_at >= self.expires_at
        ):
            raise ValueError("deadline_at must be earlier than expires_at")
        if self.emergency and self.requires_second_approval:
            raise ValueError("emergency and requires_second_approval are mutually exclusive")
        return self


class ApprovalPromotionRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    source_group_id: int = Field(gt=0)
    target_group_ids: list[int] = Field(min_length=1, max_length=1000)
    update_ids: list[str] = Field(min_length=1, max_length=1000)
    justification: str = Field(min_length=1, max_length=2000)
    override_conflicts: bool = False
    actor: str | None = Field(default=None, max_length=256)

    @model_validator(mode="after")
    def normalize_and_validate_promotion(self) -> Self:
        self.update_ids = [item.strip().strip("{}").lower() for item in self.update_ids]
        if any(
            not re.fullmatch(r"[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}", item)
            for item in self.update_ids
        ):
            raise ValueError("every update_id must be a GUID")
        if any(item <= 0 for item in self.target_group_ids):
            raise ValueError("target_group_ids must be positive integers")
        if self.source_group_id in self.target_group_ids:
            raise ValueError("source_group_id cannot also be a target group")
        if len(set(self.update_ids)) != len(self.update_ids):
            raise ValueError("update_ids must not contain duplicates")
        if len(set(self.target_group_ids)) != len(self.target_group_ids):
            raise ValueError("target_group_ids must not contain duplicates")
        return self


class ApprovalUndoRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    approval_id: int = Field(gt=0)
    justification: str = Field(min_length=1, max_length=2000)
    expected_history_id: int | None = Field(default=None, gt=0)
    actor: str | None = Field(default=None, max_length=256)


class SynchronizationCancelRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    reason: str = Field(min_length=1, max_length=2000)


class ApprovalSecondApproval(BaseModel):
    model_config = ConfigDict(extra="forbid")

    justification: str = Field(min_length=1, max_length=2000)


class ApprovalTemplateCreate(BaseModel):
    model_config = ConfigDict(extra="forbid")

    name: str = Field(min_length=1, max_length=128)
    description: str = Field(default="", max_length=2000)
    deadline_offset_days: int | None = Field(default=None, ge=0, le=3650)
    expiry_offset_days: int | None = Field(default=None, ge=1, le=3650)
    maintenance_window: str | None = Field(default=None, max_length=256)
    reboot_policy: Literal["respect_client_policy", "allow_restart", "suppress_restart"] = (
        "respect_client_policy"
    )
    emergency: bool = False
    requires_second_approval: bool = False

    @model_validator(mode="after")
    def validate_template_policy(self) -> Self:
        if (
            self.deadline_offset_days is not None
            and self.expiry_offset_days is not None
            and self.deadline_offset_days >= self.expiry_offset_days
        ):
            raise ValueError("deadline_offset_days must be less than expiry_offset_days")
        if self.emergency and self.requires_second_approval:
            raise ValueError("emergency and requires_second_approval are mutually exclusive")
        return self


class AutomaticApprovalRuleWrite(BaseModel):
    model_config = ConfigDict(extra="forbid")

    name: str = Field(min_length=1, max_length=128)
    enabled: bool = True
    classifications: list[str] = Field(default_factory=list, max_length=128)
    products: list[str] = Field(default_factory=list, max_length=512)
    group_ids: list[int] = Field(min_length=1, max_length=128)
    deadline_days: int | None = Field(default=None, ge=0, le=3650)
    actor: str = Field(min_length=1, max_length=256)
    justification: str = Field(min_length=1, max_length=2000)

    @model_validator(mode="after")
    def validate_rule(self) -> Self:
        if not self.classifications and not self.products:
            raise ValueError("select at least one classification or product")
        if len(set(self.group_ids)) != len(self.group_ids):
            raise ValueError("group_ids must not contain duplicates")
        return self


class ApprovalTemplateUpdate(BaseModel):
    model_config = ConfigDict(extra="forbid")

    name: str | None = Field(default=None, min_length=1, max_length=128)
    description: str | None = Field(default=None, max_length=2000)
    deadline_offset_days: int | None = Field(default=None, ge=0, le=3650)
    expiry_offset_days: int | None = Field(default=None, ge=1, le=3650)
    maintenance_window: str | None = Field(default=None, max_length=256)
    reboot_policy: Literal["respect_client_policy", "allow_restart", "suppress_restart"] | None = (
        None
    )
    emergency: bool | None = None
    requires_second_approval: bool | None = None

    @model_validator(mode="after")
    def validate_template_update(self) -> Self:
        if not self.model_fields_set:
            raise ValueError("at least one approval template field must be supplied")
        return self


class ContentStoreOptions(BaseModel):
    model_config = ConfigDict(extra="forbid")

    mode: Literal["local", "microsoft_update", "on_demand_cache"] = "local"
    defer_downloads: bool = False
    verify_digests: Literal[True] = True
    cache_retention_days: int = Field(default=30, ge=1, le=365)
    cache_max_bytes: int = Field(default=100 * 1024**3, ge=1024**3, le=10 * 1024**4)
    cache_max_file_bytes: int = Field(default=20 * 1024**3, ge=1024**2, le=1024**4)


class SyncOptionsSelection(BaseModel):
    model_config = ConfigDict(extra="forbid")

    products: list[str] = Field(default_factory=list, max_length=2000)
    classifications: list[str] = Field(default_factory=list, max_length=100)
    languages: list[str] = Field(default_factory=lambda: ["all"], min_length=1, max_length=511)
    download_mode: Literal["download_selected", "metadata_only"] = "download_selected"
    default_update_selection: Literal["all", "none"] = "all"
    content_store: ContentStoreOptions = Field(default_factory=ContentStoreOptions)

    @model_validator(mode="after")
    def normalize_selection(self) -> Self:
        guid = re.compile(r"[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}")
        self.products = [item.strip().strip("{}").lower() for item in self.products]
        self.classifications = [item.strip().strip("{}").lower() for item in self.classifications]
        self.languages = [item.strip().lower() for item in self.languages]
        if any(not guid.fullmatch(item) for item in self.products + self.classifications):
            raise ValueError("products and classifications must contain GUIDs")
        if len(set(self.products)) != len(self.products):
            raise ValueError("products must not contain duplicates")
        if len(set(self.classifications)) != len(self.classifications):
            raise ValueError("classifications must not contain duplicates")
        if len(set(self.languages)) != len(self.languages):
            raise ValueError("languages must not contain duplicates")
        if "all" in self.languages and self.languages != ["all"]:
            raise ValueError("all cannot be combined with individual languages")
        if any(
            item != "all" and not re.fullmatch(r"[a-z]{2,3}(?:-[a-z0-9]{2,8})?|[0-9]{1,6}", item)
            for item in self.languages
        ):
            raise ValueError("languages must be 'all', a language tag, or an LCID")
        return self


class SyncOptionsWrite(SyncOptionsSelection):
    actor: str = Field(min_length=1, max_length=256)
    source: str = Field(default="management-api", min_length=1, max_length=128)


class DownloadSelectionRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    mode: Literal["all_matching", "explicit"] = "all_matching"
    filters: dict[str, str] = Field(default_factory=dict, max_length=20)
    include_update_ids: list[str] = Field(default_factory=list, max_length=10_000)
    exclude_update_ids: list[str] = Field(default_factory=list, max_length=10_000)
    actor: str = Field(default="preview", min_length=1, max_length=256)
    source: str = Field(default="management-api", min_length=1, max_length=128)

    @model_validator(mode="after")
    def normalize_request(self) -> Self:
        allowed_filters = {
            "product",
            "classification",
            "severity",
            "update_type",
            "is_declined",
            "is_superseded",
            "download_status",
            "content_ready",
        }
        unknown = sorted(set(self.filters) - allowed_filters)
        if unknown:
            raise ValueError("unsupported filters: " + ", ".join(unknown))
        guid = re.compile(r"[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}")
        self.include_update_ids = [
            item.strip().strip("{}").lower() for item in self.include_update_ids
        ]
        self.exclude_update_ids = [
            item.strip().strip("{}").lower() for item in self.exclude_update_ids
        ]
        if any(
            not guid.fullmatch(item) for item in self.include_update_ids + self.exclude_update_ids
        ):
            raise ValueError("include_update_ids and exclude_update_ids must contain GUIDs")
        if len(set(self.include_update_ids)) != len(self.include_update_ids):
            raise ValueError("include_update_ids must not contain duplicates")
        if len(set(self.exclude_update_ids)) != len(self.exclude_update_ids):
            raise ValueError("exclude_update_ids must not contain duplicates")
        overlap = sorted(set(self.include_update_ids) & set(self.exclude_update_ids))
        if overlap:
            raise ValueError("an update cannot be both included and excluded")
        if self.mode == "explicit" and not (self.include_update_ids or self.exclude_update_ids):
            raise ValueError("explicit mode requires an include or exclude update ID")
        return self


class ContentDownloadJobRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    update_ids: list[str] = Field(default_factory=list, max_length=10_000)
    actor: str = Field(default="management-api", min_length=1, max_length=256)
    source: str = Field(default="management-api", min_length=1, max_length=128)
    allow_network_fetch: bool = False
    max_download_bytes: int = Field(default=100 * 1024 * 1024, ge=1, le=50 * 1024 * 1024 * 1024)

    @model_validator(mode="after")
    def normalize_update_ids(self) -> Self:
        guid = re.compile(r"[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}")
        self.update_ids = [item.strip().strip("{}").lower() for item in self.update_ids]
        if any(not guid.fullmatch(item) for item in self.update_ids):
            raise ValueError("update_ids must contain GUIDs")
        if len(set(self.update_ids)) != len(self.update_ids):
            raise ValueError("update_ids must not contain duplicates")
        return self


SavedViewResource = Literal["hosts", "groups", "updates", "approvals", "compliance", "jobs"]


class SavedViewCreate(BaseModel):
    model_config = ConfigDict(extra="forbid")

    name: str = Field(min_length=1, max_length=128)
    resource: SavedViewResource
    table_state: dict[str, Any]
    actor: str = Field(min_length=1, max_length=256)
    is_default: bool = False

    @model_validator(mode="after")
    def validate_table_state_size(self) -> Self:
        if len(json.dumps(self.table_state, separators=(",", ":"))) > 65_536:
            raise ValueError("table_state exceeds 65536 encoded characters")
        return self


class SavedViewUpdate(BaseModel):
    model_config = ConfigDict(extra="forbid")

    name: str | None = Field(default=None, min_length=1, max_length=128)
    resource: SavedViewResource | None = None
    table_state: dict[str, Any] | None = None
    actor: str = Field(min_length=1, max_length=256)
    is_default: bool | None = None

    @model_validator(mode="after")
    def validate_update(self) -> Self:
        if all(
            value is None for value in (self.name, self.resource, self.table_state, self.is_default)
        ):
            raise ValueError("at least one saved-view field must be supplied")
        if (
            self.table_state is not None
            and len(json.dumps(self.table_state, separators=(",", ":"))) > 65_536
        ):
            raise ValueError("table_state exceeds 65536 encoded characters")
        return self


class HostUpdateStateWrite(BaseModel):
    model_config = ConfigDict(extra="forbid")

    update_id: str = Field(pattern=r"^[0-9a-fA-F]{8}(?:-[0-9a-fA-F]{4}){3}-[0-9a-fA-F]{12}$")
    state: Literal[
        "installed",
        "needed",
        "failed",
        "not_applicable",
        "unknown",
        "pending_download",
        "pending_install",
        "pending_reboot",
        "superseded",
        "declined",
        "not_approved",
    ]
    source: str = Field(min_length=1, max_length=256)
    evidence_state: str = Field(min_length=1, max_length=128)
    evidence_reference: str | None = Field(default=None, max_length=2048)
    observed_at: str | None = Field(default=None, max_length=64)
    actor: str = Field(min_length=1, max_length=256)


class ComplianceSnapshotCreate(BaseModel):
    model_config = ConfigDict(extra="forbid")

    scope_type: Literal["global", "group", "host", "update", "classification"] = "global"
    scope_id: str | None = Field(default=None, max_length=512)
    actor: str | None = Field(default=None, min_length=1, max_length=256)
    source: str = Field(default="admin-api", min_length=1, max_length=256)

    @model_validator(mode="after")
    def validate_scope(self) -> Self:
        if self.scope_type == "global" and self.scope_id:
            raise ValueError("global compliance scope must not have scope_id")
        if self.scope_type != "global" and not self.scope_id:
            raise ValueError("non-global compliance scope requires scope_id")
        if self.scope_type in {"group", "host"} and self.scope_id:
            if not self.scope_id.isdigit() or int(self.scope_id) < 1:
                raise ValueError("group and host compliance scope_id must be a positive integer")
        return self


class ReportExportCreate(ComplianceSnapshotCreate):
    report_type: Literal["compliance_summary", "security_compliance"] = "compliance_summary"
    format: Literal["json", "csv", "pdf"]
    title: str | None = Field(default=None, max_length=256)

    @model_validator(mode="after")
    def validate_report_scope(self) -> Self:
        if self.report_type == "security_compliance":
            if self.scope_type not in {"global", "classification"}:
                raise ValueError(
                    "security compliance reports require global or classification scope"
                )
            if self.scope_type == "classification" and self.scope_id != "Security Updates":
                raise ValueError("security compliance classification must be Security Updates")
        return self


class ReportScheduleCreate(ComplianceSnapshotCreate):
    name: str = Field(min_length=1, max_length=128)
    enabled: bool = True
    report_type: Literal["compliance_summary", "security_compliance"] = "compliance_summary"
    formats: list[Literal["json", "csv", "pdf"]] = Field(min_length=1, max_length=3)
    title: str | None = Field(default=None, max_length=256)
    interval_minutes: int = Field(default=1440, ge=15, le=525_600)
    next_run_at: datetime | None = None
    retention_count: int = Field(default=30, ge=1, le=1000)

    @model_validator(mode="after")
    def validate_schedule(self) -> Self:
        if len(set(self.formats)) != len(self.formats):
            raise ValueError("report schedule formats must be unique")
        if self.next_run_at is not None and self.next_run_at.tzinfo is None:
            raise ValueError("next_run_at must include a timezone")
        if self.report_type == "security_compliance":
            if self.scope_type not in {"global", "classification"}:
                raise ValueError(
                    "security compliance reports require global or classification scope"
                )
            if self.scope_type == "classification" and self.scope_id != "Security Updates":
                raise ValueError("security compliance classification must be Security Updates")
        return self


class ReportScheduleUpdate(BaseModel):
    model_config = ConfigDict(extra="forbid")

    name: str | None = Field(default=None, min_length=1, max_length=128)
    enabled: bool | None = None
    report_type: Literal["compliance_summary", "security_compliance"] | None = None
    formats: list[Literal["json", "csv", "pdf"]] | None = Field(
        default=None, min_length=1, max_length=3
    )
    scope_type: Literal["global", "group", "host", "update", "classification"] | None = None
    scope_id: str | None = Field(default=None, max_length=512)
    title: str | None = Field(default=None, max_length=256)
    interval_minutes: int | None = Field(default=None, ge=15, le=525_600)
    next_run_at: datetime | None = None
    retention_count: int | None = Field(default=None, ge=1, le=1000)

    @model_validator(mode="after")
    def validate_schedule_update(self) -> Self:
        if not self.model_fields_set:
            raise ValueError("at least one report schedule field must be supplied")
        if self.formats is not None and len(set(self.formats)) != len(self.formats):
            raise ValueError("report schedule formats must be unique")
        if self.next_run_at is not None and self.next_run_at.tzinfo is None:
            raise ValueError("next_run_at must include a timezone")
        return self


class ComplianceExceptionCreate(BaseModel):
    model_config = ConfigDict(extra="forbid")

    scope_type: Literal["host", "update", "host_update", "group"]
    host_id: int | None = Field(default=None, ge=1)
    update_id: str | None = Field(
        default=None,
        pattern=r"^[0-9a-fA-F]{8}(?:-[0-9a-fA-F]{4}){3}-[0-9a-fA-F]{12}$",
    )
    group_id: int | None = Field(default=None, ge=1)
    reason: str = Field(min_length=1, max_length=128)
    justification: str = Field(min_length=1, max_length=4000)
    expires_at: datetime
    evidence_reference: str | None = Field(default=None, max_length=2048)

    @model_validator(mode="after")
    def validate_exception_scope(self) -> Self:
        if self.expires_at.tzinfo is None:
            raise ValueError("expires_at must include a timezone")
        required = {
            "host": (self.host_id is not None and self.update_id is None and self.group_id is None),
            "update": (
                self.update_id is not None and self.host_id is None and self.group_id is None
            ),
            "host_update": (
                self.host_id is not None and self.update_id is not None and self.group_id is None
            ),
            "group": (
                self.group_id is not None and self.host_id is None and self.update_id is None
            ),
        }
        if not required[self.scope_type]:
            raise ValueError("exception identifiers do not match scope_type")
        if self.update_id:
            self.update_id = self.update_id.lower()
        return self


class ComplianceExceptionRevoke(BaseModel):
    model_config = ConfigDict(extra="forbid")

    reason: str = Field(min_length=1, max_length=2000)


class RemediationDiscoveryRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    stale_after_days: int = Field(default=30, ge=1, le=3650)
    max_items: int = Field(default=1000, ge=1, le=5000)


class RemediationCreate(BaseModel):
    model_config = ConfigDict(extra="forbid")

    kind: Literal[
        "failed_client",
        "stale_client",
        "duplicate_client_id",
        "missing_content",
        "sync_failure",
        "reporting_failure",
    ]
    object_type: Literal[
        "host", "update", "client_identity", "content", "synchronization", "reporting"
    ]
    object_id: str = Field(min_length=1, max_length=512)
    severity: Literal["info", "low", "medium", "high", "critical"] = "medium"
    summary: str = Field(min_length=1, max_length=1000)
    details: dict[str, Any] = Field(default_factory=dict)
    owner: str | None = Field(default=None, max_length=512)

    @model_validator(mode="after")
    def validate_details_size(self) -> Self:
        if len(json.dumps(self.details, separators=(",", ":"))) > 65_536:
            raise ValueError("details exceeds 65536 encoded characters")
        return self


class RemediationUpdate(BaseModel):
    model_config = ConfigDict(extra="forbid")

    state: Literal["open", "in_progress", "resolved", "suppressed"] | None = None
    severity: Literal["info", "low", "medium", "high", "critical"] | None = None
    owner: str | None = Field(default=None, max_length=512)
    reason: str | None = Field(default=None, max_length=4000)
    suppression_expires_at: datetime | None = None

    @model_validator(mode="after")
    def validate_transition(self) -> Self:
        if all(value is None for value in (self.state, self.severity, self.owner)):
            raise ValueError("at least one remediation field must be supplied")
        if self.state in {"resolved", "suppressed"} and not self.reason:
            raise ValueError("resolved and suppressed remediation states require a reason")
        if self.state == "suppressed" and self.suppression_expires_at is None:
            raise ValueError("suppressed remediation state requires suppression_expires_at")
        if self.suppression_expires_at is not None and self.suppression_expires_at.tzinfo is None:
            raise ValueError("suppression_expires_at must include a timezone")
        return self


class GroupPolicyComputer(BaseModel):
    model_config = ConfigDict(extra="forbid")

    object_guid: str = Field(min_length=1, max_length=64)
    sam_account_name: str | None = Field(default=None, max_length=256)
    dns_host_name: str | None = Field(default=None, max_length=512)
    distinguished_name: str = Field(min_length=1, max_length=4096)
    operating_system: str | None = Field(default=None, max_length=512)
    operating_system_version: str | None = Field(default=None, max_length=128)
    enabled: bool | None = None
    raw: dict[str, Any] = Field(default_factory=dict)


class GroupPolicyObject(BaseModel):
    model_config = ConfigDict(extra="forbid")

    id: str = Field(min_length=1, max_length=64)
    display_name: str = Field(min_length=1, max_length=512)
    owner: str | None = Field(default=None, max_length=512)
    status: str | None = Field(default=None, max_length=128)
    creation_time: str | None = Field(default=None, max_length=64)
    modification_time: str | None = Field(default=None, max_length=64)
    wmi_filter: str | None = Field(default=None, max_length=2048)
    raw: dict[str, Any] = Field(default_factory=dict)


class GroupPolicyLink(BaseModel):
    model_config = ConfigDict(extra="forbid")

    gpo_id: str = Field(min_length=1, max_length=64)
    scope_dn: str = Field(min_length=1, max_length=4096)
    link_order: int | None = Field(default=None, ge=0)
    enabled: bool = True
    enforced: bool = False
    block_inheritance: bool = False


class GroupPolicySetting(BaseModel):
    model_config = ConfigDict(extra="forbid")

    gpo_id: str = Field(min_length=1, max_length=64)
    policy_name: str | None = Field(default=None, max_length=512)
    registry_hive: Literal["HKLM", "HKCU"]
    registry_key: str = Field(min_length=1, max_length=2048)
    value_name: str = Field(min_length=1, max_length=512)
    value_type: str | None = Field(default=None, max_length=64)
    value: Any


class EffectivePolicyValue(BaseModel):
    model_config = ConfigDict(extra="forbid")

    computer_guid: str = Field(min_length=1, max_length=64)
    setting_key: str = Field(min_length=1, max_length=2048)
    value: Any
    source_gpo_id: str | None = Field(default=None, max_length=64)
    precedence: int | None = Field(default=None, ge=0)


class GroupPolicyInventoryImport(BaseModel):
    model_config = ConfigDict(extra="forbid")

    schema_version: Literal["group-policy-inventory-v1"]
    collected_at: str = Field(min_length=1, max_length=64)
    domain_name: str = Field(min_length=1, max_length=512)
    collector: str = Field(min_length=1, max_length=512)
    actor: str = Field(min_length=1, max_length=256)
    source: str = Field(default="group-policy-powershell-provider", min_length=1, max_length=256)
    evidence_state: str = Field(default="directory-observed", min_length=1, max_length=128)
    computers: list[GroupPolicyComputer] = Field(default_factory=list, max_length=100_000)
    gpos: list[GroupPolicyObject] = Field(default_factory=list, max_length=10_000)
    links: list[GroupPolicyLink] = Field(default_factory=list, max_length=100_000)
    settings: list[GroupPolicySetting] = Field(default_factory=list, max_length=1_000_000)
    effective_policy: list[EffectivePolicyValue] = Field(default_factory=list, max_length=1_000_000)
    warnings: list[str] = Field(default_factory=list, max_length=10_000)


class ClientPolicyObservationImport(BaseModel):
    model_config = ConfigDict(extra="forbid")

    host_id: int = Field(gt=0)
    settings: dict[str, Any] = Field(default_factory=dict, max_length=1000)
    replace_existing: bool = True
    source: str = Field(min_length=1, max_length=256)
    evidence_state: str = Field(min_length=1, max_length=128)
    evidence_reference: str | None = Field(default=None, max_length=2048)
    actor: str = Field(min_length=1, max_length=256)


class GroupPolicyChangePlan(BaseModel):
    model_config = ConfigDict(extra="forbid")

    action: Literal[
        "create_gpo",
        "set_registry_value",
        "remove_registry_value",
        "link_gpo",
        "unlink_gpo",
        "set_link_state",
        "set_security_filter",
    ]
    target: str = Field(min_length=1, max_length=4096)
    changes: dict[str, Any]
    actor: str = Field(min_length=1, max_length=256)
    reason: str = Field(min_length=1, max_length=2000)
    backup_reference: str | None = Field(default=None, max_length=2048)
    preview_hash: str | None = Field(default=None, pattern=r"^[0-9a-f]{64}$")


class GroupPolicyRollbackRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    actor: str = Field(min_length=1, max_length=256)
    reason: str = Field(min_length=1, max_length=2000)


class ExperimentCancel(BaseModel):
    model_config = ConfigDict(extra="forbid")

    actor: str = Field(min_length=1, max_length=256)
    reason: str = Field(min_length=1, max_length=2000)


class HostIdentityAction(BaseModel):
    model_config = ConfigDict(extra="forbid")

    canonical_host_id: int = Field(gt=0)
    related_host_id: int = Field(gt=0)
    action: Literal["merge", "separate"]
    actor: str = Field(min_length=1, max_length=256)
    reason: str = Field(min_length=1, max_length=2000)
    dry_run: bool = False

    @model_validator(mode="after")
    def validate_distinct_hosts(self) -> Self:
        if self.canonical_host_id == self.related_host_id:
            raise ValueError("canonical and related hosts must be different")
        return self


class DirectoryLogin(BaseModel):
    model_config = ConfigDict(extra="forbid")
    username: str = Field(min_length=1, max_length=256)
    password: str = Field(min_length=1, max_length=1024)


class LocalLogin(BaseModel):
    model_config = ConfigDict(extra="forbid")
    username: str = Field(min_length=1, max_length=256)
    password: str = Field(min_length=1, max_length=1024)


class InitialAdministratorSetup(BaseModel):
    model_config = ConfigDict(extra="forbid")
    setup_token: str = Field(min_length=1, max_length=4096)
    username: str = Field(min_length=1, max_length=256)
    display_name: str = Field(min_length=1, max_length=256)
    password: str = Field(min_length=12, max_length=1024)


class AdministratorCreate(BaseModel):
    model_config = ConfigDict(extra="forbid")
    identity_type: Literal["local", "active-directory"]
    username: str = Field(min_length=1, max_length=256)
    display_name: str = Field(min_length=1, max_length=256)
    principal_subject: str | None = Field(default=None, min_length=1, max_length=1024)
    password: str | None = Field(default=None, min_length=12, max_length=1024)
    roles: list[str] = Field(min_length=1, max_length=8)
    enabled: bool = True
    justification: str = Field(min_length=1, max_length=2000)

    @model_validator(mode="after")
    def validate_identity(self) -> Self:
        if len(set(self.roles)) != len(self.roles):
            raise ValueError("roles must not contain duplicates")
        if self.identity_type == "local":
            if not self.password:
                raise ValueError("a password is required for a local administrator")
            if self.principal_subject:
                raise ValueError("principal_subject is assigned by the server for local accounts")
        elif not self.principal_subject or not self.principal_subject.startswith("ad:"):
            raise ValueError("select a validated Active Directory user")
        return self


class AdministratorUpdate(BaseModel):
    model_config = ConfigDict(extra="forbid")
    display_name: str | None = Field(default=None, min_length=1, max_length=256)
    password: str | None = Field(default=None, min_length=12, max_length=1024)
    roles: list[str] | None = Field(default=None, min_length=1, max_length=8)
    enabled: bool | None = None
    justification: str = Field(min_length=1, max_length=2000)

    @model_validator(mode="after")
    def validate_roles(self) -> Self:
        if self.roles is not None and len(set(self.roles)) != len(self.roles):
            raise ValueError("roles must not contain duplicates")
        return self


class AdminScopeCreate(BaseModel):
    model_config = ConfigDict(extra="forbid")
    principal_subject: str = Field(min_length=1, max_length=1024)
    name: str = Field(min_length=1, max_length=256)
    ou_dns: list[str] = Field(default_factory=list, max_length=100)
    directory_groups: list[str] = Field(default_factory=list, max_length=100)
    wsus_group_ids: list[int] = Field(default_factory=list, max_length=100)
    enabled: bool = True

    @model_validator(mode="after")
    def require_scope(self) -> Self:
        if not (self.ou_dns or self.directory_groups or self.wsus_group_ids):
            raise ValueError("at least one OU, directory group, or WSUS group is required")
        return self


class AdminScopeUpdate(BaseModel):
    model_config = ConfigDict(extra="forbid")
    principal_subject: str | None = Field(default=None, min_length=1, max_length=1024)
    name: str | None = Field(default=None, min_length=1, max_length=256)
    ou_dns: list[str] | None = Field(default=None, max_length=100)
    directory_groups: list[str] | None = Field(default=None, max_length=100)
    wsus_group_ids: list[int] | None = Field(default=None, max_length=100)
    enabled: bool | None = None


class OnboardingRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    directory_computer_ids: list[int] = Field(min_length=1, max_length=1000)
    strategy: Literal["auto", "gpo", "script"] = "auto"
    server_url: str = Field(min_length=8, max_length=2048)
    justification: str = Field(min_length=1, max_length=2000)
