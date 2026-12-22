"""Sync logic for Keycloak resources.

Computes a diff between desired state (YAML) and current state (Keycloak),
then applies changes to converge to the desired state.

Audience mapper logic
---------------------
Two mechanisms for deriving which audience mappers a client needs:

1. Auto-derived (clients WITH scopes_prefix):
   When a client references a scope whose prefix belongs to a *different* client,
   the CLI automatically manages a hardcoded audience mapper on the requesting
   client, so the owning service will accept its tokens.

2. Explicit (extra_audiences field):
   Clients without a scopes_prefix (sudo/CLI clients such as celine-cli) cannot
   rely on scope-prefix derivation. They declare their required audiences
   explicitly via extra_audiences in the YAML config.

Both paths are unified through ClientConfig.desired_audiences().

Mappers are named with the AUDIENCE_MAPPER_PREFIX sentinel so we never touch
mappers created manually outside this tool.
"""

from __future__ import annotations

import logging
from dataclasses import dataclass, field, replace
from pathlib import Path
from typing import Any

from celine.policies.cli.keycloak.client import (
    AUDIENCE_MAPPER_PREFIX,
    CurrentState,
    KeycloakAdminClient,
    KeycloakConflictError,
    KeycloakNotFoundError,
)
from celine.policies.cli.keycloak.models import (
    GROUP_MEMBER_ADMIN_SCOPES,
    NO_BROWSER_LOGIN,
    POST_LOGOUT_REDIRECT_URIS,
    ClientConfig,
    KeycloakConfig,
    ScopeConfig,
    join_post_logout_uris,
    split_post_logout_uris,
)
from celine.policies.cli.keycloak.secrets_file import merge_secrets_file
from celine.policies.cli.keycloak.settings import DEFAULT_ADMIN_CLIENT_ID

logger = logging.getLogger(__name__)


@dataclass
class ScopeAction:
    """Action to perform on a scope."""

    scope: ScopeConfig
    action: str  # "create", "update"
    current: dict[str, Any] | None = None


@dataclass
class ClientAction:
    """Action to perform on a client."""

    client: ClientConfig
    action: str  # "create", "update"
    current: dict[str, Any] | None = None
    # The login keys to write instead of `client.login_representation()`. Set
    # only by `hold_back_removals`, to keep a login flow the realm has on for a
    # client that declares none; None writes the declaration as always.
    login: dict[str, Any] | None = None


@dataclass
class ScopeAssignmentAction:
    """Action to perform on a scope assignment."""

    client_id: str
    scope_name: str
    assignment_type: str  # "default", "optional"
    action: str  # "add", "remove"


@dataclass
class AudienceMapperAction:
    """Action to add or remove a hardcoded audience mapper on a client.

    Attributes:
        client_id:          The requesting client (the one getting the mapper).
        audience_client_id: The target service client_id to embed as audience.
        action:             "add" or "remove".
        mapper_id:          Keycloak mapper UUID — only set for "remove" actions.
    """

    client_id: str
    audience_client_id: str
    action: str  # "add", "remove"
    mapper_id: str | None = None  # populated for "remove" only


@dataclass
class ClaimMapperAction:
    """Action on one hardcoded claim mapper of a client.

    Unlike an audience mapper this one has an "update": the claim is still
    declared, but pins a different string than the realm holds.

    Attributes:
        client_id:     The client whose tokens carry the claim.
        claim_name:    The claim to pin, e.g. `sub`.
        claim_value:   What it must say; empty for a "remove".
        action:        "add", "update" or "remove".
        mapper_id:     Keycloak mapper UUID — set for "update" and "remove".
        current_value: What the realm pins today, so the summary shows the
                       change rather than only the result.
    """

    client_id: str
    claim_name: str
    claim_value: str
    action: str  # "add", "update", "remove"
    mapper_id: str | None = None
    current_value: str | None = None


@dataclass
class AdminPermissionAction:
    """Action on a client's fine-grained administration rights over one group.

    Attributes:
        client_id:      The client whose service account is granted the rights.
        group_path:     Realm group whose members it may administer.
        scopes:         Desired admin scopes; empty for a "remove".
        action:         "add", "update" or "remove".
        permission_id:  Keycloak permission id — set for "update" and "remove".
        current_scopes: What the realm grants today, for the summary to show the
                        narrowing rather than only the result.
    """

    client_id: str
    group_path: str
    scopes: list[str]
    action: str  # "add", "update", "remove"
    permission_id: str | None = None
    current_scopes: set[str] | None = None


@dataclass
class RealmManagementRoleAction:
    """Realm-wide administration to grant one client's service account.

    There is no "remove" counterpart and that is deliberate — see
    `KeycloakAdminClient.assign_realm_management_roles`. Nothing here can tell a
    role this tool granted from one an operator granted by hand, so revoking is
    left to a person rather than inferred from a diff.

    Attributes:
        client_id: The client whose service account is granted the roles.
        roles:     The roles it is missing, which is what this action adds.
        held:      What it already has, so the summary shows the delta and not
                   only the declaration.
    """

    client_id: str
    roles: list[str]
    held: set[str] = field(default_factory=set)


@dataclass
class HeldBack:
    """What an additive run (`keycloak sync --additive`) did not take away.

    Every entry is a removal a full run would have made. None of them is applied,
    and each one is reported, so the operator reads what the realm still holds
    that the files no longer declare. See `hold_back_removals`.
    """

    # Assignments of a scope no file grants the client any more.
    scope_assignments: list[ScopeAssignmentAction] = field(default_factory=list)
    # A default<->optional move, as (remove, add): both halves are held back,
    # because the remove narrows what the client's tokens carry by default.
    scope_moves: list[tuple[ScopeAssignmentAction, ScopeAssignmentAction]] = field(
        default_factory=list
    )
    # Tool-made `aud-` mappers no longer derived, the oauth2-proxy client's included.
    audience_mappers: list[AudienceMapperAction] = field(default_factory=list)
    # Tool-made `claim-` mappers no longer declared.
    claim_mappers: list[ClaimMapperAction] = field(default_factory=list)
    # Managed admin permissions for groups no longer named.
    admin_permissions: list[AdminPermissionAction] = field(default_factory=list)
    # Admin scopes a declared grant no longer lists, as (action, dropped scopes).
    # The grant itself is kept, and widened when the declaration adds a scope.
    admin_scopes: list[tuple[AdminPermissionAction, list[str]]] = field(
        default_factory=list
    )
    # Login flows a client update would have switched off on a client that
    # declares no browser login, as (client_id, flags left on).
    login_flows: list[tuple[str, list[str]]] = field(default_factory=list)
    # Sign-out addresses a browser client's update would have taken off its
    # post.logout.redirect.uris, as (client_id, addresses kept).
    post_logout_uris: list[tuple[str, list[str]]] = field(default_factory=list)
    # Realm claim scopes left on the realm default/optional lists. Filled by the
    # command, from `ensure_realm_claim_scopes(remove_realm_defaults=False)`.
    realm_claim_scopes: list[str] = field(default_factory=list)

    def lines(self) -> list[str]:
        """One line per held-back removal, each marked `=` (left as it is)."""
        out: list[str] = []
        for a in self.scope_assignments:
            out.append(f"  = {a.client_id} <- {a.scope_name} ({a.assignment_type})")
        for remove, add in self.scope_moves:
            out.append(
                f"  = {remove.client_id} <- {remove.scope_name} "
                f"({remove.assignment_type}, a full run moves it to {add.assignment_type})"
            )
        for a in self.audience_mappers:
            out.append(f"  = {a.client_id} -> aud:{a.audience_client_id}")
        for a in self.claim_mappers:
            out.append(f"  = {a.client_id} -> {a.claim_name}={a.current_value}")
        for a in self.admin_permissions:
            was = ", ".join(sorted(a.current_scopes or set())) or "nothing"
            out.append(f"  = {a.client_id} -> {a.group_path} ({was})")
        for a, dropped in self.admin_scopes:
            out.append(
                f"  = {a.client_id} -> {a.group_path} keeps {', '.join(dropped)}"
            )
        for client_id, flags in self.login_flows:
            out.append(f"  = {client_id} keeps {', '.join(flags)} on")
        for client_id, uris in self.post_logout_uris:
            out.append(f"  = {client_id} still signs out to {', '.join(uris)}")
        for name in self.realm_claim_scopes:
            out.append(f"  = {name}")
        return out

    @property
    def count(self) -> int:
        return len(self.lines())

    def summary(self) -> str:
        """The block both the plan and the result print; empty when nothing was held."""
        lines = self.lines()
        if not lines:
            return ""
        return "\n".join(
            [f"Held back by --additive (a full sync would remove): {len(lines)}", *lines]
        )


@dataclass
class SyncPlan:
    """Plan of actions to sync Keycloak to desired state."""

    # Scope actions
    scopes_to_create: list[ScopeAction] = field(default_factory=list)
    scopes_to_update: list[ScopeAction] = field(default_factory=list)

    # Client actions
    clients_to_create: list[ClientAction] = field(default_factory=list)
    clients_to_update: list[ClientAction] = field(default_factory=list)

    # Scope assignment actions
    scope_assignments_to_add: list[ScopeAssignmentAction] = field(default_factory=list)
    scope_assignments_to_remove: list[ScopeAssignmentAction] = field(
        default_factory=list
    )

    # Audience mapper actions
    audience_mappers_to_add: list[AudienceMapperAction] = field(default_factory=list)
    audience_mappers_to_remove: list[AudienceMapperAction] = field(default_factory=list)

    # Hardcoded claim mapper actions. These converge like the audience mappers
    # and gain an update: a declared claim whose value changed is rewritten in
    # place, because deleting and recreating leaves a window where the client
    # emits Keycloak's own claim instead.
    claim_mappers_to_add: list[ClaimMapperAction] = field(default_factory=list)
    claim_mappers_to_update: list[ClaimMapperAction] = field(default_factory=list)
    claim_mappers_to_remove: list[ClaimMapperAction] = field(default_factory=list)

    # Fine-grained admin permission actions.
    #
    # These converge like scope assignments and not like orphan clients: a group
    # dropped from the declaration has its permission deleted, and a narrowed
    # scope list rewrites it, both without --prune. A managed permission that no
    # longer matches what the file says is drift, not an orphan — leaving it
    # would be the same silent disagreement in the other direction.
    #
    # `admin_permissions_off` is not an action: the realm flag belongs to
    # `keycloak bootstrap` (platform.yaml). A declaration that needs it on a realm
    # where it is off makes the sync refuse to grant, and says what to run.
    admin_permissions_off: bool = False
    admin_permissions_to_add: list[AdminPermissionAction] = field(default_factory=list)
    admin_permissions_to_update: list[AdminPermissionAction] = field(
        default_factory=list
    )
    admin_permissions_to_remove: list[AdminPermissionAction] = field(
        default_factory=list
    )

    # Realm-wide administration (ADR-0007). Additive only, and expected to hold
    # exactly one entry: a second client appearing here is the thing a reviewer
    # has to notice, which is why the summary names them rather than counting.
    realm_management_roles_to_grant: list[RealmManagementRoleAction] = field(
        default_factory=list
    )

    # Keycloak 26.8.2+: clients declaring realm administration that already hold
    # their roles but lack `kc-admin-api` (a realm upgraded across 26.8.2). Those
    # missing roles get the scope with their grant instead.
    admin_api_scope_to_add: list[str] = field(default_factory=list)

    # Orphans (exist in Keycloak but not in config)
    orphan_scopes: list[str] = field(default_factory=list)
    orphan_clients: list[str] = field(default_factory=list)

    # Set by `hold_back_removals` only: the removals this plan no longer holds.
    # Not a change — `has_changes` ignores it.
    held_back: HeldBack | None = None

    @property
    def has_changes(self) -> bool:
        """Check if there are any changes to apply."""
        return bool(
            self.scopes_to_create
            or self.scopes_to_update
            or self.clients_to_create
            or self.clients_to_update
            or self.scope_assignments_to_add
            or self.scope_assignments_to_remove
            or self.audience_mappers_to_add
            or self.audience_mappers_to_remove
            or self.claim_mappers_to_add
            or self.claim_mappers_to_update
            or self.claim_mappers_to_remove
            or self.admin_permissions_to_add
            or self.admin_permissions_to_update
            or self.admin_permissions_to_remove
            or self.realm_management_roles_to_grant
            or self.admin_api_scope_to_add
        )

    @property
    def has_orphans(self) -> bool:
        """Check if there are orphaned resources."""
        return bool(self.orphan_scopes or self.orphan_clients)

    def summary(self) -> str:
        """Get a human-readable summary of the plan."""
        lines = []

        if self.scopes_to_create:
            lines.append(f"Scopes to create: {len(self.scopes_to_create)}")
            for action in self.scopes_to_create:
                lines.append(f"  + {action.scope.name}")

        if self.scopes_to_update:
            lines.append(f"Scopes to update: {len(self.scopes_to_update)}")
            for action in self.scopes_to_update:
                lines.append(f"  ~ {action.scope.name}")

        if self.clients_to_create:
            lines.append(f"Clients to create: {len(self.clients_to_create)}")
            for action in self.clients_to_create:
                lines.append(f"  + {action.client.client_id}")

        if self.clients_to_update:
            lines.append(f"Clients to update: {len(self.clients_to_update)}")
            for action in self.clients_to_update:
                lines.append(f"  ~ {action.client.client_id}")

        if self.scope_assignments_to_add:
            lines.append(
                f"Scope assignments to add: {len(self.scope_assignments_to_add)}"
            )
            for action in self.scope_assignments_to_add:
                lines.append(
                    f"  + {action.client_id} <- {action.scope_name} ({action.assignment_type})"
                )

        if self.scope_assignments_to_remove:
            lines.append(
                f"Scope assignments to remove: {len(self.scope_assignments_to_remove)}"
            )
            for action in self.scope_assignments_to_remove:
                lines.append(
                    f"  - {action.client_id} <- {action.scope_name} ({action.assignment_type})"
                )

        if self.audience_mappers_to_add:
            lines.append(
                f"Audience mappers to add: {len(self.audience_mappers_to_add)}"
            )
            for action in self.audience_mappers_to_add:
                lines.append(
                    f"  + {action.client_id} -> aud:{action.audience_client_id}"
                )

        if self.audience_mappers_to_remove:
            lines.append(
                f"Audience mappers to remove: {len(self.audience_mappers_to_remove)}"
            )
            for action in self.audience_mappers_to_remove:
                lines.append(
                    f"  - {action.client_id} -> aud:{action.audience_client_id}"
                )

        if self.claim_mappers_to_add:
            lines.append(f"Claim mappers to add: {len(self.claim_mappers_to_add)}")
            for action in self.claim_mappers_to_add:
                lines.append(
                    f"  + {action.client_id} -> {action.claim_name}={action.claim_value}"
                )

        if self.claim_mappers_to_update:
            lines.append(
                f"Claim mappers to change: {len(self.claim_mappers_to_update)}"
            )
            for action in self.claim_mappers_to_update:
                lines.append(
                    f"  ~ {action.client_id} -> {action.claim_name}: "
                    f"{action.current_value} -> {action.claim_value}"
                )

        if self.claim_mappers_to_remove:
            lines.append(
                f"Claim mappers to remove: {len(self.claim_mappers_to_remove)}"
            )
            for action in self.claim_mappers_to_remove:
                lines.append(f"  - {action.client_id} -> {action.claim_name}")

        if self.admin_permissions_off:
            lines.append(
                "Realm: fine-grained admin permissions are off, and admin_permissions "
                "are declared. Run `keycloak bootstrap` first; no grant is applied."
            )

        if self.admin_permissions_to_add:
            lines.append(
                f"Admin permissions to grant: {len(self.admin_permissions_to_add)}"
            )
            for action in self.admin_permissions_to_add:
                lines.append(
                    f"  + {action.client_id} -> {action.group_path} "
                    f"({', '.join(action.scopes)})"
                )

        if self.admin_permissions_to_update:
            lines.append(
                f"Admin permissions to change: {len(self.admin_permissions_to_update)}"
            )
            for action in self.admin_permissions_to_update:
                was = ", ".join(sorted(action.current_scopes or set())) or "nothing"
                lines.append(
                    f"  ~ {action.client_id} -> {action.group_path} "
                    f"({was} -> {', '.join(action.scopes)})"
                )

        if self.admin_permissions_to_remove:
            lines.append(
                f"Admin permissions to revoke: {len(self.admin_permissions_to_remove)}"
            )
            for action in self.admin_permissions_to_remove:
                was = ", ".join(sorted(action.current_scopes or set())) or "nothing"
                lines.append(
                    f"  - {action.client_id} -> {action.group_path} ({was})"
                )

        if self.realm_management_roles_to_grant:
            lines.append("Realm administration to grant (realm-wide):")
            for action in self.realm_management_roles_to_grant:
                held = ", ".join(sorted(action.held)) or "nothing"
                lines.append(
                    f"  ! {action.client_id} -> {', '.join(action.roles)} "
                    f"(holds {held})"
                )

        if self.admin_api_scope_to_add:
            lines.append("Admin REST API scope to add (Keycloak 26.8.2+):")
            for client_id in self.admin_api_scope_to_add:
                lines.append(f"  + {client_id} -> {KeycloakAdminClient.ADMIN_API_SCOPE}")

        if self.orphan_scopes:
            lines.append(
                f"Orphan scopes (use --prune to delete): {len(self.orphan_scopes)}"
            )
            for name in self.orphan_scopes:
                lines.append(f"  ? {name}")

        if self.orphan_clients:
            lines.append(
                f"Orphan clients (use --prune to delete): {len(self.orphan_clients)}"
            )
            for client_id in self.orphan_clients:
                lines.append(f"  ? {client_id}")

        if self.held_back is not None and self.held_back.count:
            lines.append(self.held_back.summary())

        if not lines:
            lines.append("No changes needed - Keycloak is in sync")

        return "\n".join(lines)


@dataclass
class SyncResult:
    """Result of applying a sync plan."""

    scopes_created: list[str] = field(default_factory=list)
    scopes_updated: list[str] = field(default_factory=list)
    scopes_deleted: list[str] = field(default_factory=list)

    clients_created: list[str] = field(default_factory=list)
    clients_updated: list[str] = field(default_factory=list)
    clients_deleted: list[str] = field(default_factory=list)

    scope_assignments_added: list[tuple[str, str, str]] = field(default_factory=list)
    scope_assignments_removed: list[tuple[str, str, str]] = field(default_factory=list)

    audience_mappers_added: list[tuple[str, str]] = field(
        default_factory=list
    )  # (client_id, audience)
    audience_mappers_removed: list[tuple[str, str]] = field(
        default_factory=list
    )  # (client_id, audience)

    # Hardcoded claim mappers, as (client_id, claim_name) pairs.
    claim_mappers_added: list[tuple[str, str]] = field(default_factory=list)
    claim_mappers_updated: list[tuple[str, str]] = field(default_factory=list)
    claim_mappers_removed: list[tuple[str, str]] = field(default_factory=list)

    # Client secrets (client_id -> secret)
    client_secrets: dict[str, str] = field(default_factory=dict)

    # Fine-grained admin permissions, as (client_id, group_path) pairs.
    admin_permissions_granted: list[tuple[str, str]] = field(default_factory=list)
    admin_permissions_changed: list[tuple[str, str]] = field(default_factory=list)
    admin_permissions_revoked: list[tuple[str, str]] = field(default_factory=list)

    # Realm-wide administration, as (client_id, role) pairs.
    realm_management_roles_granted: list[tuple[str, str]] = field(default_factory=list)

    # Clients given `kc-admin-api` apart from a role grant.
    admin_api_scope_added: list[str] = field(default_factory=list)

    # What an additive run left in place: `HeldBack.lines()`, one per removal.
    held_back: list[str] = field(default_factory=list)

    errors: list[str] = field(default_factory=list)

    @property
    def success(self) -> bool:
        """Check if sync completed without errors."""
        return len(self.errors) == 0

    def summary(self) -> str:
        """Get a human-readable summary of the result."""
        lines = []

        if self.scopes_created:
            lines.append(
                f"Created {len(self.scopes_created)} scopes: {', '.join(self.scopes_created)}"
            )
        if self.scopes_updated:
            lines.append(
                f"Updated {len(self.scopes_updated)} scopes: {', '.join(self.scopes_updated)}"
            )
        if self.scopes_deleted:
            lines.append(
                f"Deleted {len(self.scopes_deleted)} scopes: {', '.join(self.scopes_deleted)}"
            )

        if self.clients_created:
            lines.append(
                f"Created {len(self.clients_created)} clients: {', '.join(self.clients_created)}"
            )
        if self.clients_updated:
            lines.append(
                f"Updated {len(self.clients_updated)} clients: {', '.join(self.clients_updated)}"
            )
        if self.clients_deleted:
            lines.append(
                f"Deleted {len(self.clients_deleted)} clients: {', '.join(self.clients_deleted)}"
            )

        if self.scope_assignments_added:
            lines.append(f"Added {len(self.scope_assignments_added)} scope assignments")
        if self.scope_assignments_removed:
            lines.append(
                f"Removed {len(self.scope_assignments_removed)} scope assignments"
            )

        if self.audience_mappers_added:
            lines.append(f"Added {len(self.audience_mappers_added)} audience mappers")
            for client_id, aud in self.audience_mappers_added:
                lines.append(f"  + {client_id} -> aud:{aud}")
        if self.audience_mappers_removed:
            lines.append(
                f"Removed {len(self.audience_mappers_removed)} audience mappers"
            )
            for client_id, aud in self.audience_mappers_removed:
                lines.append(f"  - {client_id} -> aud:{aud}")

        if self.claim_mappers_added:
            lines.append(f"Added {len(self.claim_mappers_added)} claim mappers")
            for client_id, claim in self.claim_mappers_added:
                lines.append(f"  + {client_id} -> {claim}")
        if self.claim_mappers_updated:
            lines.append(f"Changed {len(self.claim_mappers_updated)} claim mappers")
            for client_id, claim in self.claim_mappers_updated:
                lines.append(f"  ~ {client_id} -> {claim}")
        if self.claim_mappers_removed:
            lines.append(f"Removed {len(self.claim_mappers_removed)} claim mappers")
            for client_id, claim in self.claim_mappers_removed:
                lines.append(f"  - {client_id} -> {claim}")

        if self.admin_permissions_granted:
            lines.append(
                f"Granted {len(self.admin_permissions_granted)} admin permissions"
            )
            for client_id, group_path in self.admin_permissions_granted:
                lines.append(f"  + {client_id} -> {group_path}")
        if self.admin_permissions_changed:
            lines.append(
                f"Changed {len(self.admin_permissions_changed)} admin permissions"
            )
            for client_id, group_path in self.admin_permissions_changed:
                lines.append(f"  ~ {client_id} -> {group_path}")
        if self.admin_permissions_revoked:
            lines.append(
                f"Revoked {len(self.admin_permissions_revoked)} admin permissions"
            )
            for client_id, group_path in self.admin_permissions_revoked:
                lines.append(f"  - {client_id} -> {group_path}")

        if self.realm_management_roles_granted:
            lines.append(
                f"Granted realm-wide administration to "
                f"{len({c for c, _ in self.realm_management_roles_granted})} client(s)"
            )
            for client_id, role in self.realm_management_roles_granted:
                lines.append(f"  ! {client_id} -> realm-management:{role}")

        if self.admin_api_scope_added:
            lines.append(
                f"Added {KeycloakAdminClient.ADMIN_API_SCOPE} to "
                f"{len(self.admin_api_scope_added)} client(s)"
            )
            for client_id in self.admin_api_scope_added:
                lines.append(f"  + {client_id}")

        if self.held_back:
            lines.append(
                f"Held back {len(self.held_back)} removal(s) (--additive; "
                "a full sync applies them)"
            )
            lines.extend(self.held_back)

        if self.errors:
            lines.append(f"Errors: {len(self.errors)}")
            for err in self.errors:
                lines.append(f"  ! {err}")

        if not lines:
            lines.append("No changes applied")

        return "\n".join(lines)


def compute_sync_plan(
    config: KeycloakConfig,
    current: CurrentState,
    managed_prefix: str | None = None,
) -> SyncPlan:
    """Compute the sync plan by diffing desired config against current state.

    Args:
        config: Desired configuration from YAML
        current: Current state from Keycloak
        managed_prefix: If set, only manage resources with this prefix (for orphan detection)

    Returns:
        SyncPlan describing all changes needed
    """
    plan = SyncPlan()

    # Build lookup sets
    desired_scope_names = config.get_scope_names()
    desired_client_ids = config.get_client_ids()
    current_scope_names = set(current.scopes.keys())
    current_client_ids = set(current.clients.keys())

    # prefix -> owning client_id, e.g. {"dataset": "svc-dataset-api", ...}
    prefix_to_client = config.build_prefix_to_client_map()

    # -------------------------------------------------------------------------
    # Scopes
    # -------------------------------------------------------------------------

    for scope_config in config.scopes:
        if scope_config.name in current_scope_names:
            current_scope = current.scopes[scope_config.name]
            if _scope_needs_update(scope_config, current_scope):
                plan.scopes_to_update.append(
                    ScopeAction(
                        scope=scope_config,
                        action="update",
                        current=current_scope,
                    )
                )
        else:
            plan.scopes_to_create.append(
                ScopeAction(
                    scope=scope_config,
                    action="create",
                )
            )

    # Find orphan scopes
    for scope_name in current_scope_names:
        if scope_name not in desired_scope_names:
            if managed_prefix is None or scope_name.startswith(managed_prefix):
                plan.orphan_scopes.append(scope_name)

    # -------------------------------------------------------------------------
    # Clients
    # -------------------------------------------------------------------------

    for client_config in config.clients:
        if client_config.client_id in current_client_ids:
            current_client = current.clients[client_config.client_id]
            if _client_needs_update(client_config, current_client):
                plan.clients_to_update.append(
                    ClientAction(
                        client=client_config,
                        action="update",
                        current=current_client,
                    )
                )
        else:
            plan.clients_to_create.append(
                ClientAction(
                    client=client_config,
                    action="create",
                )
            )

    # Find orphan clients.
    #
    # The admin CLI client is exempt and must stay exempt: `sync` authenticates
    # as it, `clients.yaml` deliberately does not declare it, and the two
    # together make it look exactly like an orphan. Pruning it deletes the
    # credential the pruning run is using. Named rather than spelled out, so the
    # exemption is greppable from the constant and not only from this loop —
    # the clients Keycloak owns are exempted through
    # `UNMANAGED_KEYCLOAK_CLIENT_IDS` for the same reason.
    #
    # A bootstrap run given `--client-id` something else is **not** protected by
    # this. That is a real hole and a deliberate one to leave: guessing which
    # client is "the admin one" from a flag nobody recorded would be worse.
    #
    for client_id in current_client_ids:
        if client_id not in desired_client_ids:
            if managed_prefix is None or client_id.startswith(managed_prefix):
                if client_id != DEFAULT_ADMIN_CLIENT_ID:
                    plan.orphan_clients.append(client_id)

    # -------------------------------------------------------------------------
    # Scope Assignments
    # -------------------------------------------------------------------------

    for client_config in config.clients:
        client_id = client_config.client_id

        current_default = current.client_default_scopes.get(client_id, set())
        current_optional = current.client_optional_scopes.get(client_id, set())

        desired_default = set(client_config.default_scopes)
        desired_optional = set(client_config.optional_scopes)

        # Default scope changes
        for scope_name in desired_default - current_default:
            if scope_name in current_optional:
                plan.scope_assignments_to_remove.append(
                    ScopeAssignmentAction(
                        client_id=client_id,
                        scope_name=scope_name,
                        assignment_type="optional",
                        action="remove",
                    )
                )
            plan.scope_assignments_to_add.append(
                ScopeAssignmentAction(
                    client_id=client_id,
                    scope_name=scope_name,
                    assignment_type="default",
                    action="add",
                )
            )

        # Optional scope changes
        for scope_name in desired_optional - current_optional:
            if scope_name in current_default:
                plan.scope_assignments_to_remove.append(
                    ScopeAssignmentAction(
                        client_id=client_id,
                        scope_name=scope_name,
                        assignment_type="default",
                        action="remove",
                    )
                )
            plan.scope_assignments_to_add.append(
                ScopeAssignmentAction(
                    client_id=client_id,
                    scope_name=scope_name,
                    assignment_type="optional",
                    action="add",
                )
            )

        # Scopes to remove (in current but not in desired)
        all_desired = desired_default | desired_optional

        for scope_name in current_default - all_desired:
            if scope_name not in KeycloakAdminClient.BUILTIN_SCOPES:
                plan.scope_assignments_to_remove.append(
                    ScopeAssignmentAction(
                        client_id=client_id,
                        scope_name=scope_name,
                        assignment_type="default",
                        action="remove",
                    )
                )

        for scope_name in current_optional - all_desired:
            if scope_name not in KeycloakAdminClient.BUILTIN_SCOPES:
                plan.scope_assignments_to_remove.append(
                    ScopeAssignmentAction(
                        client_id=client_id,
                        scope_name=scope_name,
                        assignment_type="optional",
                        action="remove",
                    )
                )

    # -------------------------------------------------------------------------
    # Audience Mappers
    # -------------------------------------------------------------------------
    # For every client, compute which service audiences its tokens need, then
    # diff against current mappers.
    #
    # Desired audiences come from ClientConfig.desired_audiences() which merges:
    #   - foreign_scope_prefixes() — auto-derived for clients WITH scopes_prefix
    #   - extra_audiences          — explicit list for clients WITHOUT scopes_prefix
    #
    # No client is skipped: sudo clients like celine-cli use extra_audiences
    # instead of scopes_prefix derivation.

    known_client_ids = config.get_client_ids()

    for client_config in config.clients:
        client_id = client_config.client_id

        # The oauth2-proxy client's audiences are planned below, from every service
        # client. Declaring it (Phase 4 of each-cli-command-owns-one-level) must not also
        # plan them here, where it has no scopes and would have every one removed.
        if client_id == config.oauth2_proxy_client:
            continue

        desired_audiences = client_config.desired_audiences(prefix_to_client)

        # Warn about extra_audiences entries that don't map to a managed client_id.
        # This is not an error — oauth2_proxy and other external audiences are valid.
        for audience in client_config.extra_audiences:
            if audience not in known_client_ids:
                logger.warning(
                    "Client %s declares extra_audience '%s' which is not a managed "
                    "client_id in this config — mapper will still be created "
                    "(may be intentional, e.g. oauth2_proxy).",
                    client_id,
                    audience,
                )

        # Warn about unresolvable foreign scope prefixes. A scope that carries its
        # own audience (the broker scope, REQ-0017) needs no owner to derive one.
        self_addressed = {
            client_config.scope_prefix_of(s.name) for s in config.scopes if s.audience
        }
        if client_config.scopes_prefix is not None:
            for prefix in client_config.foreign_scope_prefixes():
                if prefix not in prefix_to_client and prefix not in self_addressed:
                    logger.warning(
                        "Client %s references scope prefix '%s' but no client owns it — "
                        "skipping audience mapper for that prefix.",
                        client_id,
                        prefix,
                    )

        # Current audiences: mappers already on this client (managed by this tool)
        current_audience_map = current.client_audience_mappers.get(client_id, {})
        current_audiences = set(current_audience_map.keys())

        # Add missing mappers
        for audience in desired_audiences - current_audiences:
            plan.audience_mappers_to_add.append(
                AudienceMapperAction(
                    client_id=client_id,
                    audience_client_id=audience,
                    action="add",
                )
            )

        # Remove stale mappers (audience no longer needed)
        for audience in current_audiences - desired_audiences:
            plan.audience_mappers_to_remove.append(
                AudienceMapperAction(
                    client_id=client_id,
                    audience_client_id=audience,
                    action="remove",
                    mapper_id=current_audience_map[audience],
                )
            )

    # -------------------------------------------------------------------------
    # Hardcoded claim mappers
    # -------------------------------------------------------------------------
    # `hardcoded_claims` pins a claim to a fixed string, overriding whatever
    # Keycloak would otherwise emit — `sub` above all, which EDC reads as the
    # participant identity and Keycloak fills with the service account's UUID.
    #
    # Its own loop rather than the one above, because that one skips
    # oauth2_proxy_client: a skip about audiences, which are planned for that
    # client further down. Extending it to claims would quietly refuse a
    # declaration on the one client it applies to.

    for client_config in config.clients:
        client_id = client_config.client_id
        desired_claims = client_config.hardcoded_claims
        current_claims = current.client_claim_mappers.get(client_id, {})

        for claim_name, claim_value in desired_claims.items():
            held = current_claims.get(claim_name)
            if held is None:
                plan.claim_mappers_to_add.append(
                    ClaimMapperAction(
                        client_id=client_id,
                        claim_name=claim_name,
                        claim_value=claim_value,
                        action="add",
                    )
                )
            elif held.value != claim_value:
                plan.claim_mappers_to_update.append(
                    ClaimMapperAction(
                        client_id=client_id,
                        claim_name=claim_name,
                        claim_value=claim_value,
                        action="update",
                        mapper_id=held.mapper_id,
                        current_value=held.value,
                    )
                )

        # A claim no longer declared. `current` reports only this tool's own
        # mappers, so there is nothing else here to remove.
        for claim_name, held in current_claims.items():
            if claim_name not in desired_claims:
                plan.claim_mappers_to_remove.append(
                    ClaimMapperAction(
                        client_id=client_id,
                        claim_name=claim_name,
                        claim_value="",
                        action="remove",
                        mapper_id=held.mapper_id,
                        current_value=held.value,
                    )
                )

    # -------------------------------------------------------------------------
    # Fine-grained admin permissions
    # -------------------------------------------------------------------------
    # What a client's service account may do to the realm's users, scoped to the
    # members of one group. Entirely inert unless a client declares it: with no
    # declaration and nothing already granted, every list below stays empty and
    # the realm flag is left exactly as it is.

    declaring = config.clients_with_admin_permissions()

    if declaring and not current.admin_permissions_enabled:
        plan.admin_permissions_off = True

    desired_by_client: dict[str, dict[str, list[str]]] = {
        client.client_id: {
            grant.path: sorted(set(grant.scopes))
            for grant in client.admin_permissions.groups
        }
        for client in declaring
    }

    for client in declaring:
        for grant in client.admin_permissions.groups:
            scopes = set(grant.scopes)
            # The pair that has to travel together. `manage-members` authorises
            # making the user; `manage-membership` authorises putting them in
            # the group, and `POST /users` with a `groups` entry does both. With
            # only one of them Keycloak accepts the permission and refuses every
            # creation with a 403 — legible only at the far end, as a REC
            # operator unable to complete an approval.
            if "manage-members" in scopes and "manage-membership" not in scopes:
                logger.warning(
                    "Client %s may manage the members of %s but not their membership "
                    "of it — creating a user in that group will be refused. Add "
                    "'manage-membership' unless it is only meant to administer "
                    "members that already exist.",
                    client.client_id,
                    grant.path,
                )

            # The other half-grant, and the one that reads as working: every
            # member call is addressed by the group's id, and the member scopes
            # cannot obtain it. Without `view`, `group-by-path` and
            # `GET /groups/{id}` on the administered group are both 403, so a
            # service resolving its group lazily still provisions and only
            # *finds* nobody — the failure surfaces later, on a re-approval or a
            # retried enablement, rather than on the run that granted this.
            if scopes & GROUP_MEMBER_ADMIN_SCOPES and "view" not in scopes:
                logger.warning(
                    "Client %s may administer the members of %s but cannot resolve the "
                    "group itself — every route to its id is 403 without 'view', and "
                    "every member call is addressed by that id. Add 'view'.",
                    client.client_id,
                    grant.path,
                )

    for client_id, desired_grants in desired_by_client.items():
        granted = current.admin_group_permissions.get(client_id, {})

        for group_path, scopes in desired_grants.items():
            existing = granted.get(group_path)
            if existing is None:
                plan.admin_permissions_to_add.append(
                    AdminPermissionAction(
                        client_id=client_id,
                        group_path=group_path,
                        scopes=scopes,
                        action="add",
                    )
                )
            elif existing.scopes != set(scopes):
                plan.admin_permissions_to_update.append(
                    AdminPermissionAction(
                        client_id=client_id,
                        group_path=group_path,
                        scopes=scopes,
                        action="update",
                        permission_id=existing.permission_id,
                        current_scopes=existing.scopes,
                    )
                )

    # Revocations. Read from what the realm holds rather than from `declaring`,
    # so a client that dropped its `admin_permissions` block entirely — and is
    # therefore not in `declaring` at all — still has its grants taken away.
    for client_id, granted in current.admin_group_permissions.items():
        desired_grants = desired_by_client.get(client_id, {})
        for group_path, existing in granted.items():
            if group_path not in desired_grants:
                plan.admin_permissions_to_remove.append(
                    AdminPermissionAction(
                        client_id=client_id,
                        group_path=group_path,
                        scopes=[],
                        action="remove",
                        permission_id=existing.permission_id,
                        current_scopes=existing.scopes,
                    )
                )

    # -------------------------------------------------------------------------
    # Realm-wide administration (ADR-0007)
    # -------------------------------------------------------------------------
    # Additive: a role the account holds and the declaration does not name is
    # left alone, because nothing here can tell a role this tool granted from
    # one an operator granted by hand. Revocation is a deliberate act.
    #
    # A role this Keycloak does not offer stops the sync before it writes
    # anything, which is the treatment ADR-0002 gives an undeclared scope. The
    # failure it replaces is a realm that syncs clean and answers 403 to the one
    # call the client exists to make.

    declaring_realm_admin = config.clients_with_realm_management_roles()
    if declaring_realm_admin:
        offered = current.available_realm_management_roles
        unknown: dict[str, list[str]] = {}
        for client_config in declaring_realm_admin if offered is not None else []:
            missing_from_keycloak = [
                role
                for role in client_config.realm_management_roles
                if role not in offered
            ]
            if missing_from_keycloak:
                unknown[client_config.client_id] = missing_from_keycloak

        if unknown:
            detail = "; ".join(
                f"{client_id}: {', '.join(roles)}" for client_id, roles in unknown.items()
            )
            raise ValueError(
                f"realm_management_roles names {sum(len(r) for r in unknown.values())} "
                f"role(s) the realm-management client does not have — {detail}. "
                f"Available: {', '.join(sorted(offered or ()))}"
            )

        for client_config in declaring_realm_admin:
            held = current.realm_management_roles.get(client_config.client_id, set())
            missing = [r for r in client_config.realm_management_roles if r not in held]
            if missing:
                plan.realm_management_roles_to_grant.append(
                    RealmManagementRoleAction(
                        client_id=client_config.client_id,
                        roles=missing,
                        held=held,
                    )
                )
            elif (
                current.admin_api_scope_available
                and client_config.client_id in current.clients
                and KeycloakAdminClient.ADMIN_API_SCOPE
                not in current.client_default_scopes.get(client_config.client_id, set())
            ):
                # The roles alone are not enough on 26.8.2+: every Admin API call
                # is a 401 until the token carries this scope.
                plan.admin_api_scope_to_add.append(client_config.client_id)

    # -------------------------------------------------------------------------
    # oauth2_proxy audience mappers
    # -------------------------------------------------------------------------
    # When oauth2_proxy_client is set, ensure the oauth2-proxy Keycloak client
    # has a hardcoded audience mapper for every service client (those with a
    # scopes_prefix). This makes user JWTs carry all service audiences so they
    # pass audience validation on each service without disabling aud checks.
    #
    # The oauth2_proxy client is external (not in config.clients), but
    # fetch_current_state() fetches all Keycloak clients, so its UUID and
    # current mappers are available in `current`.

    if config.oauth2_proxy_client:
        proxy_client_id = config.oauth2_proxy_client
        # Include the proxy client itself so aud:oauth2_proxy is always present.
        desired_proxy_audiences = config.get_service_client_ids() | {proxy_client_id}
        current_proxy_mappers = current.client_audience_mappers.get(proxy_client_id, {})
        current_proxy_audiences = set(current_proxy_mappers.keys())

        for audience in desired_proxy_audiences - current_proxy_audiences:
            plan.audience_mappers_to_add.append(
                AudienceMapperAction(
                    client_id=proxy_client_id,
                    audience_client_id=audience,
                    action="add",
                )
            )

        # Only remove mappers whose target is a managed service client.
        # Leave any other mappers (e.g. self-referential aud:oauth2_proxy) untouched.
        for audience in current_proxy_audiences - desired_proxy_audiences:
            if audience in known_client_ids:
                plan.audience_mappers_to_remove.append(
                    AudienceMapperAction(
                        client_id=proxy_client_id,
                        audience_client_id=audience,
                        action="remove",
                        mapper_id=current_proxy_mappers[audience],
                    )
                )

    return plan


def _scope_needs_update(config: ScopeConfig, current: dict[str, Any]) -> bool:
    """Check if a scope needs to be updated."""
    if config.description != current.get("description", ""):
        return True

    attrs = current.get("attributes", {})
    include_in_token = attrs.get("include.in.token.scope", "true").lower() == "true"
    if config.include_in_token_scope != include_in_token:
        return True

    if config.audience != _scope_audience(current):
        return True

    return False


def _scope_audience(current: dict[str, Any]) -> str | None:
    """The custom audience the scope's own (prefixed) audience mapper adds, if any."""
    for mapper in current.get("protocolMappers") or []:
        if mapper.get("protocolMapper") == "oidc-audience-mapper" and str(
            mapper.get("name", "")
        ).startswith(AUDIENCE_MAPPER_PREFIX):
            return mapper.get("config", {}).get("included.custom.audience")
    return None


def _client_needs_update(
    config: ClientConfig, current: dict[str, Any], login: dict[str, Any] | None = None
) -> bool:
    """Check if a client needs to be updated.

    `login` is what the update would write instead of `config.login_representation()`
    (`hold_back_removals`); a client already holding it needs no update.
    """
    if config.name and config.name != current.get("name", ""):
        return True
    if config.description != current.get("description", ""):
        return True
    if config.service_account_enabled != current.get("serviceAccountsEnabled", False):
        return True
    if config.browser is not None:
        # Only a client that declares browser login has its flows compared: a service
        # client's were never compared, and comparing them now would plan an update of
        # every client a realm import or a hand edit ever touched.
        desired_login = login if login is not None else config.login_representation()
        for key, desired in desired_login.items():
            if key == "attributes":
                have = current.get("attributes") or {}
                for name, value in desired.items():
                    if name == POST_LOGOUT_REDIRECT_URIS:
                        # A `##`-joined list: the same entries in another order match.
                        if set(split_post_logout_uris(have.get(name))) != set(
                            split_post_logout_uris(value)
                        ):
                            return True
                    elif have.get(name) != value:
                        return True
            elif key in ("redirectUris", "webOrigins"):
                if sorted(current.get(key) or []) != sorted(desired):
                    return True
            elif current.get(key, False) != desired:
                return True

    return False


#: The login switches a client update forces off on a client that declares no
#: browser login (`KeycloakAdminClient.update_client`). `publicClient` is forced
#: off too, and turning it off takes a public client's login away just the same.
FORCED_OFF_LOGIN_FLAGS: tuple[str, ...] = (*NO_BROWSER_LOGIN, "publicClient")


def _post_logout_uris_dropped(config: ClientConfig, current: dict[str, Any]) -> list[str]:
    """The sign-out addresses `current` allows that writing `config` would refuse.

    The declared list allows its own entries, and through `+` every redirect URI the
    update writes. An address one of those already allows is not taken away, so a
    hand list the redirect URIs cover is replaced by `+` and nothing is held.
    """
    assert config.browser is not None
    declared = config.browser.post_logout_redirect_uris
    allowed = [uri for uri in declared if uri != "+"]
    if "+" in declared:
        allowed += config.browser.redirect_uris
    have = split_post_logout_uris((current.get("attributes") or {}).get(POST_LOGOUT_REDIRECT_URIS))
    # The realm's own `+` (or an unset attribute) follows its redirect URIs, which the
    # update writes as declared: a redirect URI is not held back either.
    return [
        uri for uri in have
        if uri != "+" and not any(_uri_allows(a, uri) for a in allowed)
    ]


def _uri_allows(allowed: str, uri: str) -> bool:
    """Whether a valid-redirect entry covers `uri`, an entry itself: equal, or under its `*`."""
    if allowed == uri:
        return True
    return allowed.endswith("*") and uri.rstrip("*").startswith(allowed[:-1])


def hold_back_removals(plan: SyncPlan) -> tuple[SyncPlan, HeldBack]:
    """The additive half of a plan, and every removal it leaves out.

    `keycloak sync --additive` runs this once, between `compute_sync_plan` and
    the summary, so every applier downstream — `_apply_admin_permissions`
    included, which walks the plan's lists itself — sees a plan with nothing to
    take away. Guarding each applier instead is how one gets missed.

    Creates and updates stay as they are, with three exceptions, each of which is
    a removal hidden inside an update:

    - a default<->optional move is a remove and an add of the same scope; both
      halves are held back, so the next additive run plans the same pair again
      and writes nothing (the add alone would be re-attempted every run);
    - an admin permission whose declaration drops a scope is written with the
      union of what it grants and what is declared, and not at all when the
      union is what it already grants;
    - a client update on a client that declares no browser login keeps each
      login switch the realm has on, instead of forcing it off;
    - a client update on a browser client keeps each sign-out address the realm
      allows and the declaration does not cover, and is not made at all when that
      leaves nothing to change.

    The input plan is not modified.
    """
    held = HeldBack()

    adds = {
        (a.client_id, a.scope_name): a for a in plan.scope_assignments_to_add
    }
    moved: set[tuple[str, str]] = set()
    for remove in plan.scope_assignments_to_remove:
        add = adds.get((remove.client_id, remove.scope_name))
        if add is not None and add.assignment_type != remove.assignment_type:
            held.scope_moves.append((remove, add))
            moved.add((remove.client_id, remove.scope_name))
        else:
            held.scope_assignments.append(remove)
    assignments_to_add = [
        a for a in plan.scope_assignments_to_add
        if (a.client_id, a.scope_name) not in moved
    ]

    held.audience_mappers = list(plan.audience_mappers_to_remove)
    held.claim_mappers = list(plan.claim_mappers_to_remove)
    held.admin_permissions = list(plan.admin_permissions_to_remove)

    admin_updates: list[AdminPermissionAction] = []
    for action in plan.admin_permissions_to_update:
        granted = set(action.current_scopes or set())
        dropped = sorted(granted - set(action.scopes))
        if not dropped:
            admin_updates.append(action)
            continue
        held.admin_scopes.append((action, dropped))
        union = granted | set(action.scopes)
        if union != granted:
            admin_updates.append(replace(action, scopes=sorted(union)))

    clients_to_update: list[ClientAction] = []
    for action in plan.clients_to_update:
        if action.client.browser is None:
            current = action.current or {}
            on = [flag for flag in FORCED_OFF_LOGIN_FLAGS if current.get(flag) is True]
            if on:
                held.login_flows.append((action.client.client_id, on))
                login = {
                    **action.client.login_representation(),
                    **{flag: True for flag in on},
                }
                action = replace(action, login=login)
        else:
            kept = _post_logout_uris_dropped(action.client, action.current or {})
            if kept:
                held.post_logout_uris.append((action.client.client_id, kept))
                login = action.client.login_representation()
                declared = action.client.browser.post_logout_redirect_uris
                login["attributes"][POST_LOGOUT_REDIRECT_URIS] = join_post_logout_uris(
                    [*declared, *kept]
                )
                if not _client_needs_update(action.client, action.current or {}, login):
                    continue
                action = replace(action, login=login)
        clients_to_update.append(action)

    filtered = replace(
        plan,
        clients_to_update=clients_to_update,
        scope_assignments_to_add=assignments_to_add,
        scope_assignments_to_remove=[],
        audience_mappers_to_remove=[],
        claim_mappers_to_remove=[],
        admin_permissions_to_update=admin_updates,
        admin_permissions_to_remove=[],
        held_back=held,
    )
    return filtered, held


async def apply_sync_plan(
    client: KeycloakAdminClient,
    plan: SyncPlan,
    config: KeycloakConfig,
    current: CurrentState,
    prune: bool = False,
    dry_run: bool = False,
) -> SyncResult:
    """Apply a sync plan to Keycloak.

    Args:
        client: Keycloak admin client
        plan: Computed sync plan
        config: Desired configuration
        current: Current state (for lookups)
        prune: If True, delete orphaned resources
        dry_run: If True, don't actually make changes

    Returns:
        SyncResult with details of what was done
    """
    result = SyncResult()

    # Scope name -> ID
    scope_ids: dict[str, str] = {
        name: data["id"] for name, data in current.scopes.items()
    }

    # client_id -> UUID
    client_uuids: dict[str, str] = {
        client_id: data["id"] for client_id, data in current.clients.items()
    }

    # -------------------------------------------------------------------------
    # 1. Create scopes first (clients may reference them)
    # -------------------------------------------------------------------------

    for action in plan.scopes_to_create:
        scope = action.scope
        if dry_run:
            logger.info("[DRY RUN] Would create scope: %s", scope.name)
            result.scopes_created.append(scope.name)
            continue

        try:
            scope_id = await client.create_client_scope(
                name=scope.name,
                description=scope.description,
                protocol=scope.protocol,
                include_in_token_scope=scope.include_in_token_scope,
            )
            scope_ids[scope.name] = scope_id
            if scope.audience:
                await client.reconcile_scope_audience(scope_id, scope.audience)
            result.scopes_created.append(scope.name)
        except KeycloakConflictError:
            logger.warning("Scope already exists (race condition?): %s", scope.name)
            existing = await client.get_client_scope_by_name(scope.name)
            if existing:
                scope_ids[scope.name] = existing["id"]
        except Exception as e:
            result.errors.append(f"Failed to create scope {scope.name}: {e}")

    # -------------------------------------------------------------------------
    # 2. Update existing scopes
    # -------------------------------------------------------------------------

    for action in plan.scopes_to_update:
        scope = action.scope
        scope_id = scope_ids.get(scope.name) or action.current["id"]

        if dry_run:
            logger.info("[DRY RUN] Would update scope: %s", scope.name)
            result.scopes_updated.append(scope.name)
            continue

        try:
            await client.update_client_scope(
                scope_id=scope_id,
                name=scope.name,
                description=scope.description,
                protocol=scope.protocol,
                include_in_token_scope=scope.include_in_token_scope,
            )
            await client.reconcile_scope_audience(scope_id, scope.audience)
            result.scopes_updated.append(scope.name)
        except Exception as e:
            result.errors.append(f"Failed to update scope {scope.name}: {e}")

    # -------------------------------------------------------------------------
    # 3. Create clients
    # -------------------------------------------------------------------------

    for action in plan.clients_to_create:
        client_config = action.client

        if dry_run:
            logger.info("[DRY RUN] Would create client: %s", client_config.client_id)
            result.clients_created.append(client_config.client_id)
            continue

        try:
            client_uuid, secret = await client.create_client(
                client_id=client_config.client_id,
                name=client_config.name,
                description=client_config.description,
                secret=client_config.secret,
                service_account_enabled=client_config.service_account_enabled,
                login=client_config.login_representation(),
            )
            client_uuids[client_config.client_id] = client_uuid
            result.clients_created.append(client_config.client_id)
            result.client_secrets[client_config.client_id] = secret
        except KeycloakConflictError:
            logger.warning(
                "Client already exists (race condition?): %s", client_config.client_id
            )
            existing = await client.get_client_by_client_id(client_config.client_id)
            if existing:
                client_uuids[client_config.client_id] = existing["id"]
                secret = await client.get_client_secret(existing["id"])
                result.client_secrets[client_config.client_id] = secret
        except Exception as e:
            result.errors.append(
                f"Failed to create client {client_config.client_id}: {e}"
            )

    # -------------------------------------------------------------------------
    # 4. Update existing clients
    # -------------------------------------------------------------------------

    for action in plan.clients_to_update:
        client_config = action.client
        client_uuid = client_uuids.get(client_config.client_id) or action.current["id"]

        if dry_run:
            logger.info("[DRY RUN] Would update client: %s", client_config.client_id)
            result.clients_updated.append(client_config.client_id)
            continue

        try:
            await client.update_client(
                client_uuid=client_uuid,
                client_id=client_config.client_id,
                name=client_config.name,
                description=client_config.description,
                service_account_enabled=client_config.service_account_enabled,
                secret=client_config.secret,
                login=(
                    action.login
                    if action.login is not None
                    else client_config.login_representation()
                ),
            )

            result.clients_updated.append(client_config.client_id)

            secret = await client.get_client_secret(client_uuid)
            result.client_secrets[client_config.client_id] = secret
        except Exception as e:
            result.errors.append(
                f"Failed to update client {client_config.client_id}: {e}"
            )

    # -------------------------------------------------------------------------
    # 5. Remove scope assignments (before adding new ones to handle type changes)
    # -------------------------------------------------------------------------

    for action in plan.scope_assignments_to_remove:
        client_uuid = client_uuids.get(action.client_id)
        scope_id = scope_ids.get(action.scope_name)

        if not client_uuid:
            logger.warning("Client not found for scope removal: %s", action.client_id)
            continue

        if not scope_id:
            all_scopes = await client.list_client_scopes()
            for s in all_scopes:
                if s.get("name") == action.scope_name:
                    scope_id = s["id"]
                    break

        if not scope_id:
            logger.warning("Scope not found for removal: %s", action.scope_name)
            continue

        if dry_run:
            logger.info(
                "[DRY RUN] Would remove %s scope %s from %s",
                action.assignment_type,
                action.scope_name,
                action.client_id,
            )
            result.scope_assignments_removed.append(
                (action.client_id, action.scope_name, action.assignment_type)
            )
            continue

        try:
            if action.assignment_type == "default":
                await client.remove_client_default_scope(client_uuid, scope_id)
            else:
                await client.remove_client_optional_scope(client_uuid, scope_id)

            result.scope_assignments_removed.append(
                (action.client_id, action.scope_name, action.assignment_type)
            )
        except KeycloakNotFoundError:
            pass
        except Exception as e:
            result.errors.append(
                f"Failed to remove {action.assignment_type} scope {action.scope_name} "
                f"from {action.client_id}: {e}"
            )

    # -------------------------------------------------------------------------
    # 6. Add scope assignments
    # -------------------------------------------------------------------------

    # Refresh scope_ids to include any builtin scopes we might need
    all_scopes = await client.list_client_scopes()
    for s in all_scopes:
        name = s.get("name")
        if name and name not in scope_ids:
            scope_ids[name] = s["id"]

    for action in plan.scope_assignments_to_add:
        client_uuid = client_uuids.get(action.client_id)
        scope_id = scope_ids.get(action.scope_name)

        if not client_uuid:
            logger.warning(
                "Client not found for scope assignment: %s", action.client_id
            )
            continue

        if not scope_id:
            logger.warning("Scope not found for assignment: %s", action.scope_name)
            result.errors.append(f"Scope not found: {action.scope_name}")
            continue

        if dry_run:
            logger.info(
                "[DRY RUN] Would add %s scope %s to %s",
                action.assignment_type,
                action.scope_name,
                action.client_id,
            )
            result.scope_assignments_added.append(
                (action.client_id, action.scope_name, action.assignment_type)
            )
            continue

        try:
            if action.assignment_type == "default":
                await client.add_client_default_scope(client_uuid, scope_id)
            else:
                await client.add_client_optional_scope(client_uuid, scope_id)

            result.scope_assignments_added.append(
                (action.client_id, action.scope_name, action.assignment_type)
            )
        except Exception as e:
            result.errors.append(
                f"Failed to add {action.assignment_type} scope {action.scope_name} "
                f"to {action.client_id}: {e}"
            )

    # -------------------------------------------------------------------------
    # 7. Add audience mappers
    # -------------------------------------------------------------------------

    for action in plan.audience_mappers_to_add:
        client_uuid = client_uuids.get(action.client_id)

        if not client_uuid:
            logger.warning("Client not found for audience mapper: %s", action.client_id)
            continue

        if dry_run:
            logger.info(
                "[DRY RUN] Would add audience mapper %s -> aud:%s",
                action.client_id,
                action.audience_client_id,
            )
            result.audience_mappers_added.append(
                (action.client_id, action.audience_client_id)
            )
            continue

        try:
            await client.create_audience_mapper(
                client_uuid=client_uuid,
                audience_client_id=action.audience_client_id,
            )
            result.audience_mappers_added.append(
                (action.client_id, action.audience_client_id)
            )
        except Exception as e:
            result.errors.append(
                f"Failed to add audience mapper {action.audience_client_id} "
                f"to {action.client_id}: {e}"
            )

    # -------------------------------------------------------------------------
    # 8. Remove stale audience mappers
    # -------------------------------------------------------------------------

    for action in plan.audience_mappers_to_remove:
        client_uuid = client_uuids.get(action.client_id)

        if not client_uuid:
            logger.warning(
                "Client not found for audience mapper removal: %s", action.client_id
            )
            continue

        if not action.mapper_id:
            logger.warning(
                "No mapper_id for removal of aud:%s on %s — skipping",
                action.audience_client_id,
                action.client_id,
            )
            continue

        if dry_run:
            logger.info(
                "[DRY RUN] Would remove audience mapper %s -> aud:%s",
                action.client_id,
                action.audience_client_id,
            )
            result.audience_mappers_removed.append(
                (action.client_id, action.audience_client_id)
            )
            continue

        try:
            await client.delete_protocol_mapper(
                client_uuid=client_uuid,
                mapper_id=action.mapper_id,
            )
            result.audience_mappers_removed.append(
                (action.client_id, action.audience_client_id)
            )
        except KeycloakNotFoundError:
            pass  # Already gone
        except Exception as e:
            result.errors.append(
                f"Failed to remove audience mapper {action.audience_client_id} "
                f"from {action.client_id}: {e}"
            )

    # -------------------------------------------------------------------------
    # 9. Reconcile hardcoded claim mappers
    # -------------------------------------------------------------------------
    # After the clients exist, so a client created moments ago in step 3 has its
    # uuid in `client_uuids` and gets the claims it was declared with.

    for action in plan.claim_mappers_to_add:
        client_uuid = client_uuids.get(action.client_id)

        if not client_uuid:
            logger.warning("Client not found for claim mapper: %s", action.client_id)
            continue

        if dry_run:
            logger.info(
                "[DRY RUN] Would add claim mapper %s -> %s=%s",
                action.client_id,
                action.claim_name,
                action.claim_value,
            )
            result.claim_mappers_added.append((action.client_id, action.claim_name))
            continue

        try:
            await client.create_hardcoded_claim_mapper(
                client_uuid=client_uuid,
                claim_name=action.claim_name,
                claim_value=action.claim_value,
            )
            result.claim_mappers_added.append((action.client_id, action.claim_name))
        except Exception as e:
            result.errors.append(
                f"Failed to add claim mapper {action.claim_name} "
                f"to {action.client_id}: {e}"
            )

    for action in plan.claim_mappers_to_update:
        client_uuid = client_uuids.get(action.client_id)

        if not client_uuid or not action.mapper_id:
            logger.warning(
                "Cannot update claim mapper %s on %s — no client or mapper id",
                action.claim_name,
                action.client_id,
            )
            continue

        if dry_run:
            logger.info(
                "[DRY RUN] Would change claim mapper %s -> %s: %s -> %s",
                action.client_id,
                action.claim_name,
                action.current_value,
                action.claim_value,
            )
            result.claim_mappers_updated.append((action.client_id, action.claim_name))
            continue

        try:
            await client.update_hardcoded_claim_mapper(
                client_uuid=client_uuid,
                mapper_id=action.mapper_id,
                claim_name=action.claim_name,
                claim_value=action.claim_value,
            )
            result.claim_mappers_updated.append((action.client_id, action.claim_name))
        except Exception as e:
            result.errors.append(
                f"Failed to change claim mapper {action.claim_name} "
                f"on {action.client_id}: {e}"
            )

    for action in plan.claim_mappers_to_remove:
        client_uuid = client_uuids.get(action.client_id)

        if not client_uuid:
            logger.warning(
                "Client not found for claim mapper removal: %s", action.client_id
            )
            continue

        if not action.mapper_id:
            logger.warning(
                "No mapper_id for removal of claim %s on %s — skipping",
                action.claim_name,
                action.client_id,
            )
            continue

        if dry_run:
            logger.info(
                "[DRY RUN] Would remove claim mapper %s -> %s",
                action.client_id,
                action.claim_name,
            )
            result.claim_mappers_removed.append((action.client_id, action.claim_name))
            continue

        try:
            await client.delete_protocol_mapper(
                client_uuid=client_uuid,
                mapper_id=action.mapper_id,
            )
            result.claim_mappers_removed.append((action.client_id, action.claim_name))
        except KeycloakNotFoundError:
            pass  # Already gone
        except Exception as e:
            result.errors.append(
                f"Failed to remove claim mapper {action.claim_name} "
                f"from {action.client_id}: {e}"
            )

    # -------------------------------------------------------------------------
    # 10. Fine-grained admin permissions
    # -------------------------------------------------------------------------
    # After the clients exist, because a permission names the client's service
    # account through a policy that needs its uuid — and before pruning, so a
    # revocation lands whether or not --prune was passed.

    await _apply_admin_permissions(
        client=client,
        plan=plan,
        current=current,
        client_uuids=client_uuids,
        result=result,
        dry_run=dry_run,
    )

    # -------------------------------------------------------------------------
    # 9b. Realm-wide administration
    # -------------------------------------------------------------------------
    # After the clients exist, because the roles are assigned to a service
    # account that does not exist until its client does — a client this run
    # created has no entry in `current` and every declared role reads as
    # missing, which is correct.

    for rm_action in plan.realm_management_roles_to_grant:
        if dry_run:
            logger.info(
                "[DRY RUN] Would grant %s realm-management roles: %s",
                rm_action.client_id,
                ", ".join(rm_action.roles),
            )
            result.realm_management_roles_granted.extend(
                (rm_action.client_id, role) for role in rm_action.roles
            )
            continue

        client_uuid = client_uuids.get(rm_action.client_id)
        if not client_uuid:
            existing = await client.get_client_by_client_id(rm_action.client_id)
            client_uuid = existing["id"] if existing else None
        if not client_uuid:
            result.errors.append(
                f"Cannot grant realm administration to {rm_action.client_id}: "
                f"client not found after sync"
            )
            continue

        try:
            # Without the audience mapper the role mappings never reach the
            # token: `resource_access` comes back empty and every Admin API call
            # is a 403 with the roles plainly assigned in the console.
            await client.ensure_realm_management_audience_mapper(client_uuid)
            # Keycloak 26.8.2+: without it every Admin API call is a 401.
            await client.ensure_admin_api_scope(client_uuid)
            await client.assign_realm_management_roles(
                client_uuid, list(rm_action.roles)
            )
            result.realm_management_roles_granted.extend(
                (rm_action.client_id, role) for role in rm_action.roles
            )
        except Exception as e:
            result.errors.append(
                f"Failed to grant realm-management roles to "
                f"{rm_action.client_id}: {e}"
            )

    for scope_client_id in plan.admin_api_scope_to_add:
        if dry_run:
            logger.info(
                "[DRY RUN] Would add %s to %s",
                KeycloakAdminClient.ADMIN_API_SCOPE,
                scope_client_id,
            )
            result.admin_api_scope_added.append(scope_client_id)
            continue
        try:
            existing = await client.get_client_by_client_id(scope_client_id)
            if not existing:
                result.errors.append(
                    f"Cannot add {KeycloakAdminClient.ADMIN_API_SCOPE} to "
                    f"{scope_client_id}: client not found"
                )
                continue
            await client.ensure_admin_api_scope(existing["id"])
            result.admin_api_scope_added.append(scope_client_id)
        except Exception as e:
            result.errors.append(
                f"Failed to add {KeycloakAdminClient.ADMIN_API_SCOPE} to "
                f"{scope_client_id}: {e}"
            )

    # -------------------------------------------------------------------------
    # 11. Delete orphans (if --prune)
    # -------------------------------------------------------------------------

    if prune:
        # **Reported as an orphan, and still never deleted.** A client this
        # configuration *depends on* without declaring is exactly what
        # `oauth2_proxy` is: `oauth2_proxy_client` drives the realm claim scopes
        # and the audience mapper every browser session needs, and `celine-cli`
        # names it under `extra_audiences`, while `clients:` leaves it alone
        # because the proxy's own client is the proxy's to configure.
        #
        # `TestOrphanClients` pins that it appears in the report, and that stays
        # true — the report is the review surface and hiding it would be worse.
        # What is guarded is the **deletion**, because the report's own remedy
        # would have taken the platform's entire browser login path with it:
        # Caddy forward_auths to oauth2-proxy on every authenticated route.
        #
        # That test's docstring says `managed_prefix` guards this in practice.
        # It does not: `keycloak sync` exposes no flag for it, so every CLI run
        # computes orphans with `managed_prefix=None`. Measured on demo3,
        # 2026-09-12 — `oauth2_proxy` stood in the orphan list of a three-file
        # posture-B sync with nothing to guard it.
        protected = {config.oauth2_proxy_client} | {
            audience
            for client_config in config.clients
            for audience in (client_config.extra_audiences or [])
        }
        protected.discard(None)

        for client_id in plan.orphan_clients:
            if client_id in protected:
                logger.warning(
                    "Refusing to prune client %r: this configuration depends on "
                    "it (oauth2_proxy_client or an extra_audience) without "
                    "declaring it. Remove that reference first if it is really "
                    "meant to go.",
                    client_id,
                )
                continue

            client_uuid = client_uuids.get(client_id)
            if not client_uuid:
                continue

            if dry_run:
                logger.info("[DRY RUN] Would delete orphan client: %s", client_id)
                result.clients_deleted.append(client_id)
                continue

            try:
                await client.delete_client(client_uuid)
                result.clients_deleted.append(client_id)
            except Exception as e:
                result.errors.append(f"Failed to delete client {client_id}: {e}")

        for scope_name in plan.orphan_scopes:
            scope_id = scope_ids.get(scope_name)
            if not scope_id:
                continue

            if dry_run:
                logger.info("[DRY RUN] Would delete orphan scope: %s", scope_name)
                result.scopes_deleted.append(scope_name)
                continue

            try:
                await client.delete_client_scope(scope_id)
                result.scopes_deleted.append(scope_name)
            except Exception as e:
                result.errors.append(f"Failed to delete scope {scope_name}: {e}")

    return result


#: Why a sync with admin_permissions declared grants nothing on this realm.
ADMIN_PERMISSIONS_OFF = (
    "admin_permissions are declared but fine-grained admin permissions are off on "
    "the realm; run `celine-policies keycloak bootstrap` first (platform.yaml owns "
    "adminPermissionsEnabled)"
)


async def _apply_admin_permissions(
    client: KeycloakAdminClient,
    plan: SyncPlan,
    current: CurrentState,
    client_uuids: dict[str, str],
    result: SyncResult,
    dry_run: bool,
) -> None:
    """Converge the fine-grained admin permissions.

    Returns immediately when the plan has none, which is the case for every
    declaration that does not use the feature — so a realm that has never heard
    of admin permissions is not even asked about them here.

    Order matters within this step: groups first, then the policy that names
    the client, then the permissions themselves. The realm flag is not this
    step's to set: `keycloak bootstrap` owns it, and a realm without it gets an
    error naming that command and no grant at all.
    """
    actions = (
        plan.admin_permissions_to_add
        + plan.admin_permissions_to_update
        + plan.admin_permissions_to_remove
    )
    if not plan.admin_permissions_off and not actions:
        return

    if plan.admin_permissions_off:
        result.errors.append(ADMIN_PERMISSIONS_OFF)
        return

    if dry_run:
        for action in plan.admin_permissions_to_add:
            logger.info(
                "[DRY RUN] Would grant %s -> %s (%s)",
                action.client_id,
                action.group_path,
                ", ".join(action.scopes),
            )
            result.admin_permissions_granted.append(
                (action.client_id, action.group_path)
            )
        for action in plan.admin_permissions_to_update:
            result.admin_permissions_changed.append(
                (action.client_id, action.group_path)
            )
        for action in plan.admin_permissions_to_remove:
            result.admin_permissions_revoked.append(
                (action.client_id, action.group_path)
            )
        return

    ap_uuid = current.admin_permissions_client_uuid
    if not ap_uuid:
        result.errors.append(ADMIN_PERMISSIONS_OFF)
        return

    # Revocations first: a permission being dropped may name a group that a
    # later grant renames or reuses.
    for action in plan.admin_permissions_to_remove:
        try:
            await client.delete_admin_permission(ap_uuid, action.permission_id)
            result.admin_permissions_revoked.append(
                (action.client_id, action.group_path)
            )
        except KeycloakNotFoundError:
            pass  # Already gone
        except Exception as e:
            result.errors.append(
                f"Failed to revoke admin permission {action.client_id} -> "
                f"{action.group_path}: {e}"
            )

    # One policy per client, created once and reused by every grant it holds.
    policy_ids: dict[str, str] = {}

    for action in plan.admin_permissions_to_add + plan.admin_permissions_to_update:
        client_uuid = client_uuids.get(action.client_id)
        if not client_uuid:
            result.errors.append(
                f"Client {action.client_id} not found — cannot grant it admin "
                f"permissions on {action.group_path}"
            )
            continue

        try:
            group_id, created = await client.ensure_group(action.group_path)
            if created:
                logger.info(
                    "Created group %s so %s has something to administer",
                    action.group_path,
                    action.client_id,
                )

            policy_id = policy_ids.get(action.client_id)
            if policy_id is None:
                policy_id = await client.ensure_admin_client_policy(
                    ap_uuid, action.client_id, client_uuid
                )
                policy_ids[action.client_id] = policy_id

            if action.action == "add":
                await client.create_group_admin_permission(
                    ap_uuid=ap_uuid,
                    client_id=action.client_id,
                    group_path=action.group_path,
                    group_id=group_id,
                    scopes=action.scopes,
                    policy_id=policy_id,
                )
                result.admin_permissions_granted.append(
                    (action.client_id, action.group_path)
                )
            else:
                await client.update_group_admin_permission(
                    ap_uuid=ap_uuid,
                    permission_id=action.permission_id,
                    client_id=action.client_id,
                    group_path=action.group_path,
                    group_id=group_id,
                    scopes=action.scopes,
                    policy_id=policy_id,
                )
                result.admin_permissions_changed.append(
                    (action.client_id, action.group_path)
                )
        except Exception as e:
            result.errors.append(
                f"Failed to grant {action.client_id} admin permissions on "
                f"{action.group_path}: {e}"
            )


def write_secrets_file(
    path: Path,
    result: SyncResult,
    realm: str,
) -> None:
    """Record this run's client secrets in the store, keeping the rest.

    `result.client_secrets` only holds the clients this run created or updated, so
    a writer that rewrote the file would leave the realm's other credentials —
    `celine-admin-cli` among them — deleted. Merging is what makes the file the
    store the CLI reads back rather than a log of the last run.

    Args:
        path: Output path for secrets file
        result: Sync result containing secrets
        realm: The realm this run wrote to
    """
    merge_secrets_file(
        path,
        realm,
        {
            client_id: {
                "client_id": client_id,
                "secret": secret,
                "created": client_id in result.clients_created,
                "updated": client_id in result.clients_updated,
            }
            for client_id, secret in result.client_secrets.items()
        },
    )
