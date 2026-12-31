"""The software supply chain and "are we affected?" (TRM-06, TRM-07, TRM-08, TRM-10)."""

from datetime import UTC, datetime
from typing import Annotated, Any

from fastapi import APIRouter, Depends, Query, Request, Response
from starlette.concurrency import run_in_threadpool

from trustgrid.api.deps import DbSession, require_permission
from trustgrid.api.locks import bulk_write_lock
from trustgrid.api.schemas import ErrorResponse
from trustgrid.api.schemas_supply import (
    AdvisorySeverity,
    Ecosystem,
    ManifestKind,
    ManifestProblem,
    ManifestReport,
    RevocationPlan,
    SupplyAffected,
    SupplyFinding,
    SupplyFindingPage,
    SupplyPackage,
    SupplyProject,
    SupplyProjectDetail,
    SupplyProjectList,
    VendorAffected,
)
from trustgrid.api.uploads import read_limited
from trustgrid.audit.recorder import record
from trustgrid.auth.permissions import Permission
from trustgrid.auth.service import AuthContext
from trustgrid.core.errors import UnsupportedMediaTypeError
from trustgrid.supply.parsers import parse_manifest
from trustgrid.supply.service import SupplyService, tidy_names
from trustgrid.supply.service import delete_project as delete_project_and_packages
from trustgrid.trustmap import affected, revocation

router = APIRouter(prefix="/supply", tags=["supply chain"])
trust_router = APIRouter(prefix="/trust", tags=["trust"])
Reader = Annotated[AuthContext, Depends(require_permission(Permission.SUPPLY_READ))]
Writer = Annotated[AuthContext, Depends(require_permission(Permission.IMPORTS_WRITE))]
Purger = Annotated[AuthContext, Depends(require_permission(Permission.DATASETS_PURGE))]
_ERRORS: dict[int | str, dict[str, Any]] = {
    401: {"model": ErrorResponse, "description": "Authentication required"},
    403: {"model": ErrorResponse, "description": "Not allowed for your role"},
}
_ONE = {**_ERRORS, 404: {"model": ErrorResponse, "description": "No such project"}}
_TYPES = ("text/plain", "application/json")
_BODY_DOC: dict[str, Any] = {
    "requestBody": {
        "required": True,
        "content": {t: {"schema": {"type": "string", "format": "binary"}} for t in _TYPES},
    }
}
Vendor = Annotated[str, Query(min_length=1, max_length=255, description="Any case")]


@router.get(
    "/projects",
    summary="Applications whose dependencies are known",
    operation_id="list_supply_projects",
    response_model=SupplyProjectList,
    responses=_ERRORS,
)
def list_projects(request: Request, _: Reader, session: DbSession) -> SupplyProjectList:
    found = SupplyService(session, request.app.state.settings).projects()
    return SupplyProjectList.model_validate(found, from_attributes=True)


@router.post(
    "/projects",
    status_code=201,
    summary="Send in a manifest, lockfile or SBOM",
    operation_id="import_manifest",
    response_model=ManifestReport,
    openapi_extra=_BODY_DOC,
    responses={
        **_ERRORS,
        413: {"model": ErrorResponse, "description": "File too large"},
        415: {"model": ErrorResponse, "description": "Not a text or JSON file"},
    },
)
async def import_manifest(
    request: Request,
    auth: Writer,
    session: DbSession,
    name: Annotated[str, Query(min_length=1, max_length=120, description="The application")],
    filename: Annotated[str, Query(min_length=1, max_length=120)],
    kind: Annotated[ManifestKind | None, Query(description="Left out: worked out")] = None,
    owner: Annotated[str | None, Query(max_length=255)] = None,
) -> ManifestReport:
    if request.headers.get("content-type", "").split(";")[0].strip().lower() not in _TYPES:
        raise UnsupportedMediaTypeError("Send the file as text/plain or application/json")
    name, filename, owner = tidy_names(name, filename, owner)
    settings = request.app.state.settings
    data = await read_limited(request, settings.import_max_bytes)

    def work() -> ManifestReport:
        manifest = parse_manifest(data, filename, kind)  # before the lock: it can take a moment
        with bulk_write_lock:
            saved = SupplyService(session, settings).save(
                manifest, name=name, filename=filename, owner=owner, now=datetime.now(UTC)
            )
            record(
                session,
                "supply.project_imported",
                target_type="supply_project",
                target_id=saved.project.id,
                after={
                    "name": name,
                    "manifest": filename,
                    "kind": manifest.kind,
                    "packages": saved.project.packages,
                    "problems": len(saved.problems),
                    "replaced": saved.replaced,
                },
            )
            session.commit()
        return ManifestReport.model_validate(saved, from_attributes=True)

    return await run_in_threadpool(work)


@router.get(
    "/projects/{project_id}",
    summary="One application: its packages and what is wrong with them",
    operation_id="get_supply_project",
    response_model=SupplyProjectDetail,
    responses=_ONE,
)
def get_project(
    request: Request, _: Reader, session: DbSession, project_id: str
) -> SupplyProjectDetail:
    project, packages, findings = SupplyService(session, request.app.state.settings).project(
        project_id
    )
    return SupplyProjectDetail(
        **SupplyProject.model_validate(project, from_attributes=True).model_dump(),
        problems=[ManifestProblem.model_validate(p) for p in project.problems],
        items=[SupplyPackage.model_validate(p, from_attributes=True) for p in packages],
        project_findings=[SupplyFinding.model_validate(f, from_attributes=True) for f in findings],
    )


@router.delete(
    "/projects/{project_id}",
    status_code=204,
    summary="Forget an application's dependencies",
    operation_id="delete_supply_project",
    response_model=None,
    responses=_ONE,
)
def delete_project(_: Purger, session: DbSession, project_id: str) -> None:
    with bulk_write_lock:
        before = delete_project_and_packages(session, project_id)
        record(
            session,
            "supply.project_deleted",
            target_type="supply_project",
            target_id=project_id,
            before=before,
        )
        session.commit()


@router.get(
    "/findings",
    summary="Vulnerable and malicious packages in use",
    operation_id="list_supply_findings",
    response_model=SupplyFindingPage,
    responses=_ERRORS,
)
def list_findings(
    request: Request,
    _: Reader,
    session: DbSession,
    severity: Annotated[AdvisorySeverity | None, Query(description="This or worse")] = None,
    q: Annotated[str | None, Query(max_length=120, description="Package, project, id")] = None,
    page: Annotated[int, Query(ge=1)] = 1,
    page_size: Annotated[int, Query(ge=1, le=200)] = 25,
) -> SupplyFindingPage:
    service = SupplyService(session, request.app.state.settings)
    found, by_severity = service.findings(severity=severity, q=q)
    start = (page - 1) * page_size
    return SupplyFindingPage(
        items=[
            SupplyFinding.model_validate(f, from_attributes=True)
            for f in found[start : start + page_size]
        ],
        total=len(found),
        page=page,
        page_size=page_size,
        by_severity=by_severity,
        advisory_problems=service.advisory_problems,
    )


@router.get(
    "/affected",
    summary="Do we use this package, or anything with this CVE?",
    description="Give `package` (with an optional `version` and `ecosystem`) or `advisory`.",
    operation_id="supply_affected",
    response_model=SupplyAffected,
    responses=_ERRORS,
)
def supply_affected(
    request: Request,
    _: Reader,
    session: DbSession,
    package: Annotated[str | None, Query(min_length=1, max_length=214)] = None,
    version: Annotated[str | None, Query(min_length=1, max_length=64)] = None,
    ecosystem: Annotated[Ecosystem | None, Query()] = None,
    advisory: Annotated[str | None, Query(min_length=1, max_length=64)] = None,
) -> SupplyAffected:
    answer = SupplyService(session, request.app.state.settings).affected(
        package=package, version=version, ecosystem=ecosystem, advisory=advisory
    )
    return SupplyAffected.model_validate(answer, from_attributes=True)


@trust_router.get(
    "/affected",
    summary="Do we use this vendor?",
    operation_id="vendor_affected",
    response_model=VendorAffected,
    responses=_ERRORS,
)
def vendor_affected(
    request: Request, _: Reader, session: DbSession, vendor: Vendor
) -> VendorAffected:
    answer = affected.vendor_affected(
        session, request.app.state.settings, vendor, datetime.now(UTC)
    )
    return VendorAffected.model_validate(answer, from_attributes=True)


@trust_router.get(
    "/revocation-plan",
    summary="Who does what, in which order, to cut a vendor off",
    operation_id="revocation_plan",
    response_model=RevocationPlan,
    responses=_ERRORS,
)
def revocation_plan(
    request: Request, _: Reader, session: DbSession, vendor: Vendor
) -> RevocationPlan:
    plan = revocation.revocation_plan(
        session, request.app.state.settings, vendor, datetime.now(UTC)
    )
    return RevocationPlan.model_validate(plan, from_attributes=True)


@trust_router.get(
    "/revocation-plan/export",
    summary="The same plan as a Markdown runbook",
    operation_id="export_revocation_plan",
    response_class=Response,
    responses={**_ERRORS, 200: {"content": {"text/markdown": {}}, "description": "The runbook"}},
)
def export_revocation_plan(
    request: Request, _: Reader, session: DbSession, vendor: Vendor
) -> Response:
    plan = revocation.revocation_plan(
        session, request.app.state.settings, vendor, datetime.now(UTC)
    )
    return Response(
        revocation.plan_markdown(plan),
        media_type="text/markdown",
        headers={
            "Content-Disposition": f'attachment; filename="{revocation.plan_filename(plan)}"',
            "X-Content-Type-Options": "nosniff",
        },
    )
