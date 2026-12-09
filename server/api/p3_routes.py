"""P3 API routes: Ed25519 signed cloud-to-device command channel."""

from fastapi import APIRouter, HTTPException
from pydantic import BaseModel, Field

from server.auth.signed_commands import SignedCommand, SignedCommandAuthority


class SignCommandRequest(BaseModel):
    action: str = Field(min_length=1)
    target_package: str = Field(min_length=3)
    response_mode: str = Field(default="CONTAIN")
    ttl_seconds: int = Field(default=120, ge=5, le=3600)


class SignedCommandPayload(BaseModel):
    action: str
    target_package: str
    response_mode: str
    nonce: str
    exp_ts: int
    signature_b64: str


class VerifyCommandResponse(BaseModel):
    valid: bool
    reason: str


def create_p3_router(*, authority: SignedCommandAuthority | None = None) -> APIRouter:
    router = APIRouter(prefix="/commands", tags=["p3"])
    auth = authority or SignedCommandAuthority()

    @router.get("/public-key")
    async def get_public_key() -> dict[str, str]:
        return {"algorithm": "Ed25519", "spki_b64": auth.public_key_spki_b64()}

    @router.post("/sign", response_model=SignedCommandPayload)
    async def sign_command(req: SignCommandRequest) -> SignedCommandPayload:
        try:
            cmd = auth.sign_command(
                action=req.action,
                target_package=req.target_package,
                response_mode=req.response_mode,
                ttl_seconds=req.ttl_seconds,
            )
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
        return SignedCommandPayload(
            action=cmd.action,
            target_package=cmd.target_package,
            response_mode=cmd.response_mode,
            nonce=cmd.nonce,
            exp_ts=cmd.exp_ts,
            signature_b64=cmd.signature_b64,
        )

    @router.post("/verify", response_model=VerifyCommandResponse)
    async def verify_command(payload: SignedCommandPayload) -> VerifyCommandResponse:
        cmd = SignedCommand(
            action=payload.action,
            target_package=payload.target_package,
            response_mode=payload.response_mode,
            nonce=payload.nonce,
            exp_ts=payload.exp_ts,
            signature_b64=payload.signature_b64,
        )
        valid, reason = auth.verify_command(cmd)
        return VerifyCommandResponse(valid=valid, reason=reason)

    return router

