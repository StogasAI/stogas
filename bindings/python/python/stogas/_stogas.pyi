from typing import Any, Literal, final

__all__ = [
    "EvidenceSnapshot",
    "EvidenceVerifier",
    "StreamContent",
    "Transport",
    "VerificationError",
    "VerifiedBoot",
    "request_digest",
    "response_digest",
]

class VerificationError(ValueError):
    """A failed verification. `code` is the stable reason that every binding shares."""

    code: str

@final
class Transport:
    """A managed transport whose `base_url` an OpenAI client uses, and `anthropic_base_url` an
    Anthropic client."""

    def __new__(
        cls,
        *,
        environment: str = "prod",
        security: Literal["tls", "e2ee"] = "tls",
        key_exchange: Literal[
            "secp384r1mlkem1024",
            "mlkem1024",
            "mlkem1024-p384",
            "mlkem1024-x448-sntrup1277",
        ]
        | None = None,
        connections: int = 1,
        base_url: str | None = None,
        proxy: str | None = None,
        onion: bool = False,
        encryption_keys: dict[str, str] | None = None,
        requirements: dict[str, Any] | None = None,
        workload_identity: dict[str, str] | None = None,
    ) -> Transport:
        """`connections` is how many connections, or E2EE sessions, share the requests. Each stays
        on the gateway that it reached, so more of them spread a heavy load over more gateways. It
        is no limit: the transport opens further connections by itself when requests need them.
        `requirements` are requirements of your own that every gateway's hardware report must
        meet, on top of what signed evidence requires. `workload_identity` signs the transport in
        as a workload: `api_key_id` names the API key that trusts it, and `identity_token_file` is
        a file with the platform's token. Without a file, the token comes from the variable
        `STOGAS_IDENTITY_TOKEN`, or from GitHub Actions for `audience`. The transport then sends
        the workload's access token with every request, in place of the API key that the client
        sends, and renews it."""
    @property
    def base_url(self) -> str: ...
    @property
    def anthropic_base_url(self) -> str:
        """`base_url` without `/v1`, which Anthropic's clients add themselves."""
    def refresh_evidence(self) -> bool:
        """Refresh the evidence now, and return whether it changed."""
    def close(self) -> None: ...
    def __enter__(self) -> Transport: ...
    def __exit__(self, *_exception: object) -> None: ...

@final
class EvidenceVerifier:
    def __new__(
        cls,
        *,
        environment: str = "prod",
        root: dict[str, Any] | None = None,
        requirements: dict[str, Any] | None = None,
    ) -> EvidenceVerifier:
        """Without `root`, trusts the compiled Stogas root. A `root` is a root document, as an
        environment's root file gives it. `requirements` are requirements of your own that every
        gateway's hardware report must meet, on top of what signed evidence requires."""
    def refresh(self, evidence: bytes) -> EvidenceSnapshot: ...
    def verify_evidence_archive(self, evidence: bytes) -> bytes:
        """Authenticate archived evidence without installing it as current permission. Returns
        JSON."""
    def verify_boot_archive(self, archive: bytes, evidence: bytes) -> VerifiedBoot:
        """Appraise a boot at its authenticated log time. This grants no live authorization."""

@final
class EvidenceSnapshot:
    def summary(self) -> bytes:
        """The verified evidence's summary, as JSON."""
    def require_current_keys(self) -> None: ...
    def verify_logged_boot(self, archive: bytes) -> VerifiedBoot:
        """Appraise a boot's public file against this evidence. The evidence hosts serve it as
        `/ledger/boots/<boot_sha512>.json`."""

@final
class VerifiedBoot:
    def summary(self) -> bytes:
        """The verified boot's summary, as JSON."""
    def verify_receipt(
        self,
        document: bytes,
        request_digest: bytes | None = None,
        response_digest: bytes | None = None,
    ) -> bytes:
        """Verify a final Stogas metadata object, salts included, against digests from
        `request_digest`, `response_digest` and `StreamContent.digest`. A side without a digest
        stays unchecked. Returns the verified receipt as JSON."""
    def verify_stream(self, request_digest: bytes, stream: bytes) -> bytes:
        """Verify a complete saved stream, keepalives and its receipt included, against the
        request's digest. Returns JSON."""
    def verify_response(self, request_digest: bytes, response_body: bytes) -> bytes:
        """Verify a buffered response containing its final Stogas metadata object. Returns
        JSON."""

@final
class StreamContent:
    """A stream's events, read into the response that its receipt signs."""

    def __new__(cls) -> StreamContent: ...
    def push(self, event: bytes) -> None:
        """Read one complete event as it was sent. After an error every later call fails."""
    def digest(self) -> bytes:
        """The digest of the response that the complete stream carries, for
        `VerifiedBoot.verify_receipt`: 64 bytes, or 128 for a Responses stream, whose events have
        a digest of their own. Every later call fails."""

def request_digest(body: bytes) -> bytes:
    """SHA-512 of the request body's RFC 8785 form without the top-level `encryption_keys`."""

def response_digest(body: bytes) -> bytes:
    """SHA-512 of a buffered response body's RFC 8785 form without the top-level `stogas`
    object."""
