"""Python client for the Arbor gRPC service.

Submit entries, follow their proof jobs, and fetch owner receipts and stored proofs. Receipts
and proofs come back as the service sends them; verify them yourself (``@arbor/verify`` in
JavaScript, ``arbor verify`` on the command line) against keys you trust, not against this
connection.

    from arbor_client import ArborClient

    with ArborClient("arbor.example.com:443", ca="ca.pem", token=os.environ["ARBOR_TOKEN"]) as arbor:
        job_id = arbor.submit([b"entry one", b"entry two"])
        job = arbor.wait(job_id)
        receipt = arbor.receipt(job_id, 0)
"""

from __future__ import annotations

import json
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Iterable, Optional, Union

import grpc

from . import arbor_pb2 as pb
from .arbor_pb2_grpc import ArborStub

__all__ = ["ArborClient", "ArborError", "Covering", "Job", "Receipt", "StoredProof", "TreeState", "pb"]

#: Most entries one submit may carry; the service enforces its own limit too.
SUBMIT_ENTRIES_MAX = 4096
#: Default deadline for one RPC, in seconds.
RPC_TIMEOUT_S = 30.0
#: Default bound on how long ``wait`` follows a job, and how often it asks.
WAIT_TIMEOUT_S = 1800.0
WAIT_POLL_S = 2.0

PathOrBytes = Union[str, Path, bytes]


class ArborError(Exception):
    """A job failed, or a wait ran out of time."""


@dataclass(frozen=True)
class Covering:
    """One append proof covering part of a job: its tree size transition and the log indexes
    of the job's entries inside it, ascending."""

    old_size: int
    new_size: int
    leaf_indexes: tuple


@dataclass(frozen=True)
class Job:
    job_id: str
    #: ``pending``, ``in_progress``, ``completed``, or ``failed``.
    status: str
    #: Every proof covering the job's entries, in log order, once completed. The log may split
    #: one submit across several proof batches; together these cover each entry exactly once.
    proofs: tuple
    error: str
    #: Deprecated by ``proofs``: the transition and serialized proof of the last batch only.
    old_size: int
    new_size: int
    append_proof: bytes

    @property
    def done(self) -> bool:
        return self.status in ("completed", "failed")


@dataclass(frozen=True)
class Receipt:
    leaf_index: int
    #: The owner's receipt (``EntryReceipt`` JSON) exactly as the service sent it.
    raw: bytes

    def json(self) -> dict:
        return json.loads(self.raw)


@dataclass(frozen=True)
class StoredProof:
    old_size: int
    new_size: int
    old_root: bytes
    new_root: bytes
    append_proof: bytes


@dataclass(frozen=True)
class TreeState:
    tree_size: int
    root: bytes


def _read(value: Optional[PathOrBytes]) -> Optional[bytes]:
    if value is None or isinstance(value, bytes):
        return value
    return Path(value).read_bytes()


class ArborClient:
    """A connection to one Arbor service.

    ``ca`` (PEM path or bytes) turns on TLS; without it the channel is plaintext, which only a
    local service should accept. ``token`` is sent as ``authorization: Bearer <token>`` on every
    call and requires TLS. ``cert`` and ``key`` add a client certificate for mTLS.
    """

    def __init__(
        self,
        target: str,
        *,
        ca: Optional[PathOrBytes] = None,
        token: Optional[str] = None,
        cert: Optional[PathOrBytes] = None,
        key: Optional[PathOrBytes] = None,
        server_name: Optional[str] = None,
        timeout_s: float = RPC_TIMEOUT_S,
    ) -> None:
        if token is not None and ca is None:
            raise ValueError("a bearer token needs TLS: pass ca")
        if (cert is None) != (key is None):
            raise ValueError("pass cert and key together")
        options = [("grpc.ssl_target_name_override", server_name)] if server_name else []
        if ca is None:
            self._channel = grpc.insecure_channel(target, options=options)
        else:
            credentials = grpc.ssl_channel_credentials(_read(ca), _read(key), _read(cert))
            if token is not None:
                credentials = grpc.composite_channel_credentials(
                    credentials, grpc.access_token_call_credentials(token)
                )
            self._channel = grpc.secure_channel(target, credentials, options=options)
        self._stub = ArborStub(self._channel)
        self._timeout_s = timeout_s

    def close(self) -> None:
        self._channel.close()

    def __enter__(self) -> "ArborClient":
        return self

    def __exit__(self, *_: object) -> None:
        self.close()

    def submit(self, entries: Iterable[bytes]) -> str:
        """Queue entries for the log and a proof job; returns the job ID at once."""
        leaves = list(entries)
        if not leaves:
            raise ValueError("submit at least one entry")
        if len(leaves) > SUBMIT_ENTRIES_MAX:
            raise ValueError(f"more than {SUBMIT_ENTRIES_MAX} entries in one submit")
        reply = self._stub.SubmitAppend(pb.SubmitAppendRequest(leaves=leaves), timeout=self._timeout_s)
        assert reply.job_id, "the service returned an empty job ID"
        return reply.job_id

    def job(self, job_id: str) -> Job:
        r = self._stub.GetJobStatus(pb.GetJobStatusRequest(job_id=job_id), timeout=self._timeout_s)
        proofs = tuple(Covering(p.old_size, p.new_size, tuple(p.leaf_indexes)) for p in r.proofs)
        return Job(r.job_id, r.status, proofs, r.error, r.old_size, r.new_size, r.append_proof)

    def wait(self, job_id: str, *, timeout_s: float = WAIT_TIMEOUT_S, poll_s: float = WAIT_POLL_S) -> Job:
        """Follow a job until it completes. Raises ``ArborError`` if it fails or time runs out."""
        attempts_max = max(1, int(timeout_s / poll_s) + 1)
        for _ in range(attempts_max):
            job = self.job(job_id)
            if job.status == "completed":
                return job
            if job.status == "failed":
                raise ArborError(f"job {job_id} failed: {job.error}")
            time.sleep(poll_s)
        raise ArborError(f"job {job_id} still {job.status} after {timeout_s:.0f} s")

    def receipt(self, job_id: str, index: int) -> Receipt:
        """The owner's receipt for entry ``index`` of a completed job's submit."""
        r = self._stub.GetReceipt(pb.GetReceiptRequest(job_id=job_id, index=index), timeout=self._timeout_s)
        return Receipt(r.leaf_index, r.receipt)

    def stored_proof(self, old_size: int, new_size: int) -> StoredProof:
        r = self._stub.GetStoredProof(
            pb.GetStoredProofRequest(old_size=old_size, new_size=new_size), timeout=self._timeout_s
        )
        return StoredProof(r.old_size, r.new_size, r.old_root, r.new_root, r.append_proof)

    def job_proofs(self, job: Job) -> list:
        """The stored proof of every batch covering a completed job, in log order."""
        if job.status != "completed":
            raise ValueError(f"job {job.job_id} is {job.status}, not completed")
        return [self.stored_proof(p.old_size, p.new_size) for p in job.proofs]

    def list_proofs(self) -> list:
        """Summaries (``pb.StoredProofSummary``) of every stored proof."""
        return list(self._stub.ListStoredProofs(pb.ListStoredProofsRequest(), timeout=self._timeout_s).proofs)

    def tree_state(self) -> TreeState:
        r = self._stub.GetTreeState(pb.GetTreeStateRequest(), timeout=self._timeout_s)
        return TreeState(r.tree_size, r.root)

    def inclusion_proof(self, leaf_index: int, tree_size: int) -> list:
        r = self._stub.GetInclusionProof(
            pb.GetInclusionProofRequest(leaf_index=leaf_index, tree_size=tree_size), timeout=self._timeout_s
        )
        return list(r.hashes)

    def consistency_proof(self, old_size: int, new_size: int) -> list:
        r = self._stub.GetConsistencyProof(
            pb.GetConsistencyProofRequest(first_tree_size=old_size, second_tree_size=new_size),
            timeout=self._timeout_s,
        )
        return list(r.hashes)
