"""The client against an in-process fake of the service (wire mapping, TLS, bearer token), and,
when ARBOR_GRPC is set, against a real Arbor service (the Docker examples stack: localhost:50052)."""

from __future__ import annotations

import json
import os
import subprocess
from concurrent import futures
from pathlib import Path

import grpc
import pytest

from arbor_client import ArborClient, ArborError, pb
from arbor_client.arbor_pb2_grpc import ArborServicer, add_ArborServicer_to_server

TOKEN = "s3cret-token"


class FakeArbor(ArborServicer):
    def __init__(self) -> None:
        self.submitted: list = []
        self.statuses = ["pending", "completed"]
        self.metadata: list = []

    def SubmitAppend(self, request, context):
        self.metadata.append(dict(context.invocation_metadata()))
        self.submitted.append(list(request.leaves))
        return pb.SubmitAppendResponse(job_id="job-7")

    def GetJobStatus(self, request, context):
        status = self.statuses.pop(0) if len(self.statuses) > 1 else self.statuses[0]
        completed = status == "completed"
        # One submit split across two batches: leaf 3 in 3→4, leaf 4 in 4→5.
        covering = [pb.CoveringProof(old_size=3, new_size=4, leaf_indexes=[3]),
                    pb.CoveringProof(old_size=4, new_size=5, leaf_indexes=[4])] if completed else []
        return pb.GetJobStatusResponse(
            job_id=request.job_id, status=status, old_size=4 if completed else 0, new_size=5 if completed else 0,
            append_proof=b'{"statement":{}}' if completed else b"", proofs=covering,
            error="prover crashed" if status == "failed" else "",
        )

    def GetStoredProof(self, request, context):
        return pb.GetStoredProofResponse(old_size=request.old_size, new_size=request.new_size,
                                         append_proof=f"{request.old_size}-{request.new_size}".encode())

    def GetReceipt(self, request, context):
        if request.index >= 2:
            context.abort(grpc.StatusCode.NOT_FOUND, "no such entry")
        receipt = {"format": "arbor-receipt", "leaf_index": 3 + request.index}
        return pb.GetReceiptResponse(receipt=json.dumps(receipt).encode(), leaf_index=3 + request.index)

    def GetConsistencyProof(self, request, context):
        sizes = (request.first_tree_size, request.second_tree_size)
        return pb.GetConsistencyProofResponse(old_size=sizes[0], new_size=sizes[1], hashes=[bytes([sizes[0]]), bytes([sizes[1]])])


class RequireToken(grpc.ServerInterceptor):
    def intercept_service(self, continuation, details):
        if dict(details.invocation_metadata).get("authorization") == f"Bearer {TOKEN}":
            return continuation(details)

        def deny(request, context):
            context.abort(grpc.StatusCode.UNAUTHENTICATED, "bad token")

        return grpc.unary_unary_rpc_method_handler(deny)


def serve(fake, credentials=None, interceptors=()):
    server = grpc.server(futures.ThreadPoolExecutor(max_workers=2), interceptors=interceptors)
    add_ArborServicer_to_server(fake, server)
    port = server.add_secure_port("127.0.0.1:0", credentials) if credentials else server.add_insecure_port("127.0.0.1:0")
    server.start()
    return server, f"127.0.0.1:{port}"


@pytest.fixture
def plain():
    fake = FakeArbor()
    server, target = serve(fake)
    with ArborClient(target) as client:
        yield fake, client
    server.stop(None)


def test_submit_wait_and_receipt(plain):
    fake, client = plain
    assert client.submit([b"a", b"bc"]) == "job-7"
    assert fake.submitted == [[b"a", b"bc"]]
    job = client.wait("job-7", poll_s=0.01)
    assert job.status == "completed" and job.done
    assert [(p.old_size, p.new_size, p.leaf_indexes) for p in job.proofs] == [(3, 4, (3,)), (4, 5, (4,))]
    assert [p.append_proof for p in client.job_proofs(job)] == [b"3-4", b"4-5"]
    receipt = client.receipt("job-7", 1)
    assert receipt.leaf_index == 4
    assert receipt.json()["leaf_index"] == 4
    with pytest.raises(grpc.RpcError) as error:
        client.receipt("job-7", 2)
    assert error.value.code() == grpc.StatusCode.NOT_FOUND


def test_consistency_proof_sends_both_sizes_in_order(plain):
    _, client = plain
    assert client.consistency_proof(3, 9) == [b"\x03", b"\x09"]


def test_wait_raises_on_failed_job_and_on_timeout(plain):
    fake, client = plain
    fake.statuses = ["failed"]
    with pytest.raises(ArborError, match="prover crashed"):
        client.wait("job-7", poll_s=0.01)
    fake.statuses = ["pending"]
    with pytest.raises(ArborError, match="still pending"):
        client.wait("job-7", timeout_s=0.05, poll_s=0.01)


def test_submit_bounds_and_token_without_tls_are_refused():
    with pytest.raises(ValueError):
        ArborClient("127.0.0.1:1", token=TOKEN)
    with ArborClient("127.0.0.1:1") as client:
        with pytest.raises(ValueError):
            client.submit([])
        with pytest.raises(ValueError):
            client.submit([b"x"] * 4097)


@pytest.fixture(scope="module")
def pki(tmp_path_factory) -> Path:
    """A CA and a localhost server certificate, made with the openssl CLI."""
    d = tmp_path_factory.mktemp("pki")
    run = lambda *args: subprocess.run(["openssl", *args], cwd=d, check=True, capture_output=True)
    run("req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256", "-nodes", "-days", "1",
        "-subj", "/CN=test-ca", "-keyout", "ca.key", "-out", "ca.pem")
    run("req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256", "-nodes", "-days", "1",
        "-subj", "/CN=other-ca", "-keyout", "other.key", "-out", "other.pem")
    run("req", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256", "-nodes", "-subj", "/CN=localhost",
        "-keyout", "server.key", "-out", "server.csr")
    (d / "ext").write_text("subjectAltName=DNS:localhost\n")
    run("x509", "-req", "-in", "server.csr", "-CA", "ca.pem", "-CAkey", "ca.key", "-CAcreateserial",
        "-days", "1", "-extfile", "ext", "-out", "server.pem")
    return d


def test_tls_with_bearer_token(pki):
    fake = FakeArbor()
    credentials = grpc.ssl_server_credentials([((pki / "server.key").read_bytes(), (pki / "server.pem").read_bytes())])
    server, target = serve(fake, credentials, interceptors=[RequireToken()])
    target = target.replace("127.0.0.1", "localhost")
    try:
        with ArborClient(target, ca=pki / "ca.pem", token=TOKEN) as client:
            assert client.submit([b"x"]) == "job-7"
        assert fake.metadata[-1]["authorization"] == f"Bearer {TOKEN}"
        with ArborClient(target, ca=pki / "ca.pem", token="wrong") as client:
            with pytest.raises(grpc.RpcError) as error:
                client.submit([b"x"])
            assert error.value.code() == grpc.StatusCode.UNAUTHENTICATED
        # A server certificate from another CA is refused before any request is sent.
        with ArborClient(target, ca=pki / "other.pem", token=TOKEN, timeout_s=5) as client:
            with pytest.raises(grpc.RpcError) as error:
                client.submit([b"x"])
            assert error.value.code() == grpc.StatusCode.UNAVAILABLE
        assert len(fake.submitted) == 1
    finally:
        server.stop(None)


@pytest.mark.skipif(not os.environ.get("ARBOR_GRPC"), reason="set ARBOR_GRPC to test against a live service")
def test_live_service_submit_to_receipt():
    with ArborClient(os.environ["ARBOR_GRPC"]) as client:
        before = client.tree_state().tree_size
        entries = [os.urandom(16), os.urandom(16)]
        job_id = client.submit(entries)
        job = client.wait(job_id, timeout_s=float(os.environ.get("ARBOR_WAIT_S", "900")))
        # The covering proofs list each entry exactly once, in log order, and match the receipts.
        covered = [i for p in job.proofs for i in p.leaf_indexes]
        assert len(covered) == len(entries) and covered == sorted(covered)
        assert all(p.old_size <= i < p.new_size for p in job.proofs for i in p.leaf_indexes)
        receipts = [client.receipt(job_id, i) for i in range(len(entries))]
        assert [r.leaf_index for r in receipts] == covered
        assert all(before <= i for i in covered)
        stored = client.job_proofs(job)
        for proof, covering in zip(stored, job.proofs):
            assert len(proof.new_root) == 32
            assert json.loads(proof.append_proof)["statement"]["tree_size_new"] == covering.new_size
        listed = {(p.old_size, p.new_size) for p in client.list_proofs()}
        assert all((p.old_size, p.new_size) in listed for p in job.proofs)
