from google.protobuf.internal import containers as _containers
from google.protobuf import descriptor as _descriptor
from google.protobuf import message as _message
from typing import ClassVar as _ClassVar, Iterable as _Iterable, Mapping as _Mapping, Optional as _Optional, Union as _Union

DESCRIPTOR: _descriptor.FileDescriptor

class QueueLeavesRequest(_message.Message):
    __slots__ = ("leaves",)
    LEAVES_FIELD_NUMBER: _ClassVar[int]
    leaves: _containers.RepeatedScalarFieldContainer[bytes]
    def __init__(self, leaves: _Optional[_Iterable[bytes]] = ...) -> None: ...

class QueueLeavesResponse(_message.Message):
    __slots__ = ("root", "tree_size")
    ROOT_FIELD_NUMBER: _ClassVar[int]
    TREE_SIZE_FIELD_NUMBER: _ClassVar[int]
    root: bytes
    tree_size: int
    def __init__(self, root: _Optional[bytes] = ..., tree_size: _Optional[int] = ...) -> None: ...

class ProveAppendRequest(_message.Message):
    __slots__ = ("leaves",)
    LEAVES_FIELD_NUMBER: _ClassVar[int]
    leaves: _containers.RepeatedScalarFieldContainer[bytes]
    def __init__(self, leaves: _Optional[_Iterable[bytes]] = ...) -> None: ...

class ProveAppendResponse(_message.Message):
    __slots__ = ("append_proof", "old_root", "new_root", "old_size", "new_size")
    APPEND_PROOF_FIELD_NUMBER: _ClassVar[int]
    OLD_ROOT_FIELD_NUMBER: _ClassVar[int]
    NEW_ROOT_FIELD_NUMBER: _ClassVar[int]
    OLD_SIZE_FIELD_NUMBER: _ClassVar[int]
    NEW_SIZE_FIELD_NUMBER: _ClassVar[int]
    append_proof: bytes
    old_root: bytes
    new_root: bytes
    old_size: int
    new_size: int
    def __init__(self, append_proof: _Optional[bytes] = ..., old_root: _Optional[bytes] = ..., new_root: _Optional[bytes] = ..., old_size: _Optional[int] = ..., new_size: _Optional[int] = ...) -> None: ...

class VerifyAppendProofRequest(_message.Message):
    __slots__ = ("append_proof",)
    APPEND_PROOF_FIELD_NUMBER: _ClassVar[int]
    append_proof: bytes
    def __init__(self, append_proof: _Optional[bytes] = ...) -> None: ...

class VerifyAppendProofResponse(_message.Message):
    __slots__ = ("valid", "old_root", "new_root", "old_size", "new_size")
    VALID_FIELD_NUMBER: _ClassVar[int]
    OLD_ROOT_FIELD_NUMBER: _ClassVar[int]
    NEW_ROOT_FIELD_NUMBER: _ClassVar[int]
    OLD_SIZE_FIELD_NUMBER: _ClassVar[int]
    NEW_SIZE_FIELD_NUMBER: _ClassVar[int]
    valid: bool
    old_root: bytes
    new_root: bytes
    old_size: int
    new_size: int
    def __init__(self, valid: bool = ..., old_root: _Optional[bytes] = ..., new_root: _Optional[bytes] = ..., old_size: _Optional[int] = ..., new_size: _Optional[int] = ...) -> None: ...

class GetInclusionProofRequest(_message.Message):
    __slots__ = ("leaf_index", "tree_size")
    LEAF_INDEX_FIELD_NUMBER: _ClassVar[int]
    TREE_SIZE_FIELD_NUMBER: _ClassVar[int]
    leaf_index: int
    tree_size: int
    def __init__(self, leaf_index: _Optional[int] = ..., tree_size: _Optional[int] = ...) -> None: ...

class GetInclusionProofResponse(_message.Message):
    __slots__ = ("leaf_index", "tree_size", "hashes")
    LEAF_INDEX_FIELD_NUMBER: _ClassVar[int]
    TREE_SIZE_FIELD_NUMBER: _ClassVar[int]
    HASHES_FIELD_NUMBER: _ClassVar[int]
    leaf_index: int
    tree_size: int
    hashes: _containers.RepeatedScalarFieldContainer[bytes]
    def __init__(self, leaf_index: _Optional[int] = ..., tree_size: _Optional[int] = ..., hashes: _Optional[_Iterable[bytes]] = ...) -> None: ...

class VerifyInclusionProofRequest(_message.Message):
    __slots__ = ("leaf_index", "tree_size", "hashes", "leaf_hash", "expected_root")
    LEAF_INDEX_FIELD_NUMBER: _ClassVar[int]
    TREE_SIZE_FIELD_NUMBER: _ClassVar[int]
    HASHES_FIELD_NUMBER: _ClassVar[int]
    LEAF_HASH_FIELD_NUMBER: _ClassVar[int]
    EXPECTED_ROOT_FIELD_NUMBER: _ClassVar[int]
    leaf_index: int
    tree_size: int
    hashes: _containers.RepeatedScalarFieldContainer[bytes]
    leaf_hash: bytes
    expected_root: bytes
    def __init__(self, leaf_index: _Optional[int] = ..., tree_size: _Optional[int] = ..., hashes: _Optional[_Iterable[bytes]] = ..., leaf_hash: _Optional[bytes] = ..., expected_root: _Optional[bytes] = ...) -> None: ...

class VerifyInclusionProofResponse(_message.Message):
    __slots__ = ("valid",)
    VALID_FIELD_NUMBER: _ClassVar[int]
    valid: bool
    def __init__(self, valid: bool = ...) -> None: ...

class GetConsistencyProofRequest(_message.Message):
    __slots__ = ("first_tree_size", "second_tree_size")
    FIRST_TREE_SIZE_FIELD_NUMBER: _ClassVar[int]
    SECOND_TREE_SIZE_FIELD_NUMBER: _ClassVar[int]
    first_tree_size: int
    second_tree_size: int
    def __init__(self, first_tree_size: _Optional[int] = ..., second_tree_size: _Optional[int] = ...) -> None: ...

class GetConsistencyProofResponse(_message.Message):
    __slots__ = ("old_size", "new_size", "hashes")
    OLD_SIZE_FIELD_NUMBER: _ClassVar[int]
    NEW_SIZE_FIELD_NUMBER: _ClassVar[int]
    HASHES_FIELD_NUMBER: _ClassVar[int]
    old_size: int
    new_size: int
    hashes: _containers.RepeatedScalarFieldContainer[bytes]
    def __init__(self, old_size: _Optional[int] = ..., new_size: _Optional[int] = ..., hashes: _Optional[_Iterable[bytes]] = ...) -> None: ...

class VerifyConsistencyProofRequest(_message.Message):
    __slots__ = ("old_size", "new_size", "hashes", "old_root", "new_root")
    OLD_SIZE_FIELD_NUMBER: _ClassVar[int]
    NEW_SIZE_FIELD_NUMBER: _ClassVar[int]
    HASHES_FIELD_NUMBER: _ClassVar[int]
    OLD_ROOT_FIELD_NUMBER: _ClassVar[int]
    NEW_ROOT_FIELD_NUMBER: _ClassVar[int]
    old_size: int
    new_size: int
    hashes: _containers.RepeatedScalarFieldContainer[bytes]
    old_root: bytes
    new_root: bytes
    def __init__(self, old_size: _Optional[int] = ..., new_size: _Optional[int] = ..., hashes: _Optional[_Iterable[bytes]] = ..., old_root: _Optional[bytes] = ..., new_root: _Optional[bytes] = ...) -> None: ...

class VerifyConsistencyProofResponse(_message.Message):
    __slots__ = ("valid",)
    VALID_FIELD_NUMBER: _ClassVar[int]
    valid: bool
    def __init__(self, valid: bool = ...) -> None: ...

class GetTreeStateRequest(_message.Message):
    __slots__ = ()
    def __init__(self) -> None: ...

class GetTreeStateResponse(_message.Message):
    __slots__ = ("root", "tree_size")
    ROOT_FIELD_NUMBER: _ClassVar[int]
    TREE_SIZE_FIELD_NUMBER: _ClassVar[int]
    root: bytes
    tree_size: int
    def __init__(self, root: _Optional[bytes] = ..., tree_size: _Optional[int] = ...) -> None: ...

class GetStoredProofRequest(_message.Message):
    __slots__ = ("old_size", "new_size")
    OLD_SIZE_FIELD_NUMBER: _ClassVar[int]
    NEW_SIZE_FIELD_NUMBER: _ClassVar[int]
    old_size: int
    new_size: int
    def __init__(self, old_size: _Optional[int] = ..., new_size: _Optional[int] = ...) -> None: ...

class GetStoredProofResponse(_message.Message):
    __slots__ = ("append_proof", "old_root", "new_root", "old_size", "new_size")
    APPEND_PROOF_FIELD_NUMBER: _ClassVar[int]
    OLD_ROOT_FIELD_NUMBER: _ClassVar[int]
    NEW_ROOT_FIELD_NUMBER: _ClassVar[int]
    OLD_SIZE_FIELD_NUMBER: _ClassVar[int]
    NEW_SIZE_FIELD_NUMBER: _ClassVar[int]
    append_proof: bytes
    old_root: bytes
    new_root: bytes
    old_size: int
    new_size: int
    def __init__(self, append_proof: _Optional[bytes] = ..., old_root: _Optional[bytes] = ..., new_root: _Optional[bytes] = ..., old_size: _Optional[int] = ..., new_size: _Optional[int] = ...) -> None: ...

class ListStoredProofsRequest(_message.Message):
    __slots__ = ()
    def __init__(self) -> None: ...

class StoredProofSummary(_message.Message):
    __slots__ = ("id", "old_size", "new_size", "old_root", "new_root", "proof_bytes_len", "created_at")
    ID_FIELD_NUMBER: _ClassVar[int]
    OLD_SIZE_FIELD_NUMBER: _ClassVar[int]
    NEW_SIZE_FIELD_NUMBER: _ClassVar[int]
    OLD_ROOT_FIELD_NUMBER: _ClassVar[int]
    NEW_ROOT_FIELD_NUMBER: _ClassVar[int]
    PROOF_BYTES_LEN_FIELD_NUMBER: _ClassVar[int]
    CREATED_AT_FIELD_NUMBER: _ClassVar[int]
    id: int
    old_size: int
    new_size: int
    old_root: bytes
    new_root: bytes
    proof_bytes_len: int
    created_at: int
    def __init__(self, id: _Optional[int] = ..., old_size: _Optional[int] = ..., new_size: _Optional[int] = ..., old_root: _Optional[bytes] = ..., new_root: _Optional[bytes] = ..., proof_bytes_len: _Optional[int] = ..., created_at: _Optional[int] = ...) -> None: ...

class ListStoredProofsResponse(_message.Message):
    __slots__ = ("proofs",)
    PROOFS_FIELD_NUMBER: _ClassVar[int]
    proofs: _containers.RepeatedCompositeFieldContainer[StoredProofSummary]
    def __init__(self, proofs: _Optional[_Iterable[_Union[StoredProofSummary, _Mapping]]] = ...) -> None: ...

class SubmitAppendRequest(_message.Message):
    __slots__ = ("leaves",)
    LEAVES_FIELD_NUMBER: _ClassVar[int]
    leaves: _containers.RepeatedScalarFieldContainer[bytes]
    def __init__(self, leaves: _Optional[_Iterable[bytes]] = ...) -> None: ...

class SubmitAppendResponse(_message.Message):
    __slots__ = ("job_id",)
    JOB_ID_FIELD_NUMBER: _ClassVar[int]
    job_id: str
    def __init__(self, job_id: _Optional[str] = ...) -> None: ...

class GetJobStatusRequest(_message.Message):
    __slots__ = ("job_id",)
    JOB_ID_FIELD_NUMBER: _ClassVar[int]
    job_id: str
    def __init__(self, job_id: _Optional[str] = ...) -> None: ...

class GetJobStatusResponse(_message.Message):
    __slots__ = ("job_id", "status", "old_size", "new_size", "error", "append_proof", "proofs")
    JOB_ID_FIELD_NUMBER: _ClassVar[int]
    STATUS_FIELD_NUMBER: _ClassVar[int]
    OLD_SIZE_FIELD_NUMBER: _ClassVar[int]
    NEW_SIZE_FIELD_NUMBER: _ClassVar[int]
    ERROR_FIELD_NUMBER: _ClassVar[int]
    APPEND_PROOF_FIELD_NUMBER: _ClassVar[int]
    PROOFS_FIELD_NUMBER: _ClassVar[int]
    job_id: str
    status: str
    old_size: int
    new_size: int
    error: str
    append_proof: bytes
    proofs: _containers.RepeatedCompositeFieldContainer[CoveringProof]
    def __init__(self, job_id: _Optional[str] = ..., status: _Optional[str] = ..., old_size: _Optional[int] = ..., new_size: _Optional[int] = ..., error: _Optional[str] = ..., append_proof: _Optional[bytes] = ..., proofs: _Optional[_Iterable[_Union[CoveringProof, _Mapping]]] = ...) -> None: ...

class CoveringProof(_message.Message):
    __slots__ = ("old_size", "new_size", "leaf_indexes")
    OLD_SIZE_FIELD_NUMBER: _ClassVar[int]
    NEW_SIZE_FIELD_NUMBER: _ClassVar[int]
    LEAF_INDEXES_FIELD_NUMBER: _ClassVar[int]
    old_size: int
    new_size: int
    leaf_indexes: _containers.RepeatedScalarFieldContainer[int]
    def __init__(self, old_size: _Optional[int] = ..., new_size: _Optional[int] = ..., leaf_indexes: _Optional[_Iterable[int]] = ...) -> None: ...

class GetReceiptRequest(_message.Message):
    __slots__ = ("job_id", "index")
    JOB_ID_FIELD_NUMBER: _ClassVar[int]
    INDEX_FIELD_NUMBER: _ClassVar[int]
    job_id: str
    index: int
    def __init__(self, job_id: _Optional[str] = ..., index: _Optional[int] = ...) -> None: ...

class GetReceiptResponse(_message.Message):
    __slots__ = ("receipt", "leaf_index")
    RECEIPT_FIELD_NUMBER: _ClassVar[int]
    LEAF_INDEX_FIELD_NUMBER: _ClassVar[int]
    receipt: bytes
    leaf_index: int
    def __init__(self, receipt: _Optional[bytes] = ..., leaf_index: _Optional[int] = ...) -> None: ...
