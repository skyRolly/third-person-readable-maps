# Supervisor attempt journal pilot

The Linux journal records a fixed request identity, operation, source commit,
workspace digest and authenticated caller UID before launch. A separately owned
supervisor must supply those bindings. The journal lives in the supervisor's
private directory under a supervisor-controlled parent on a local file system
that supports file and directory fsync and advisory flock. The supervisor must
authenticate the client, for example via SO_PEERCRED on a Unix domain socket,
and authorize each workspace and operation before opening this interface.

| State | Owner evidence | Allowed next action |
| --- | --- | --- |
| prepared | No launch authority transferred | Admit once or cancel |
| not-admitted | The owner cancelled an ungranted attempt | Replay unchanged |
| admitted | The launch grant is durable, terminal state is unknown | The original owner can record its exact native observation |
| native-refused | The original owner observed confirmed nonacquisition | Replay unchanged |
| retired | The original owner observed worker identity, exit and containment retirement | Replay unchanged |

An owner instance receives launch authority only after the admission record is
fully written and synced. A restarted owner can read an admitted attempt. It
cannot adopt a lost launch grant, convert a missing reply into nonacquisition,
or replace a different terminal result. Exact replays cannot launch the request
again. A returned native refusal needs proof of nonacquisition and retirement of
every known resource. A retired result needs positive native ownership and
cleanup proof. The journal does not derive either result from a numeric PID.
No journal state authorizes public output deletion or promotion.

The bounded state retains unresolved attempts and staging files left by process
death. Preparation and admission use a shared bounded staging pool. An existing
attempt's terminal transition uses one exclusive staging slot named for that
attempt, even when the admission pool is full. If this terminal slot is occupied,
the existing bytes and durable state are retained. This separation reserves
logical staging capacity. The protected deployment still requires sufficient
local filesystem capacity and working storage. A later successful request does
not settle an earlier attempt. A directory sync error with a possibly visible
grant also fences another launch. Restart tests use real killed processes and
exact replay after worker exit. The tests run under a cooperative local UID.
Independent ownership and deployment remain required.

The product host probe, matrix and active-step paths continue using the existing
fences. Deployment requires a supervisor that survives caller or outer guardian
loss and contains candidate work under an independent OS identity and protected
lifetime, plus an authenticated request channel and a pinned native worker
adapter for the exact host/namespace. A durable Linux containment primitive such
as a separately managed cgroup needs deployment-specific validation. The Windows
owner still needs a native request bound to its retained operation storage and
handle retirement, with terminal replay wired to an independently protected
owner. The Linux journal performs no Windows process handling. No producer,
workflow, upload, or writer code invokes this pilot.
