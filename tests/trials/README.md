# Independent trial environment

The [G8 benchmark](../../docs/POC-AGENT-SCOPE.md) needs separate measurement
from [G7](../../docs/POC-SDK-SCOPE.md) and [PRD T13](../../Proven-PRD.md#111-independent-agent-trial).
[isolation.py](isolation.py) provides an environment probe for the model
client. It is an operator component. It does not evaluate proofs, execute
an application, supply a trial solution or grant project write permission.

## Preflight without a model

Use a native Linux Codex executable, Bubblewrap and Python 3.12. Record
both the client version and the hash of the native executable. On this host
the client is version 0.179.0 as reported by `codex --version`. Supply
the executable inside the platform package, excluding the Node launcher.
The following commands require no authentication.

```bash
export PROVEN_STUDY_CODEX=/path/to/native/codex
python3 -IB tests/trials/isolation.py "$PROVEN_STUDY_CODEX"
python3 -IB tests/trials/test_isolation.py -v
```

The [named permissions profile](https://learn.chatgpt.com/docs/config-file/config-reference)
bounds the client's shell inside an outer mount and process namespace.
The outer namespace exposes a new client directory, the one assigned
workspace and a public read-only tool view. The isolated project shell
gets a minimal system view, writable workspace and request channel.
The operator area is denied, including the read-only credential mount
the client needs for a real session. External model contact is outside
any application build or test. No credential is copied into the project
or sent to a build worker. A request on the channel grants no authority.
The operator still validates the complete snapshot, command, capabilities,
profile and budget before launching approved actions.

The test uses an inert marker for inaccessible data and no outside
network. It checks read and write permissions, refused network sockets,
fresh directories, separate mounts, shared rights between arms and
[local skill discovery](https://learn.chatgpt.com/docs/build-skills).
The discovery probe checks only its public fixtures in the model input.
It stores no private instructions. It cannot certify the eventual measured
client, the upstream service, source review or a completed session.
